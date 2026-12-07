"""Tables.

Findings are keyed by a fingerprint, not a row id.  The same secret or the same
CVE shows up on every scan, and we want one row that gets updated rather than a
new one each night.  That is also what makes last_found mean anything.
"""

from __future__ import annotations

import enum
from datetime import datetime, timezone

from sqlalchemy import (
    BigInteger, Boolean, Column, DateTime, Enum, Float, ForeignKey, Index,
    Integer, String, Table, Text, UniqueConstraint,
)
from sqlalchemy.dialects.mysql import MEDIUMTEXT
from sqlalchemy.orm import declarative_base, relationship

# MySQL TEXT stops at 65,535 bytes, which sounds like plenty until one finding
# turns out to be reachable from every branch of a repository that has
# thousands of them.  SQLite does not care either way, so this only changes
# what MariaDB is asked for.
LONG_JSON = Text().with_variant(MEDIUMTEXT, "mysql")

Base = declarative_base()


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def vuln_id_for(fingerprint: str) -> str:
    """The readable id for a fingerprint.

    Same input, same id, every time.  Twelve hex characters is 48 bits, so two
    different findings landing on the same id is not something that happens to
    a real estate of repositories.
    """
    import hashlib

    digest = hashlib.sha256((fingerprint or "").encode()).hexdigest()
    return "GCR-" + digest[:12].upper()


class UserRole(str, enum.Enum):
    """Three roles, and the gap between them is on purpose.

    admin runs the place.  developer sees only what they have been given.
    reader sees everything but cannot change anything.
    """

    ADMIN = "admin"
    DEVELOPER = "developer"
    READER = "reader"


class AuthSource(str, enum.Enum):
    LOCAL = "local"
    OIDC = "oidc"


class FindingKind(str, enum.Enum):
    CREDENTIAL = "credential"
    CODE = "code"
    DEPENDENCY = "dependency"
    # The files that decide where the application runs, rather than what it
    # does.  Filing these as CODE would make that word mean two things.
    MISCONFIGURATION = "misconfiguration"


class Severity(str, enum.Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"
    UNKNOWN = "unknown"


class FindingState(str, enum.Enum):
    OPEN = "open"
    WAIVED = "waived"
    FIXED = "fixed"


class CredentialVerification(str, enum.Enum):
    """What the live check actually did to a credential, not just its result.

    `verified` is a yes/no: did a provider confirm the secret works.  On its
    own a `no` says nothing about why, and the two reasons are worlds apart.
    An Azure SAS token the verifier tried and could not confirm is a credential
    somebody still has to look at; a secret only the history engine ever saw
    was never checked at all, because that engine cannot verify.  Collapsing
    both into `verified = false` is what let a "not live" read as "safe".

    VERIFIED     a provider confirmed it live.
    ATTEMPTED    a verifying engine looked, with verification on, and could not
                 confirm it; `verification_error` carries the reason when the
                 engine gave one.
    UNCHECKED    nothing verified it: either no verifying engine saw it (deep
                 history, or a detector found only by gitleaks) or the run had
                 verification turned off.
    UNKNOWN      a finding from before this column existed, or not a credential.
    """

    VERIFIED = "verified"
    ATTEMPTED = "attempted"
    UNCHECKED = "unchecked"
    UNKNOWN = "unknown"


class WaiverStatus(str, enum.Enum):
    """A waiver starts as a request and only an admin can approve it.

    Only APPROVED takes a finding out of the report files.  A developer asking
    for one changes nothing on disk until somebody signs off.
    """

    REQUESTED = "requested"
    APPROVED = "approved"
    REJECTED = "rejected"
    REVOKED = "revoked"
    # Approved, and the date ran out.  Set by app.core.waiver_expiry, which
    # also puts the finding back on the list.  Kept apart from revoked so a
    # report can tell "somebody took it back" from "nobody renewed it".
    EXPIRED = "expired"


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True)
    username = Column(String(120), nullable=False, unique=True, index=True)
    email = Column(String(255), default="")
    display_name = Column(String(255), default="")

    # Who this person is on the host being scanned.
    #
    # An administrator sets it, because nothing else can be trusted to work it
    # out: a sign in name here and a login there are two different things and
    # matching them by guessing would hand somebody the wrong repositories.
    #
    # Once it is set, whatever that login can reach is what this account can
    # see.  Access granted on the host shows up here on the next scan without
    # anybody maintaining a second list of it.
    github_login = Column(String(255), default="", index=True)

    role = Column(Enum(UserRole), nullable=False, default=UserRole.READER)
    source = Column(Enum(AuthSource), nullable=False, default=AuthSource.LOCAL)

    # The immutable identity of an SSO account: the provider's subject claim.
    # The account is matched on this, not on the user name, which the provider
    # can rename or reuse.  Recorded the first time an account signs in, and
    # from then on a different subject carrying the same name is refused rather
    # than inheriting the account and its role.  Empty on local accounts.
    oidc_subject = Column(String(255), default="", index=True)
    # The issuer the subject belongs to.  A subject is only unique within its
    # issuer, so the account is matched on the pair: changing the trusted
    # provider cannot make a new provider's matching subject land on an old
    # account.  Empty on local accounts and on accounts bound before this.
    oidc_issuer = Column(String(255), default="")

    # Hold the role against the provider.
    #
    # The provider owns the role, which is right while it sends group names.
    # When it will not, every sign in rewrites the role to whatever the
    # fallback says, and an administrator cannot give one named person a
    # different one that lasts.  This says leave this account's role alone.
    #
    # It holds the role, not the account.  The provider still decides whether
    # somebody gets in at all, so taking their access away there still works.
    role_pinned = Column(Boolean, default=False, nullable=False)

    password_hash = Column(String(255), default="")
    totp_secret = Column(String(255), default="")
    totp_confirmed = Column(Boolean, default=False, nullable=False)
    recovery_hashes = Column(Text, default="")
    # Wrong codes at the second step, counted apart from wrong passwords.
    # A right password clears that counter, so sharing it let somebody with
    # the password guess codes forever by signing in again every few tries.
    totp_failures = Column(Integer, default=0)
    # The last time step a code was accepted for.  A code is good for about a
    # minute and a half; without this the same one could be used again inside
    # that window by anybody who saw it.
    totp_last_step = Column(BigInteger, default=0)

    must_change_password = Column(Boolean, default=False, nullable=False)
    disabled = Column(Boolean, default=False, nullable=False)

    failed_logins = Column(Integer, default=0, nullable=False)
    locked_until = Column(DateTime(timezone=True))
    last_login_at = Column(DateTime(timezone=True))

    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    scopes = relationship("UserScope", back_populates="user",
                          cascade="all, delete-orphan")
    groups = relationship("ScanGroup", secondary="user_groups",
                          back_populates="members")
    # External sites groups: which sites this person may look at.  Separate
    # from the scanning groups above, so being in one never narrows or widens
    # what they see of the code.
    site_groups = relationship("SiteGroup", secondary="user_site_groups",
                               back_populates="members", lazy="selectin")
    # Which sessions belong to this person.  Named explicitly because a
    # session now points at users twice: whose it is, and whose view it is
    # borrowing.  Without this SQLAlchemy cannot tell which one this means.
    sessions = relationship("Session", back_populates="user",
                            foreign_keys="Session.user_id",
                            cascade="all, delete-orphan")

    @property
    def is_admin(self) -> bool:
        return self.role == UserRole.ADMIN

    @property
    def needs_totp_setup(self) -> bool:
        """Local accounts have to finish TOTP before they can do anything.

        OIDC accounts do not, since the identity provider owns that.
        """
        return self.source == AuthSource.LOCAL and not self.totp_confirmed


# Which groups somebody is in.  A plain association table: the interesting
# part is the group, not the membership.
user_groups = Table(
    "user_groups", Base.metadata,
    Column("user_id", Integer, ForeignKey("users.id", ondelete="CASCADE"),
           primary_key=True),
    Column("group_id", Integer, ForeignKey("scan_groups.id", ondelete="CASCADE"),
           primary_key=True),
)


class ScanGroup(Base):
    """A named set of repositories somebody can be given all at once.

    Project abc has eleven repositories and four people work on it.  Without
    this, that list gets pasted onto four accounts and then drifts: somebody
    adds a repository to the project and three of the four never hear about it.
    Put the list in one place and give people the group.
    """

    __tablename__ = "scan_groups"

    id = Column(Integer, primary_key=True)
    name = Column(String(120), nullable=False, unique=True, index=True)
    description = Column(Text, default="")

    # One per line, either an organization on its own or organization/repo.
    entries = Column(Text, default="")

    created_by = Column(String(120), default="")
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    members = relationship("User", secondary=user_groups,
                           back_populates="groups")

    def pairs(self) -> list:
        """The organization and repository pairs this group covers."""
        out = []
        for line in (self.entries or "").replace(",", "\n").splitlines():
            entry = line.strip()
            if not entry:
                continue
            organization, _, repository = entry.partition("/")
            out.append((organization.strip(), repository.strip()))
        return out


class UserScope(Base):
    """What a developer used to be allowed to see.

    No longer read.  Access now comes from scanning groups, or from the login
    on the host for anybody in none (see rbac.in_scan_group), and the form
    that wrote these is gone.  The rows are kept so nothing an administrator
    typed is thrown away.
    """

    __tablename__ = "user_scopes"
    __table_args__ = (
        UniqueConstraint("user_id", "organization", "repository",
                         name="uq_scope"),
    )

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"),
                     nullable=False, index=True)
    organization = Column(String(255), nullable=False)
    # Empty repository means the whole org.
    repository = Column(String(255), default="", nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    user = relationship("User", back_populates="scopes")

    def covers(self, organization: str, repository: str) -> bool:
        if (self.organization or "").lower() != (organization or "").lower():
            return False
        if not self.repository:
            return True
        return (self.repository or "").lower() == (repository or "").lower()


class Session(Base):
    __tablename__ = "sessions"

    id = Column(Integer, primary_key=True)
    token_hash = Column(String(128), nullable=False, unique=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"),
                     nullable=False, index=True)

    # A half session is one that got past the password but not TOTP yet.  It
    # cannot reach anything.
    half_auth = Column(Boolean, default=False, nullable=False)

    source_ip = Column(String(64), default="")
    user_agent = Column(String(255), default="")

    # An administrator looking at the product as somebody else, to see the
    # findings and the scope that person sees.  The session still belongs to
    # the administrator: user_id never changes, so the audit log keeps naming
    # the person who is actually at the keyboard.  This only says whose view
    # they are borrowing, and it is read only while it is set.
    impersonating_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"),
                              index=True)
    impersonating_since = Column(DateTime(timezone=True))

    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    last_seen_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    revoked_at = Column(DateTime(timezone=True))
    revoked_reason = Column(String(255), default="")

    user = relationship("User", back_populates="sessions",
                        foreign_keys=[user_id])


class Repository(Base):
    """One row per repo we have seen.  Scans update it, they do not replace it."""

    __tablename__ = "repositories"
    __table_args__ = (
        UniqueConstraint("organization", "name", name="uq_repo"),
    )

    id = Column(Integer, primary_key=True)
    connection_id = Column(Integer, ForeignKey("connections.id",
                                               ondelete="SET NULL"),
                           nullable=True, index=True)
    connection = Column(String(120), default="", index=True)

    organization = Column(String(255), nullable=False, index=True)
    name = Column(String(255), nullable=False, index=True)
    full_name = Column(String(320), nullable=False, index=True)

    visibility = Column(String(32), default="")
    default_branch = Column(String(255), default="")
    archived = Column(Boolean, default=False, nullable=False)
    size_kb = Column(Integer, default=0)
    html_url = Column(String(1024), default="")

    first_seen_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    last_scanned_at = Column(DateTime(timezone=True))

    # Whether the default branch has any protection rule on it.  The branch
    # list says so for free; the detail of who may push past it needs a call
    # per branch and stays off unless somebody asks for it.
    default_branch_protected = Column(Boolean, default=False, nullable=False)

    # How far back through this repository's history the credential engines
    # have walked, and whether they reached the beginning.
    #
    # A repository whose history is too large to walk inside one time limit
    # used to restart from the newest commit every run and never reach the far
    # end, so the oldest commits - where a credential somebody thought they had
    # deleted actually lives - were never examined at all.  The walk is
    # windowed and this is the marker it resumes from.  Empty means nothing has
    # been walked yet.
    history_from = Column(String(32), default="")
    history_complete = Column(Boolean, default=False, nullable=False)
    # When the catch up pass last took this repository on.
    #
    # Not the same as last_scanned_at, which any scan moves.  This one exists
    # so the catch up queue is a rotation rather than a ranking: it used to
    # order by the marker alone, so a repository whose marker cannot move
    # sorted first for ever and was chosen every twenty minutes while the rest
    # of the backlog waited behind it.  One did exactly that, four passes in a
    # row, because its credential engine failed and the marker is withheld
    # when an engine dies, which is correct and which nothing told the queue.
    history_attempted_at = Column(DateTime(timezone=True))
    # When the host last saw a push.  Recorded so a badge that stopped reading
    # as current can say when the code moved, rather than only that it did.
    # "Somebody pushed" is a fact nobody can act on; "somebody pushed on
    # Tuesday" is the start of finding out who and why.
    pushed_at = Column(DateTime(timezone=True))
    # When the default branch last got a commit, and how many it got in the
    # 90 days before the scan that read it.
    #
    # pushed_at above moves for a push to any branch, which says somebody was
    # busy and not that the code that ships changed.  These read the default
    # branch itself, as of the last scan.  Neither says anything was deployed.
    # Empty until a scan has read them; the count is also empty on a shallow
    # clone, where it would only count what was fetched.
    default_committed_at = Column(DateTime(timezone=True))
    default_commits_90d = Column(Integer)
    # The default branch's commit times for the two years before that scan,
    # as a JSON list of epoch seconds, newest first and capped.  First parent
    # only, so a merged pull request is one change.  What lets a site say how
    # many changes landed since its last test.  Text so it stays off the row.
    default_commit_times = Column(Text, default="")
    # The routes the default branch declares, as a JSON list of paths with
    # parameters written as 1.  Read by the scanner, so a dynamic scan of a
    # site can say which repository answers the paths it found.  Text so it
    # stays off the row.
    default_routes = Column(Text, default="")
    default_routes_at = Column(DateTime(timezone=True))
    # Host names the default branch serves (ingress, server, deploy, CDN,
    # allowed hosts) or names in its code.  JSON from app.core.code_hosts.
    default_hosts = Column(Text, default="")
    default_hosts_at = Column(DateTime(timezone=True))

    # Every branch the last scan actually walked here, as a list of names.
    #
    # The scanner knows this and used to throw it away with the report.  Keeping
    # it means the branch box on a connection can offer what is really there
    # rather than asking somebody to type a name from memory, and it is also the
    # only record afterwards of what a scan covered.
    branch_names = Column(LONG_JSON, default="[]")
    # Every branch that is there, walked or not.
    #
    # Not the same list, and treating the two as one deletes people's work.
    # The walked list is narrowed by the quiet branch filter and the per
    # repository cap, so with either of those set a branch that is simply
    # quiet is missing from it, and the one thing a sign off may be taken away
    # on is a branch having been deleted.  Every scan was throwing away the
    # reviews on quiet branches on that evidence.
    #
    # Empty where the scanner that wrote the report predates this, which is
    # read as "nobody said" rather than as "nothing is there".
    branch_names_present = Column(LONG_JSON, default="[]")
    # Branch name to the commit it was on at the last scan.
    #
    # What lets a security sign off know it is out of date.  Names alone say
    # a branch still exists; they cannot say whether anybody pushed to it,
    # and a commit that introduced no finding is still a commit nobody
    # reviewed.
    branch_heads = Column(LONG_JSON, default="{}")
    # Branch name to the unix time of its newest commit, for every branch that
    # is there, as of the last scan.  What the staleness report reads.  Empty
    # until a scan from a release that records it.
    branch_dates = Column(LONG_JSON, default="{}")
    # For skipping a repository nothing has changed in.  A digest of every
    # branch head on the host at the last full scan, and a digest of what that
    # scan was (code, engines, settings, scope).  Blank means never skip.
    remote_heads_digest = Column(String(64), default="")
    scan_fingerprint = Column(String(64), default="")
    # When a run last found it unchanged and skipped it.  Not a scan date.
    last_checked_at = Column(DateTime(timezone=True))
    # Whether a dynamic pass could run against this repository, and why not
    # when it could not.  Read only: nothing is built and nothing is started.
    dast_verdict = Column(String(16), default="")
    dast_reason = Column(String(500), default="")

    # What this particular repository is, who answers for it and what it holds.
    #
    # The connection says these for a whole account, which is right until it is
    # not: one organization routinely holds a cardholder system and a brochure
    # site, owned by different people.  Anything set here wins for this
    # repository; anything left empty falls back to the connection, so tagging
    # is only needed where the account level answer is wrong.
    application_name = Column(String(200), default="")
    application_owner = Column(String(200), default="")
    technical_owner = Column(String(200), default="")
    sensitivity = Column(String(400), default="")
    tagged_by = Column(String(120), default="")
    tagged_at = Column(DateTime(timezone=True))

    # Who hears about this one repository's findings, on top of the
    # Notifications page and whatever its connection already names.
    #
    # The same three answers a connection has, for the same reason one level
    # down: one account often holds systems owned by different teams.  An owner
    # here is whichever one applies, this repository's own or the connection's.
    # Off by default for the reason the connection's are.  Text rather than a
    # wide varchar so it stays off the row.
    notify_application_owner = Column(Boolean, default=False, nullable=False)
    notify_technical_owner = Column(Boolean, default=False, nullable=False)
    notify_extra = Column(Text, default="")

    # Whether this repository is part of a web application, and where that
    # application answers.  For identification: a dynamic scan is usually run
    # by another system, and the first thing it needs is which code sits
    # behind which site.  Nothing here fetches them.  Comma separated, http or
    # https.  Text so it stays off the row.
    web_app = Column(Boolean, default=False, nullable=False)
    web_app_urls = Column(Text, default="")

    # What this repository is, in somebody's own words.
    #
    # The tagging fields above answer fixed questions.  This one is for the
    # sentence that decides what to do and fits none of them: that it is the
    # payment gateway, that it is being retired in March, that the owner left.
    # Read by a person, never matched on.
    note = Column(Text, default="")
    note_by = Column(String(120), default="")
    note_at = Column(DateTime(timezone=True))

    findings = relationship("Finding", back_populates="repo",
                            cascade="all, delete-orphan")


class Baseline(Base):
    """A line drawn on a date, per organization.

    The first scan of a repository with ten years in it comes back with
    thousands of findings, and a team that cannot triage thousands stops
    looking at any of them.  A baseline says: what was already here is the
    backlog, and what turns up after is the work.

    Nothing is deleted or hidden by this.  It decides which of the two lists a
    finding lands in, and both lists stay on the page.  An organization with no
    row here has no line drawn, and every one of its findings counts as new,
    which is what everybody got before this existed.
    """

    __tablename__ = "baselines"
    __table_args__ = (
        UniqueConstraint("organization", name="uq_baseline_org"),
    )

    id = Column(Integer, primary_key=True)
    organization = Column(String(255), nullable=False, index=True)

    # Findings first seen before this are the backlog.  It is the finding's own
    # first_found_at that decides, not the scan it turned up in, so rescanning
    # never moves anything across the line.
    baseline_at = Column(DateTime(timezone=True), nullable=False)

    set_by = Column(String(120), default="")
    set_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    note = Column(Text, default="")


class Finding(Base):
    """A credential, a code weakness or a vulnerable package.

    fingerprint is what makes a finding the same finding across scans.  For a
    secret it comes from the scanner.  For code and dependencies we build one
    from the parts that do not move.
    """

    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint("fingerprint", name="uq_finding_fingerprint"),
        Index("ix_finding_lookup", "organization", "repository", "state"),
        Index("ix_finding_sev", "severity", "state"),
    )

    id = Column(Integer, primary_key=True)
    fingerprint = Column(String(128), nullable=False, index=True)

    # The id people use.  GCR- and twelve characters worked out from the
    # fingerprint, so the same finding gets the same id on every install and
    # after every rebuild.  Row ids are not that: they depend on the order
    # things happened to be inserted, and an exception written against one
    # would point at something else on the next machine.
    # Worked out from the fingerprint on the way in, so anything that makes a
    # Finding gets one without having to remember to.
    vuln_id = Column(String(32), nullable=False, unique=True, index=True,
                     default=lambda ctx: vuln_id_for(
                         (ctx.get_current_parameters() or {}).get("fingerprint", "")))

    # One flag, and it is the whole answer to "is this reported".  Set it and
    # the finding leaves vulnerabilities.json and vulnerabilities.csv.  An
    # approved waiver sets it, and so does an exclusion rule that matches at
    # ingest time.  Nothing is deleted: the row and the reason stay.
    excepted = Column(Boolean, default=False, nullable=False, index=True)
    exception_reason = Column(Text, default="")
    exception_by = Column(String(120), default="")
    exception_at = Column(DateTime(timezone=True))
    exception_expires_at = Column(DateTime(timezone=True))
    # Only on branches that do not ship.  Set by app.core.scan_scope, never by
    # hand, and worked out again whenever a scope or a scan changes.  Not the
    # same as excepted: nobody reviewed this one, it just is not deployed.  It
    # leaves the work list and the report files and the row stays.
    out_of_scope = Column(Boolean, default=False, nullable=False, index=True)

    kind = Column(Enum(FindingKind), nullable=False, index=True)
    severity = Column(Enum(Severity), nullable=False, default=Severity.UNKNOWN)
    state = Column(Enum(FindingState), nullable=False, default=FindingState.OPEN,
                   index=True)

    repo_id = Column(Integer, ForeignKey("repositories.id", ondelete="CASCADE"),
                     nullable=False, index=True)
    # Which account this came from.  Two organizations in different accounts
    # can share a repository name, and a finding has to say which one it means.
    connection_id = Column(Integer, ForeignKey("connections.id",
                                               ondelete="SET NULL"),
                           nullable=True, index=True)
    connection = Column(String(120), default="", index=True)

    organization = Column(String(255), nullable=False, index=True)
    repository = Column(String(320), nullable=False, index=True)
    branch = Column(String(255), default="")
    branches = Column(LONG_JSON, default="[]")

    file_path = Column(String(1024), default="")
    line = Column(Integer, default=0)
    # Where on the line.  An editor underlines a range; a line number alone
    # underlines the whole line and looks broken next to any other linter.
    # Zero means the engine did not say, which trufflehog and the GitHub alerts
    # never do.
    start_column = Column(Integer, default=0)
    end_column = Column(Integer, default=0)

    rule = Column(String(255), default="", index=True)
    title = Column(Text, default="")
    description = Column(Text, default="")

    # Credentials only.  Never the value itself, just the mask and a hash.
    secret_preview = Column(String(255), default="")
    verified = Column(Boolean, default=False, nullable=False)
    # Why `verified` is what it is.  An Enum so it costs the row a byte, not a
    # varchar, on a table already close to MariaDB's row ceiling.  See
    # CredentialVerification for what each value means.
    verification_status = Column(Enum(CredentialVerification), nullable=False,
                                 default=CredentialVerification.UNKNOWN)
    # What the verifier said when it could not confirm a credential: an expiry,
    # a refusal, a network error.  The one signal that tells "tried and failed"
    # apart from "never checked", and it used to be dropped on the way in.
    # Text, not a wide varchar, so it stays off the row and off that ceiling.
    verification_error = Column(Text, default="")
    exposure = Column(String(64), default="")

    # Dependencies only.
    package_name = Column(String(255), default="")
    package_version = Column(String(128), default="")
    # The package this one was built from, where a distribution says so.
    #
    # One source package ships as many binaries, and a flaw in the source is
    # reported against every binary that came out of it.  A single problem in
    # util-linux arrives as eight findings, against eight package names, with
    # one apt upgrade answering all of them.  Grouping on the binary name
    # cannot see that; grouping on this can.
    #
    # Blank for anything that is not a distribution package, which is most of
    # what gets scanned: an npm or PyPI package is its own source.  The
    # grouping falls back to the package name there, which is correct rather
    # than a compromise, because for those two the name is the thing you
    # upgrade.
    package_source = Column(String(255), default="", index=True)
    ecosystem = Column(String(64), default="")
    # Which file asked for the package, when the engine said.
    #
    # A vulnerable package has no line of code to open, so the first question
    # anybody asks of one is where it was declared, and the answer was thrown
    # away on the way in: grype, osv-scanner and the provider alert feed all
    # report the manifest they matched and nothing here read it.  A report that
    # says a repository depends on a bad version of something, and cannot say
    # whether that came from package.json or from a lock file six directories
    # down, hands the reader a search rather than a location.
    #
    # Separate from file_path on purpose.  That column means the file the
    # finding is in, which every page and every report already reads as
    # something to open at a line, and a manifest is neither.  Text because it
    # is only ever printed, and this table sits near the row size ceiling.
    manifest_path = Column(Text, default="")
    vulnerability_id = Column(String(128), default="", index=True)
    cvss_score = Column(Float)
    fixed_in = Column(String(255), default="")
    known_exploited = Column(Boolean, default=False, nullable=False)
    epss_score = Column(Float)

    # Whether the application can actually reach the vulnerable package.
    # Shaped like the triage verdict on a code finding: a value, the reason for
    # it, and nothing removed.  Blank on anything scanned before there was one,
    # and `unknown` wherever the tree could not be read, because a wrong
    # `unlikely` is somebody not looking at the one that mattered.
    # What an administrator says this one finding is worth, when the rule
    # level override is the wrong instrument.  severity_rules regrades a rule
    # everywhere at once, which cannot say anything about one line in one file.
    #
    # `severity` stays the effective grade so every filter, sort and report
    # reads it without knowing this exists.  This column is what makes the
    # decision survive a rescan: ingest reapplies it after the engine and the
    # rule level overrides have had their say.
    custom_severity = Column(Enum(Severity))
    # The line the engine matched, with anything that looks like a credential
    # masked before it ever reaches here.  Text rather than String: it is never
    # grouped, filtered or indexed, and the findings table has a row size
    # ceiling that a wide varchar eats into whether or not anything is stored.
    snippet = Column(Text, default="")
    custom_severity_reason = Column(Text, default="")
    custom_severity_by = Column(String(120), default="")
    custom_severity_at = Column(DateTime(timezone=True))

    # The package is the attack, rather than the package having a hole in it.
    # A typosquat, a dependency confusion package or a compromised release has
    # no CVE until well after it has run, so nothing about upgrading helps and
    # the finding has to read differently.
    # Which engines produced this.  Two pointing at the same line is the
    # strongest signal either of them makes, and it is worth keeping rather
    # than blending into one number.
    engines = Column(String(120), default="")
    corroborated = Column(Boolean, default=False, nullable=False)

    # What a leaked token turned out to say about itself.
    #
    # Two of the three parts of a JSON web token are base64 of plain JSON, so
    # anybody holding one can read them without the signing key.  A scanner
    # that reports a token as an unidentified high entropy string is throwing
    # away the only evidence available about how much it matters, and a rule
    # firing ten thousand times is unusable while every long string with a dot
    # in it is still in the count.
    #
    # These are what the value said, not what anybody concluded from it.  The
    # conclusion is impact and likelihood, worked out from these in risk.py.
    #
    # Blank token_kind means it did not decode, which is the useful half: the
    # detector called it a token and it is not one.
    token_kind = Column(String(16), default="", index=True)
    token_alg = Column(String(32), default="")
    token_issuer = Column(Text, default="")
    token_audience = Column(Text, default="")
    token_expires_at = Column(DateTime, nullable=True)
    token_issued_at = Column(DateTime, nullable=True)
    # Deliberately nullable, and the nullability is the point.  A token with
    # no expiry at all is not an unexpired token: it is the worse case, one
    # that never stops working, and collapsing that into False would file the
    # most dangerous kind under the same heading as the safest.
    token_expired = Column(Boolean, nullable=True, index=True)
    # Claim names, never claim values.  Answering "this token carries an
    # employee address" by writing that address into this table would make a
    # second copy of the disclosure being reported.
    # Free text that is only ever read by a person.
    #
    # These are explanations rather than values: nothing sorts, filters,
    # groups or indexes on them, which is the only thing a fixed width column
    # buys.  Declared as varchars they each reserved their full length on
    # every row of a table that had reached the ceiling MariaDB puts on a row,
    # and the column that would not fit after them took the findings list and
    # the dashboard down.
    #
    # As TEXT the contents live away from the row and cost about twenty bytes
    # here instead of two thousand.  The sentences themselves are unchanged
    # and are no longer clipped at five hundred characters, which several of
    # them were quietly hitting.
    token_claims = Column(Text, default="")
    token_identity_claims = Column(String(500), default="", index=True)
    token_privilege_claims = Column(Text, default="")

    malicious = Column(Boolean, default=False, nullable=False, index=True)
    malicious_signal = Column(String(32), default="")
    malicious_reason = Column(Text, default="")
    malicious_evidence = Column(Text, default="")

    # Which container image this came out of, when it did not come out of a
    # manifest.  Blank for everything found in a checkout.
    image_ref = Column(String(500), default="")
    # Whether the build patches that image after pulling it.
    #
    # A base image is scanned as its registry publishes it, because nothing
    # here builds anything, so a Dockerfile that upgrades three lines below its
    # FROM produces findings about packages the shipped image does not have.
    # This does not remove them: the advisory is true of the image that was
    # read, and an upgrade only moves packages as far as the archive had got on
    # the day of the build.  It moves the finding down the queue and says why.
    base_upgraded = Column(Boolean, default=False, nullable=False)
    # Which Dockerfile asked for that image.
    #
    # The scanner has walked the repository for Dockerfiles since images were
    # first read, has to know which one a base came from to decide whether the
    # build patches it, and writes the path into every one of these findings.
    # It was thrown away here.  So the page could say a vulnerable package
    # arrived in a base image, say that the build upgrades it, and offer no way
    # to reach the file doing either, which is the first thing anybody asks.
    dockerfile = Column(String(320), default="")

    reachability = Column(String(16), default="", index=True)
    reachability_reason = Column(Text, default="")
    # Asked for by name in a manifest, or pulled in by something else.
    dependency_direct = Column(String(16), default="")
    # Whether it ships.  A test framework is a real vulnerability in nothing.
    dependency_scope = Column(String(16), default="")

    # Code findings only.
    # What the engine thought of its own rule.
    #
    # Semgrep tags every rule with these, and a great many of its rules are
    # audit grade: p/security-audit exists to say "a person should look at
    # this", not "this is a bug".  The scanner has always extracted them and
    # the database used to drop them on the floor, so every finding arrived
    # looking equally certain and each one needed its own exception.
    # What the fidelity pass made of it: review, third_party, advisory or
    # not_applicable.  Blank for anything scanned before there was one.
    # What the engine graded it, kept when this organization says otherwise.
    engine_severity = Column(String(16), default="")

    triage = Column(String(16), default="", index=True)
    triage_reason = Column(Text, default="")

    confidence = Column(String(16), default="", index=True)

    # The two halves of what a severity is standing in for.
    #
    # A severity says both that this would hurt and that somebody could do it,
    # and a rule matching a line is only entitled to an opinion about the
    # first.  These are worked out per finding by `risk.py`: impact from what
    # the system holds, likelihood from the evidence there is.  Indexed because
    # "high impact and happening now" is the shortest useful list in the
    # product and somebody will want to filter on it.
    #
    # Nothing here changes `severity`.  A grade is a decision, and where these
    # two disagree with it the recommendation says so and waits to be accepted.
    impact = Column(String(16), default="", index=True)
    likelihood = Column(String(16), default="", index=True)
    # Why each reads the way it does.  A grade with nothing behind it asks to
    # be trusted and offers nothing to check, which is the failure this file
    # already avoids everywhere else.
    impact_reason = Column(Text, default="")
    likelihood_reason = Column(Text, default="")

    # What the engine said about its own rule, kept the way `engine_severity`
    # keeps the grade.  semgrep publishes an impact and a likelihood per rule;
    # both are statements about the rule in the abstract rather than about this
    # system, which is exactly why the columns above exist.  Kept so somebody
    # can see that the rule claimed one thing and the system said another.
    engine_impact = Column(String(16), default="")
    engine_likelihood = Column(String(16), default="")

    # Where this sits in the queue, 1 to 100.  Stored because sorting four
    # thousand findings by it is a job for the database, and worked out from
    # the two columns above plus whatever is genuinely numeric about this one.
    #
    # The band it sits in is the grade those two axes come to, so the number
    # and the word can never disagree.  Nothing sorts below its band because
    # nobody has looked at it yet: an unexamined finding sits in the middle of
    # its band, never at the bottom.
    risk_score = Column(Integer, default=0, index=True)
    # Whether the number is backed by somebody proving this finding, or worked
    # out from the rule and the advisory data.  Beside the score rather than
    # inside it: two findings can deserve the same place in the queue while one
    # is proved and one is guessed, and that difference is the reader's to make
    # use of, not ours to average away.
    risk_evidence = Column(String(16), default="", index=True)

    cwe = Column(String(255), default="")
    owasp = Column(String(255), default="")

    # Text rather than a long varchar, and the reason is the table rather
    # than the column.
    #
    # MariaDB caps a row at 65,535 bytes counting every varchar in full, and
    # this table had grown to within a thousand of it.  The next column added
    # failed with a message about row size that says nothing about which
    # columns are to blame.  A TEXT is stored away from the row and counts
    # about twenty bytes toward that ceiling instead of eight thousand, so
    # moving the two link columns reclaims most of the headroom.
    #
    # These two are the right ones to move: they are read to put a link on a
    # page and are never grouped, filtered or indexed, which is what a varchar
    # would buy.
    url = Column(Text, default="")
    commit_sha = Column(String(64), default="")
    commit_url = Column(Text, default="")
    author_name = Column(String(255), default="")
    author_email = Column(String(255), default="")
    author_login = Column(String(255), default="")
    committed_at = Column(DateTime(timezone=True))

    first_found_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    last_found_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    resolved_at = Column(DateTime(timezone=True))
    # When the state, grade, exception or triage last changed.  Set by the
    # before_flush hook at the bottom of this file, so nothing has to remember
    # to.  A system that mirrors findings asks for what changed since its last
    # read instead of reading everything again.  Blank on rows nothing has
    # touched since the column arrived; those read as first_found_at.
    updated_at = Column(DateTime(timezone=True), index=True)

    # What set the grade that stands, written by ingest: engine, org_rule,
    # built_in_rule, kev_raise, reach_unlikely, base_image, not_applicable,
    # expired_secret, encrypted_secret, ai_validation, learned_rule or custom.
    # The API checks it against the live person and AI grades before saying
    # it, since those can change between scans.
    severity_source = Column(String(16), default="")
    # The SeverityRule behind an org_rule grade.
    severity_rule_id = Column(Integer)

    # Advisory details the scanner already sends.  Dependencies only.  Text
    # for the vector because nothing filters on it and this table is near
    # the row size ceiling.  The KEV dates are as CISA writes them.
    cvss_vector = Column(Text, default="")
    kev_added = Column(String(10), default="")
    kev_due_date = Column(String(10), default="")
    kev_ransomware = Column(Boolean, default=False, nullable=False)

    repo = relationship("Repository", back_populates="findings")
    waiver = relationship("Waiver", back_populates="finding", uselist=False,
                          cascade="all, delete-orphan")


class Certification(Base):
    """A security review of one branch of one repository, and when it lapses.

    Somebody in security reads a codebase, finds nothing they consider unsafe,
    and says so.  That is a real and useful statement, and until now there was
    nowhere to put it: the reviewer's conclusion lived in a ticket somewhere
    and the tool went on showing the same list to the next person.

    It is also the most dangerous thing in this schema, because a green badge
    is read as "this is fine" by everybody who sees it and almost nobody will
    check what it was based on.  So it is deliberately narrow.

    It certifies a branch, not a repository.  The same code on main and on a
    six month old release branch are different code, and a review of one says
    nothing about the other.

    It certifies a moment, not a state.  The commit that was reviewed is
    recorded, so a certification can be shown as describing code that has since
    moved on rather than quietly continuing to vouch for whatever was pushed
    after it.

    It expires, and the date is required.  A review with no end date is a claim
    that nothing will ever change, which is not a claim anybody means to make.

    And it is never a filter.  Nothing here removes a finding, changes a grade
    or keeps anything out of a report: a certified repository that starts
    producing criticals shows exactly the criticals it produces, next to a
    badge that says the review is now out of date.  A certification that could
    hide a finding would be a way of turning one person's confidence into
    everybody else's blind spot.
    """

    __tablename__ = "certifications"
    __table_args__ = (
        UniqueConstraint("repository", "branch", name="uq_certification"),
    )

    id = Column(Integer, primary_key=True)
    repository = Column(String(320), nullable=False, index=True)
    branch = Column(String(255), nullable=False, default="")

    # What was reviewed and what the reviewer concluded.  Required, because a
    # badge whose only content is that somebody clicked a button cannot be
    # argued with by the next person who has to rely on it.
    note = Column(Text, default="")
    # The head this was reviewed at.  What makes staleness detectable rather
    # than assumed.
    commit_sha = Column(String(64), default="")

    certified_by = Column(String(120), default="")
    certified_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)

    # Written by a scan rather than by a person.  A branch a completed scan
    # found nothing worth reading on gets one of these, and it says so
    # everywhere it is shown, because "nobody has anything to report" and
    # "somebody read this" are two different claims and only one of them is a
    # review.  It also decides what the next scan may touch: an automatic one
    # is refreshed or left behind as the code moves, and a person's is never
    # overwritten by a machine.
    automatic = Column(Boolean, default=False, nullable=False)

    # Withdrawing one is not deleting it.  The record that somebody certified
    # this in March, and that somebody else took it back in June, is the part
    # an auditor asks about.
    revoked_at = Column(DateTime(timezone=True))
    revoked_by = Column(String(120), default="")
    revoked_reason = Column(Text, default="")

    def live(self, now: datetime = None) -> bool:
        now = now or utcnow()
        if self.revoked_at is not None:
            return False
        expires = self.expires_at
        # SQLite returns these naive whatever the column says.
        if expires is not None and expires.tzinfo is None:
            expires = expires.replace(tzinfo=timezone.utc)
        return bool(expires and expires > now)


class CertificationExemption(Base):
    """A branch nobody is expected to sign off, and why.

    Separate from Certification on purpose.  A certification is a review: it
    names a commit, it expires, and it goes stale when somebody pushes.  This
    is none of those things.  It says a sign off was never going to be asked
    for here, which is a statement about the branch rather than about anybody
    having read it, and folding it into the other table would leave four of
    that table's columns meaningless and every rule in `status` needing to be
    skipped before it ran.

    It is deliberately not a way to make a branch look reviewed.  Nothing here
    certifies anything, nothing turns green, and a finding on an exempted
    branch is reported exactly as it would be otherwise.  All it changes is
    that the branch stops being counted as coverage somebody still owes, which
    is the whole reason for it: a denominator that includes branches nobody
    intends to review measures the wrong thing and gets ignored.

    A reason is required.  "Not applicable" with nothing after it is the kind
    of record that is impossible to review later, and this one is written by
    an administrator about work that will now never be done.
    """

    __tablename__ = "certification_exemptions"
    __table_args__ = (
        UniqueConstraint("repository", "branch", name="uq_cert_exempt"),
    )

    id = Column(Integer, primary_key=True)
    repository = Column(String(320), nullable=False, index=True)
    branch = Column(String(255), nullable=False, default="")
    reason = Column(Text, nullable=False, default="")
    marked_by = Column(String(120), default="")
    marked_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class Waiver(Base):
    """An exception on a finding.

    Developers can ask for one on a repo they own.  Only an admin can approve
    it.  Once approved, the finding drops out of vulnerabilities.json and
    vulnerabilities.csv completely, because the whole point is that another
    tool reads those files.  A request on its own changes nothing on disk.
    """

    __tablename__ = "waivers"

    id = Column(Integer, primary_key=True)
    finding_id = Column(Integer, ForeignKey("findings.id", ondelete="CASCADE"),
                        nullable=False, unique=True, index=True)

    status = Column(Enum(WaiverStatus), nullable=False,
                    default=WaiverStatus.REQUESTED, index=True)

    reason = Column(Text, nullable=False)
    ticket = Column(String(120), default="")
    # What kind of exception.  Empty is an accepted risk.  "not_deployed" says
    # the code is on a branch or in a repository that never ships, which an
    # admin may answer by approving this or by narrowing the scan scope.
    # Never on a credential: a key works wherever it was pushed.
    category = Column(String(32), default="")
    # The finding's grade when this was asked for.  A later scan can grade it
    # down, and then the exception may no longer be needed.
    severity_asked = Column(String(16), default="")

    requested_by = Column(String(120), nullable=False)
    requested_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    # No open ended exceptions.  When this passes the finding comes back.
    expires_at = Column(DateTime(timezone=True), nullable=False, index=True)

    decided_by = Column(String(120), default="")
    decided_at = Column(DateTime(timezone=True))
    decision_note = Column(Text, default="")
    # The id another system keeps this under, like ctem:<uuid>.  Set through
    # the API so that system can find, revoke or renew its own exceptions.
    # Not unique: one decision over there can cover many findings here.
    external_ref = Column(String(64), default="", index=True)

    finding = relationship("Finding", back_populates="waiver")

    def active(self, now: datetime = None) -> bool:
        """True only when an admin approved it and it has not run out."""
        if self.status != WaiverStatus.APPROVED:
            return False
        now = now or utcnow()
        expires = self.expires_at
        if expires is not None and expires.tzinfo is None:
            expires = expires.replace(tzinfo=timezone.utc)
        return expires > now

    @property
    def pending(self) -> bool:
        return self.status == WaiverStatus.REQUESTED


class FindingAnalysis(Base):
    """What a language model said about one finding, when somebody asked.

    Kept, rather than shown once and thrown away, because the question it
    answers is the one an exception is argued from, and an argument somebody
    cannot go back and read is not much of a record.  Every one is kept: the
    newest leads, and an older one stays readable beside it, because a model
    that changed its mind is worth knowing about.

    It never moves anything.  The grade, the state and the waiver are all
    decisions with a person's name on them, and this has a model's.

    The code that was sent is not stored.  This table would otherwise be the
    only place in the database holding source, which is a change in what the
    database is that nobody asked for.  What is kept is a list of where the
    evidence came from, so somebody can see what went out without it being
    copied in.
    """

    __tablename__ = "finding_analyses"

    id = Column(Integer, primary_key=True)
    finding_id = Column(Integer, ForeignKey("findings.id", ondelete="CASCADE"),
                        nullable=False, index=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    created_by = Column(String(120), nullable=False, default="")

    provider = Column(String(32), nullable=False, default="")
    # Whichever model actually answered, which a fallback can make different
    # from the one asked for.
    model = Column(String(120), nullable=False, default="")

    # Read off the answer's first lines, so the page can badge it.  Empty when
    # the model did not say one in the shape it was asked for.
    rating = Column(String(32), default="")
    confidence = Column(String(16), default="")
    content = Column(LONG_JSON, nullable=False, default="")

    # JSON list of sentences, one per piece of evidence that went out.
    sources = Column(Text, default="")
    code_included = Column(Boolean, default=False)

    input_tokens = Column(Integer, default=0)
    output_tokens = Column(Integer, default=0)
    duration_ms = Column(Integer, default=0)


class GradeBasis(Base):
    """What a grade decision on one finding was made against.

    A person who regraded a finding, or a model that validated it, read some
    particular code.  The same code on the next scan is the same decision, and
    redoing it is the work nobody wants.  Different code is not: a regrade made
    against a line that has since been rewritten is an opinion about something
    that is no longer there, so it is lifted and the finding says why.

    One row per finding and source ("person" or "ai").  The basis is a digest
    of what the decision looked at: the flagged lines for code and
    configuration, the version and advisory for a package.  Credentials have
    none, because a secret's identity is the secret.

    A lifted decision is kept here, not erased, so the page can say what was
    decided, by whom, and that the code it was about changed.
    """

    __tablename__ = "grade_basis"
    __table_args__ = (UniqueConstraint("finding_id", "source", name="uq_grade_basis"),)

    id = Column(Integer, primary_key=True)
    finding_id = Column(Integer, ForeignKey("findings.id", ondelete="CASCADE"),
                        nullable=False, index=True)
    source = Column(String(16), nullable=False, default="person")
    basis = Column(String(64), nullable=False, default="")
    recorded_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    # Filled when a scan saw different code and the decision stopped standing.
    lifted_at = Column(DateTime(timezone=True))
    lifted_severity = Column(String(16), default="")
    lifted_reason = Column(Text, default="")
    lifted_by = Column(String(120), default="")


class AIGrade(Base):
    """The grade a model's validation, or a rule learned from one, gave a finding.

    Only ever lower than what the scanner said, never on a credential or a
    known exploited package, and always under a person's own regrade.  Kept
    apart from custom_severity so it reads as the model's call and a person
    can overrule it.
    """

    __tablename__ = "finding_ai_grades"

    id = Column(Integer, primary_key=True)
    finding_id = Column(Integer, ForeignKey("findings.id", ondelete="CASCADE"),
                        nullable=False, unique=True, index=True)
    severity = Column(Enum(Severity), nullable=False)
    was = Column(String(16), default="")
    reason = Column(Text, default="")
    # "analysis" when a model answered for this finding, "rule" when a rule
    # learned from another answer did, at no cost.
    source = Column(String(16), nullable=False, default="analysis")
    analysis_id = Column(Integer)
    rule_id = Column(Integer, index=True)
    model = Column(String(120), default="")
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    created_by = Column(String(120), default="")


class LearnedRule(Base):
    """What one AI validation taught the scanner, so it is never paid for twice.

    A model reads a finding and says why it is lower than graded.  The reason
    usually covers more than the one line: every v-html in a component that
    goes through the same sanitizer, every advisory on a package that only a
    build tool pulls in.  The model is asked for that pattern as narrowly as
    the evidence supports, and it is kept here as a deterministic matcher plus
    a synthetic test: the finding it came from must match and grade the same,
    and findings a model refused to lower must not match.

    Scope is the repository it was learned in.  Applying it everywhere is a
    person's decision, recorded in global_accepted_by.
    """

    __tablename__ = "learned_rules"

    id = Column(Integer, primary_key=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    created_by = Column(String(120), default="")
    repository = Column(String(320), nullable=False, default="", index=True)
    kind = Column(String(16), nullable=False, default="")
    rule = Column(String(255), default="", index=True)
    package = Column(String(255), default="")
    advisory = Column(String(64), default="")
    path_glob = Column(String(512), default="")
    code_contains = Column(Text, default="")
    severity = Column(Enum(Severity), nullable=False)
    reason = Column(Text, default="")
    model = Column(String(120), default="")
    source_finding_id = Column(Integer)
    source_analysis_id = Column(Integer)
    # The synthetic test, as JSON: {"expect": severity, "positive": [facts],
    # "negative": [facts]}.
    fixture = Column(LONG_JSON, default="")
    global_accepted_by = Column(String(120), default="")
    global_accepted_at = Column(DateTime(timezone=True))
    retired_at = Column(DateTime(timezone=True))
    retired_by = Column(String(120), default="")
    retired_reason = Column(Text, default="")
    hits = Column(Integer, default=0)
    last_hit_at = Column(DateTime(timezone=True))


class TrendPoint(Base):
    """What one branch of one repository looked like on one day.

    The grain is the finest thing anybody can filter to, and that is the whole
    design.  Storing a row per scope instead, one for everything and one per
    organization, reads faster and has to be rebuilt the first time somebody
    wants a filter nobody thought of.  At this grain every filter is a sum:
    an organization is the sum of its repositories, everything is the sum of
    the lot, and a branch is one row.

    Two kinds of row live here and the difference is on the row, because it
    matters and is not visible otherwise.

    A snapshot is written after a scan and is exactly what the database held.

    A reconstruction is worked out afterwards from when findings were first
    seen and when they were resolved, which is the only way to have any
    history at all before this table existed.  Its counts are right.  Its
    severities are today's severities applied backwards, so a finding regraded
    this morning looks in a reconstruction as though it always had that grade.
    The chart marks where reconstruction ends, because the bands either side
    of that line do not mean quite the same thing and a continuous line would
    say they do.
    """

    __tablename__ = "trend_points"
    __table_args__ = (
        # One row per branch per day per kind of record.  Not per connection:
        # a repository can be reachable through two of them and is still one
        # branch.  Source is in the key so a reconstruction and a real record
        # of the same day can sit side by side while one replaces the other,
        # rather than the insert failing halfway through.
        UniqueConstraint("day", "repository", "branch", "source",
                         name="uq_trend_day"),
        Index("ix_trend_day_org", "day", "organization"),
    )

    id = Column(Integer, primary_key=True)
    day = Column(DateTime, nullable=False, index=True)

    organization = Column(String(255), default="", index=True)
    repository = Column(String(320), default="", index=True)
    branch = Column(String(255), default="", index=True)
    connection = Column(String(120), default="", index=True)

    # Advisories, which is one row per finding.
    critical = Column(Integer, default=0)
    high = Column(Integer, default=0)
    medium = Column(Integer, default=0)
    low = Column(Integer, default=0)
    info = Column(Integer, default=0)
    unknown = Column(Integer, default=0)
    findings_total = Column(Integer, default=0)

    # Actions, which is one row per upgrade, counted the same way the findings
    # list and the dashboard count them.  Both are kept because the chart
    # offers both and switching basis halfway through a history would be worse
    # than not offering it.
    actions_critical = Column(Integer, default=0)
    actions_high = Column(Integer, default=0)
    actions_medium = Column(Integer, default=0)
    actions_low = Column(Integer, default=0)
    actions_info = Column(Integer, default=0)
    actions_unknown = Column(Integer, default=0)
    actions_total = Column(Integer, default=0)

    # Where the security sign off for this branch stood that day.
    certification = Column(String(16), default="")

    # snapshot or reconstructed.  See the note above.
    source = Column(String(16), default="snapshot", index=True)
    written_at = Column(DateTime, default=utcnow)


class ScanRun(Base):
    __tablename__ = "scan_runs"

    id = Column(Integer, primary_key=True)
    started_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    finished_at = Column(DateTime(timezone=True))
    status = Column(String(32), default="running", index=True)

    triggered_by = Column(String(120), default="")
    trigger = Column(String(32), default="manual")
    scope = Column(Text, default="")
    connection = Column(String(120), default="")

    repositories = Column(Integer, default=0)
    # Scanned is not the same as in scope.  A repository that failed or was
    # skipped used to disappear without trace, and a scan that quietly covered
    # nine of ten repositories reads exactly like one that covered all ten.
    repositories_failed = Column(Integer, default=0)
    repositories_skipped = Column(Integer, default=0)
    # Stopped part way, with what it had already found kept.  Its own count
    # because it is not the same claim as either of the two above: some of the
    # repository was examined and the rest was not, and the report says which
    # passes finished.
    repositories_partial = Column(Integer, default=0)
    # Skipped because no branch moved since a matching full scan.
    repositories_unchanged = Column(Integer, default=0)
    branches = Column(Integer, default=0)
    findings_new = Column(Integer, default=0)
    findings_updated = Column(Integer, default=0)
    findings_resolved = Column(Integer, default=0)

    exit_code = Column(Integer)
    log_excerpt = Column(Text, default="")
    # One sentence saying what went wrong, for the Scans page.  The excerpt
    # underneath it is forty lines of scanner output, which answers the
    # question eventually; this answers it at a glance.
    failure_reason = Column(String(400), default="")


class GateRun(Base):
    """One pull request gate check: what was asked, and what it said.

    Nothing a gate finds becomes a Finding.  A PR that never merges should not
    leave work behind for anybody, and the nightly scan files whatever does
    merge.  What is kept is the record: who asked about which commits, under
    which policy, and which findings blocked or were let through on an
    exception.  The code itself is never stored.
    """

    __tablename__ = "gate_runs"

    id = Column(Integer, primary_key=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False,
                        index=True)
    started_at = Column(DateTime(timezone=True))
    finished_at = Column(DateTime(timezone=True))
    # queued, running, done or error.
    status = Column(String(16), nullable=False, default="queued", index=True)

    repo_id = Column(Integer, ForeignKey("repositories.id", ondelete="SET NULL"),
                     nullable=True, index=True)
    repository = Column(String(320), nullable=False, default="", index=True)
    pull_request = Column(Integer)
    base_sha = Column(String(64), nullable=False, default="")
    head_sha = Column(String(64), nullable=False, default="")
    merge_base = Column(String(64), default="")

    caller = Column(String(120), nullable=False, default="")
    token_id = Column(Integer)
    requested_mode = Column(String(16), default="")
    mode = Column(String(16), default="")
    policy_version = Column(String(64), default="")

    # pass, warn, fail or error.  would_block is the monitor mode number: the
    # run passed, and enforcing would have failed it.
    verdict = Column(String(8), default="", index=True)
    would_block = Column(Boolean, default=False, nullable=False, index=True)
    fail_closed = Column(Boolean, default=False, nullable=False)

    counts = Column(LONG_JSON, default="")
    blocking = Column(LONG_JSON, default="")
    warnings = Column(LONG_JSON, default="")
    exceptions_applied = Column(LONG_JSON, default="")
    # The new findings as SARIF, which is what the CI job uploads.  Messages
    # and masked previews only, the same as any SARIF file this tool writes.
    sarif = Column(LONG_JSON, default="")

    duration_ms = Column(Integer)
    error = Column(String(400), default="")


class Schedule(Base):
    """Cron entries.  One for scans, one for refreshing the vulnerability feeds."""

    __tablename__ = "schedules"

    id = Column(Integer, primary_key=True)
    name = Column(String(120), nullable=False, unique=True)
    kind = Column(String(32), nullable=False, default="scan")
    cron = Column(String(120), nullable=False)
    enabled = Column(Boolean, default=True, nullable=False)

    scope_orgs = Column(Text, default="")
    scope_repos = Column(Text, default="")

    last_run_at = Column(DateTime(timezone=True))
    last_status = Column(String(32), default="")
    next_run_at = Column(DateTime(timezone=True))

    created_by = Column(String(120), default="")
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class SeverityRule(Base):
    """What a finding is worth here, rather than what the engine guessed.

    A scanner grades a rule once, for everybody.  plaintext-http-link is a
    medium in the abstract; a plain HTTP link to an image on a marketing page
    is not a medium in most places, and an organization that says so is not
    wrong.  Severity is a statement about your risk, so you get to make it.

    Matches a rule by name, or a CWE the finding carries.  The engine's own
    grade is kept beside the new one: an override is a decision somebody made,
    and decisions are worth being able to read back.
    """

    __tablename__ = "severity_rules"

    id = Column(Integer, primary_key=True)
    # Which field the first condition reads: rule, cwe, kind, state, value or
    # exposure.  Named match_type since before there were others.
    match_type = Column(String(16), default="rule", nullable=False)
    pattern = Column(String(200), nullable=False, index=True)
    severity = Column(Enum(Severity), nullable=False)
    reason = Column(Text, default="")

    # The rest of the conditions, as [{"field": "state", "value": "open"}].
    #
    # A grade is often a statement about a combination rather than about one
    # field.  "A credential that only ever existed in git history is a medium"
    # is three conditions and one decision, and written as three separate
    # overrides it is not the same rule: each of them would fire on its own
    # and regrade findings nobody meant to touch.
    #
    # The first condition stays in match_type and pattern.  Splitting it out
    # would mean rewriting every row that already exists, and this way a rule
    # with nothing in here behaves exactly as it did before.
    conditions = Column(LONG_JSON, default="[]")
    # "all" means every condition has to hold, "any" means one of them does.
    combine = Column(String(8), default="all", nullable=False)

    # Where this override stops applying.
    #
    # Saying "a plain HTTP link is low here" is reasonable for a brochure site
    # and wrong for the system holding cardholder data.  Naming the tags it
    # does not cover means the exception can be broad without being careless:
    # the finding keeps its real severity exactly where it matters.
    unless_sensitivity = Column(String(400), default="")

    created_by = Column(String(120), default="")
    created_at = Column(DateTime, default=utcnow)
    # Past this the grade stops applying, so a declared intent such as a
    # training lab is looked at again.  Empty is forever.
    expires_at = Column(DateTime(timezone=True), nullable=True)


class ApiToken(Base):
    """A credential for something that is not a browser.

    Everything else here signs in with a password, a second factor and a
    cookie.  An editor plugin cannot do any of that, so it gets one of these.

    Only the hash is kept, the same way a password is, so the table is worth
    nothing to somebody who reads it.  The first few characters are stored in
    the clear as well, purely so the page can show which token a row is without
    being able to reconstruct it.

    Scopes are deliberately thin.  A token can ask for a review, read the
    rules, read its owner's own findings, SBOMs and trends, and ask for an
    exception.  Nothing here can change a setting, approve an exception or
    read a finding from another team's repository, because a credential that
    lives on a laptop is the one most likely to walk.
    """

    __tablename__ = "api_tokens"

    id = Column(Integer, primary_key=True)
    name = Column(String(120), nullable=False)
    token_hash = Column(String(128), nullable=False, unique=True, index=True)
    # Enough to recognize a row by, not enough to use.
    prefix = Column(String(16), default="")

    # Whose it is.  A token is that person, with less of them: a request made
    # with it sees the repositories they were given and nothing else, so a
    # developer's token cannot read another team's work even though the
    # endpoint it calls is the same one.
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"),
                     nullable=False, index=True)

    # Comma separated.  "review" posts code to be looked at, "rules" reads the
    # triage rules and exclusions so a client can cache them.
    scopes = Column(String(200), default="review,rules")

    created_by = Column(String(120), default="")
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    expires_at = Column(DateTime(timezone=True))
    revoked_at = Column(DateTime(timezone=True))
    last_used_at = Column(DateTime(timezone=True))
    last_used_ip = Column(String(64), default="")
    uses = Column(Integer, default=0)

    def live(self, now=None) -> bool:
        if self.revoked_at is not None:
            return False
        if self.expires_at is None:
            return True
        moment = now or utcnow()
        # SQLite hands these back without a zone whatever the column says, and
        # comparing one of those to an aware datetime raises rather than
        # returning false.  The same fix Exclusion.live carries.
        expires = self.expires_at
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=timezone.utc)
        return expires >= moment

    def may(self, scope: str) -> bool:
        return scope in {s.strip() for s in (self.scopes or "").split(",")}

    def __repr__(self) -> str:
        return f"<ApiToken {self.name}>"


class RepoAccess(Base):
    """Who can reach a repository, and what that lets them do.

    One row per person per repository.  The permission is the effective one:
    GitHub works out the highest of whatever the organization grants everybody,
    whatever a team the person is on grants, and anything granted to them
    directly, and reports the answer.  We keep the answer and the route.

    This is the blast radius.  If somebody's account is taken, this table says
    what the person holding it can now reach, which is a different and more
    useful question than what any one repository allows.
    """

    __tablename__ = "repo_access"

    id = Column(Integer, primary_key=True)
    organization = Column(String(255), nullable=False, index=True)
    repository = Column(String(320), nullable=False, index=True)
    login = Column(String(255), nullable=False, index=True)

    # read, triage, write, maintain or admin.
    permission = Column(String(16), default="read", nullable=False)
    # "direct" if granted to them by name, "inherited" through the org or a team.
    affiliation = Column(String(16), default="inherited")

    # A person from outside the organization, given access to this one
    # repository.  Worth its own column because it is the shortest question an
    # auditor asks.
    outside_collaborator = Column(Boolean, default=False, nullable=False)
    # "User" or "Bot".  A service account is a User with nobody reading its
    # mail, so the report separates them by name as well as by type.
    account_type = Column(String(16), default="User")
    site_admin = Column(Boolean, default=False, nullable=False)
    html_url = Column(String(500), default="")

    connection = Column(String(120), default="", index=True)
    seen_at = Column(DateTime, default=utcnow, nullable=False)

    __table_args__ = (
        UniqueConstraint("repository", "login", name="uq_repo_access"),
        Index("ix_access_org_login", "organization", "login"),
    )

    def __repr__(self) -> str:
        return f"<RepoAccess {self.login}@{self.repository}={self.permission}>"


class Component(Base):
    """Every piece of software in the estate, and where it sits.

    One row per package per branch per repository, read straight out of the
    SBOM a scan produces.  This is deliberately not the findings table.  A
    finding exists because somebody published an advisory; a component exists
    because it is there.  The question this answers is the one that gets asked
    at nine in the morning after a package is announced as compromised: is that
    version anywhere in our code, and which team has to move.

    A compromised release usually has no CVE for days, so a table built from
    advisories cannot answer it at all.  This one can, because it never asked
    whether the package was interesting.

    The branch matters as much as the repository.  A release branch routinely
    pins a version the default branch has already moved off, so "we upgraded
    that" is only true of the branch somebody checked.
    """

    __tablename__ = "components"

    id = Column(Integer, primary_key=True)

    organization = Column(String(255), default="", index=True)
    repository = Column(String(320), nullable=False, index=True)
    branch = Column(String(255), default="", index=True)
    connection = Column(String(120), default="", index=True)

    # The package as the SBOM names it.  `name` is what somebody types into
    # the search box, so it is indexed and it is the unqualified name: an npm
    # scope stays on the front of it because that is how people say it.
    name = Column(String(512), nullable=False, index=True)
    version = Column(String(128), default="", index=True)
    # npm, pypi, maven, nuget, golang, gem and so on, taken from the purl type
    # so there is one spelling rather than the four the engines each use.
    ecosystem = Column(String(64), default="", index=True)
    # The whole package URL, which is the identifier anything else will quote
    # at us.  Long, because a maven coordinate with qualifiers is long.
    purl = Column(String(1024), default="")
    # library, application, framework, operating-system, file.
    kind = Column(String(32), default="library")
    # Comma separated, because a package can be dual licensed and picking one
    # would be inventing the answer.  Empty means the SBOM did not say, which
    # is not the same as public domain.
    licenses = Column(String(500), default="", index=True)
    cpe = Column(String(500), default="")

    # A hash of the purl.  The purl itself is far too long for a unique key
    # and MySQL will not have it, so the key is over the hash.
    purl_key = Column(String(64), nullable=False, default="")

    first_seen_at = Column(DateTime, default=utcnow, nullable=False)
    last_seen_at = Column(DateTime, default=utcnow, nullable=False, index=True)

    __table_args__ = (
        # One row per package per place.  A rescan updates rather than
        # doubling, and a purl is what makes two rows the same package: it
        # carries the type, the namespace, the name and the version at once.
        UniqueConstraint("repository", "branch", "purl_key",
                         name="uq_component_place"),
        Index("ix_component_name", "name", "version"),
        Index("ix_component_where", "organization", "repository"),
    )

    def __repr__(self) -> str:
        return f"<Component {self.name}@{self.version} in {self.repository}>"


class TriageRule(Base):
    """What the scanner treats as a placeholder rather than a credential.

    Triage is the step between finding a candidate and reporting it: a value
    that matches one of these is an example somebody wrote down, not a key
    somebody leaked, and it never reaches the report.

    Two kinds.  A `value` rule is matched against the credential itself, which
    is why nothing here can be shown against what is already in the database:
    cleartext exists only inside a scan run, and by the time a finding lands it
    is a hash and a redacted preview.  A `path` rule is matched against the
    file, which is stored, so that one can be.

    The rules this tool ships are not in this table.  They are the tool's
    opinion and they live in scanner_defaults, the same way the seeded rule
    mutes do; a row here is a decision somebody made, which is either a rule of
    their own or a shipped one they turned off.  That is what makes restoring
    the defaults a matter of deleting rows rather than trying to remember what
    the defaults were.
    """

    __tablename__ = "triage_rules"

    id = Column(Integer, primary_key=True)
    # "value" for the credential itself, "path" for the file it sits in.
    target = Column(String(8), default="value", nullable=False)
    # A regular expression, read by the scanner, which is jq.  Not every
    # pattern jq accepts is one python accepts, so these are never compiled
    # here: \x{2026} is valid Oniguruma and a syntax error in python's re.
    pattern = Column(String(500), nullable=False)
    reason = Column(Text, default="")
    enabled = Column(Boolean, default=True, nullable=False)
    # A row standing in for one of the shipped rules, so it can be turned off
    # without anybody having to edit the source to do it.
    shipped = Column(Boolean, default=False, nullable=False)
    created_by = Column(String(120), default="")
    created_at = Column(DateTime, default=utcnow)

    __table_args__ = (
        UniqueConstraint("target", "pattern", name="uq_triage_rule"),
    )

    def __repr__(self) -> str:
        return f"<TriageRule {self.target}:{self.pattern}>"


class RuleMute(Base):
    """A request to set a rule aside, and who agreed to it.

    Muting a rule is the same kind of decision as approving an exception: it
    stops a class of finding reaching anybody.  The difference is that an
    exception covers one finding and this covers every one the rule will ever
    produce, which is precisely why it should not be one person's quiet
    decision on a Friday afternoon.

    So it is asked for and then approved, by somebody else, and both halves are
    on the record.  Unmuting needs no approval at all: showing more findings is
    never the dangerous direction.
    """

    __tablename__ = "rule_mutes"

    id = Column(Integer, primary_key=True)
    rule = Column(String(200), nullable=False, index=True)
    reason = Column(Text, default="")

    # requested, approved, rejected, revoked
    status = Column(String(16), default="requested", nullable=False, index=True)

    requested_by = Column(String(120), default="")
    requested_at = Column(DateTime, default=utcnow)
    decided_by = Column(String(120), default="")
    decided_at = Column(DateTime)


class Connection(Base):
    """One hosting account, with its own credential.

    A fine grained GitHub token only ever reaches one resource owner, so an
    estate spread across several organizations needs a token for each.  One row
    per token, each with a name somebody chose, and every finding records which
    one it came from.  A GitLab token is usually the other way round and covers
    a whole instance, so one row is often all it takes.

    The credential is encrypted the same way the settings are.  Nothing here is
    written to a file, ever.
    """

    __tablename__ = "connections"

    id = Column(Integer, primary_key=True)
    name = Column(String(120), nullable=False, unique=True, index=True)
    enabled = Column(Boolean, default=True, nullable=False)

    # github, gitlab, bitbucket, gitea, forgejo and the rest of what the
    # Connections page offers.  Everything that predates this column is GitHub,
    # which is why that is the default rather than something empty.
    provider = Column(String(16), default="github", nullable=False)

    # Who owns the thing being scanned, and what it holds.
    #
    # A finding's risk is not a property of the code alone.  A plain HTTP link
    # on a brochure site and the same link on a system holding cardholder data
    # are the same rule and different problems, and the only place that
    # difference is known is here.
    application_name = Column(String(200), default="")
    application_owner = Column(String(200), default="")
    technical_owner = Column(String(200), default="")
    # Comma separated: PCI, HIPAA, SOX, Customer Data, CUI, Login, and whatever
    # else an organization needs to say.
    sensitivity = Column(String(400), default="")

    # Who hears about what this account finds, on top of the addresses on the
    # Notifications page.
    #
    # Those addresses are one list for the whole installation, which is the
    # wrong shape as soon as there is more than one application: the team that
    # owns the payment gateway does not want the brochure site's findings, and
    # a security mailbox that gets both learns to filter the sender.  The two
    # owners are already recorded here, so a tick box is all it takes to send
    # each of them the digest for their own account.
    #
    # Off by default, including on every connection that already exists.  A
    # release that starts mailing named people who never asked for it is a
    # release that gets the sender blocked.
    notify_application_owner = Column(Boolean, default=False, nullable=False)
    notify_technical_owner = Column(Boolean, default=False, nullable=False)
    # Anybody else this account's findings should go to.  A rota address, a
    # ticket queue, the vendor who maintains it.  Comma separated.
    notify_extra = Column(String(500), default="")
    # Whether the AI code reasoning pass reads repositories under this
    # account.  On unless somebody turns it off, which is how it behaved
    # before there was a switch.
    ai_reasoning = Column(Boolean, default=True, nullable=False)

    api_url = Column(String(300), default="https://api.github.com")
    web_url = Column(String(300), default="https://github.com")

    auth_method = Column(String(16), default="pat")
    token = Column(Text, default="")
    app_id = Column(String(60), default="")
    app_installation = Column(String(60), default="")
    app_key = Column(Text, default="")

    # Organizations this one covers.  Empty means everything the credential can
    # reach, which for a fine grained token is its one resource owner anyway.
    organizations = Column(Text, default="")
    repositories = Column(Text, default="")

    # Which branches to walk in this account's repositories, one per line.
    #
    # The global branch setting is one rule for the whole estate, which is the
    # wrong shape when one account is a handful of release repositories and the
    # next is thousands of feature branches nobody has touched in a year.  Names
    # or globs, so main, master and release/* all work.  Empty, or a star, means
    # every branch, which is what the setting on the Settings page then decides.
    branches = Column(Text, default="")

    last_checked_at = Column(DateTime(timezone=True))
    last_status = Column(String(32), default="")
    last_detail = Column(Text, default="")

    created_by = Column(String(120), default="")
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    def scope_orgs(self) -> list:
        return [item.strip() for item in (self.organizations or "").split(",")
                if item.strip()]

    def scope_repos(self) -> list:
        return [item.strip() for item in (self.repositories or "").split(",")
                if item.strip()]

    def scope_branches(self) -> list:
        """The branch names and globs this account is limited to.

        Stored one per line because that is how the box is typed into, but a
        comma separated line is what somebody who used the fields above will
        write, so both are read.  An empty list means no limit of its own.
        """
        raw = (self.branches or "").replace("\r", "\n").replace(",", "\n")
        return [item.strip() for item in raw.split("\n") if item.strip()]

    def notify_addresses(self) -> list:
        """Who hears about this account, beyond the installation wide list.

        Each owner only if somebody ticked the box beside them.  An owner
        address is recorded so a question can be sent later, which is not the
        same as agreeing to a nightly message, and treating the one as the
        other would mail a few hundred people on upgrade.
        """
        wanted = []
        if self.notify_application_owner:
            wanted.append(self.application_owner or "")
        if self.notify_technical_owner:
            wanted.append(self.technical_owner or "")
        wanted.append(self.notify_extra or "")

        out = []
        for entry in wanted:
            for part in str(entry).replace(";", ",").split(","):
                address = part.strip()
                # The same person can be both owners, and one of them can also
                # be in the extra list.  Two copies of a message read as two
                # findings.
                #
                # And it has to be an address.  A dash is the word the forms use
                # to clear a field, and a mail server handed one rejects the
                # whole message rather than the one recipient.
                if "@" in address and address not in out:
                    out.append(address)
        return out


class Setting(Base):
    """Everything an admin can change from the Settings page.

    This is where the scan configuration lives.  It used to be a JSON file on
    disk, which meant the name of whatever organization you scan sat in the
    source tree, and anybody who cloned the repo got it.  Now the file is
    generated from these rows at scan time and thrown away afterward.

    Values are JSON so a setting can be a list or a number without a second
    column saying which.  Anything marked secret is encrypted with the app key.
    """

    __tablename__ = "settings"

    id = Column(Integer, primary_key=True)
    key = Column(String(120), nullable=False, unique=True, index=True)
    value = Column(Text, default="")
    is_secret = Column(Boolean, default=False, nullable=False)

    updated_by = Column(String(120), default="")
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class Exclusion(Base):
    """A finding somebody reviewed and accepted, kept in the database.

    This used to be a CSV you edited by hand.  It is a table now for the same
    reason the settings are: the file had real repository names in it, and
    those do not belong in a source tree.  The scanner still wants a CSV, so we
    write one into a temp directory when a scan starts.

    Nothing is deleted by an exclusion.  The finding moves to an excluded list
    with the reason and who signed it off, so the decision stays auditable.
    """

    __tablename__ = "exclusions"

    id = Column(Integer, primary_key=True)

    # secret, code, vuln, or any
    kind = Column(String(16), default="any", nullable=False, index=True)
    organization = Column(String(255), default="*")
    repository = Column(String(320), default="*")
    path = Column(String(1024), default="*")
    rule = Column(String(255), default="*")
    fingerprint = Column(String(128), default="")

    # Where this exclusion stops applying.
    #
    # An exclusion hides a finding outright, which is a fair decision about a
    # brochure site and a careless one about the system holding cardholder
    # data.  Naming the tags it does not cover lets an exception be broad
    # without being blind: on a system carrying any of them the finding comes
    # back, with the reason it was let through elsewhere still on the record.
    unless_sensitivity = Column(String(400), default="")
    # Set when the rule came from waiving one particular finding.  It matches
    # that finding and nothing else, which is what somebody means when they
    # waive a single thing rather than writing a rule.
    vuln_id = Column(String(32), default="", index=True)

    reason = Column(Text, default="")
    ticket = Column(String(120), default="")

    reviewed_by = Column(String(120), default="")
    reviewed_date = Column(DateTime(timezone=True), default=utcnow)
    # Past this the rule stops working and the finding comes back.  Empty is
    # forever, which is what you want for a fixture directory and not much else.
    expires_at = Column(DateTime(timezone=True), nullable=True)
    active = Column(Boolean, default=True, nullable=False)

    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    __table_args__ = (
        Index("ix_exclusions_scope", "organization", "repository"),
    )

    def live(self, now: datetime = None) -> bool:
        """Still in force.  An expired rule is kept for the record only."""
        if not self.active:
            return False
        if self.expires_at is None:
            return True
        moment = now or utcnow()
        expires = self.expires_at
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=timezone.utc)
        return expires >= moment


class BranchScope(Base):
    """Which branches of a repository get more than the credential pass.

    Not an exclusion.  An exclusion says somebody read a finding and accepted
    it.  This says the branch does not ship, so dependency, code and
    configuration findings on it are not worth anybody's week.  Credentials
    are read everywhere whatever this says, because a key works the same from
    a dead branch as from a live one.

    One row with an empty branch is the repository's setting.  Rows that name
    a branch override it for that branch alone.
    """

    __tablename__ = "branch_scopes"
    __table_args__ = (
        UniqueConstraint("repository", "branch", name="uq_branch_scope"),
    )

    id = Column(Integer, primary_key=True)
    repository = Column(String(320), nullable=False, index=True)
    branch = Column(String(255), nullable=False, default="")
    # Repository row: all, chosen or credentials.  Branch row: full or
    # credentials.
    mode = Column(String(16), nullable=False, default="all")
    # The full scan list for "chosen", one name or glob per line.
    patterns = Column(Text, default="")
    reason = Column(Text, default="")
    review_at = Column(DateTime(timezone=True), nullable=True)
    set_by = Column(String(120), default="")
    set_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class BranchScopeChange(Base):
    """One change to a scope, with what it was before, so it can be undone."""

    __tablename__ = "branch_scope_changes"

    id = Column(Integer, primary_key=True)
    repository = Column(String(320), nullable=False, index=True)
    branch = Column(String(255), nullable=False, default="")
    # JSON of the row before and after, or "null" when there was none.
    before = Column(Text, default="null")
    after = Column(Text, default="null")
    reason = Column(Text, default="")
    changed_by = Column(String(120), default="")
    changed_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    # Set on the change that a revert made, pointing at the one it undid.
    reverts = Column(Integer, nullable=True)


class RepoDiagram(Base):
    """A drawing of how one repository's default branch fits together.

    Written by a language model from a read of the code, so it is a sketch to
    check against the code rather than a fact about it, and the page says so.
    The sources beside it (registries and repositories the build pulls from)
    are read straight out of the files and are facts.

    One per repository.  Drawing it again keeps the old one on screen until
    the new one is finished, and keeps it if the new one fails.
    """

    __tablename__ = "repo_diagrams"

    id = Column(Integer, primary_key=True)
    repository = Column(String(320), nullable=False, unique=True, index=True)
    branch = Column(String(255), default="")
    commit = Column(String(64), default="")
    # idle, running or failed.  A failed run keeps the last good drawing.
    status = Column(String(16), default="idle", nullable=False)
    error = Column(Text, default="")
    graph = Column(LONG_JSON, default="")
    sources = Column(LONG_JSON, default="")
    code_included = Column(Boolean, default=False, nullable=False)
    provider = Column(String(32), default="")
    model = Column(String(120), default="")
    input_tokens = Column(Integer, default=0)
    output_tokens = Column(Integer, default=0)
    created_by = Column(String(120), default="")
    created_at = Column(DateTime(timezone=True))
    started_by = Column(String(120), default="")
    started_at = Column(DateTime(timezone=True))


class CommitterMonth(Base):
    """Who wrote commits in one repository in one month.

    From the scanner, which reads it off the clone: every branch, the month a
    commit landed in UTC, and its author.  One row per repository and month,
    with the people as a JSON list of [email, name, commits], so counting
    unique people across repositories happens in Python.  A database DISTINCT
    would fold addresses the collation calls equal.

    A scan replaces only the months it read, so months older than its window
    stay and the history grows past a year.
    """

    __tablename__ = "committer_months"

    id = Column(Integer, primary_key=True)
    repository = Column(String(320), nullable=False, index=True)
    organization = Column(String(255), default="")
    # YYYY-MM, UTC.
    month = Column(String(7), nullable=False, index=True)
    authors = Column(LONG_JSON, default="")
    commits = Column(Integer, default=0)
    read_at = Column(DateTime(timezone=True))


class RepoAssessment(Base):
    """A written security assessment of one repository branch, asked for from
    a finding.

    Written by a language model from the open findings and a read of the
    branch, so it is an opinion to check rather than a fact, and the report
    says so.  The ratings in it are worked out here from the likelihood and
    impact the model gave, so the matrix and the text cannot disagree.  It
    never changes a finding.

    One per repository branch.  Asking again keeps the last good report
    until the new one is finished, and keeps it if the new one fails.
    """

    __tablename__ = "repo_assessments"

    id = Column(Integer, primary_key=True)
    repository = Column(String(320), nullable=False, index=True)
    branch = Column(String(255), default="", nullable=False)
    finding_id = Column(Integer, nullable=True)
    commit = Column(String(64), default="")
    # idle, running or failed.  A failed run keeps the last good report.
    status = Column(String(16), default="idle", nullable=False)
    stage = Column(String(200), default="")
    error = Column(Text, default="")
    result = Column(LONG_JSON, default="")
    code_included = Column(Boolean, default=False, nullable=False)
    in_memory = Column(Boolean, default=False, nullable=False)
    provider = Column(String(32), default="")
    model = Column(String(120), default="")
    calls = Column(Integer, default=0)
    input_tokens = Column(Integer, default=0)
    output_tokens = Column(Integer, default=0)
    created_by = Column(String(120), default="")
    created_at = Column(DateTime(timezone=True))
    # How far a running report has got, 0 to 100, for the progress bar on
    # the finding page.  An estimate from the stage it is at, never a promise.
    progress = Column(Integer, default=0)
    started_by = Column(String(120), default="")
    started_at = Column(DateTime(timezone=True))


class SastRuleDraft(Base):
    """A semgrep rule the model drafted from a reasoning finding it was sure of.

    The point is to pay for a kind of mistake once.  When the reasoning pass
    confirms a high finding, the model is asked for a rule that catches the
    same pattern, and from then on semgrep finds it everywhere for nothing.
    One per kind of problem and language, ever: a second finding of the same
    kind does not buy a second draft.

    A draft is checked by running it, not by reading it: it has to match the
    code it came from, miss the fixed version the model wrote beside it, and
    not fire all over the repository it came from.  It is saved switched off
    either way, and only reaches a scan once an administrator turns it on.
    """

    __tablename__ = "sast_rule_drafts"

    id = Column(Integer, primary_key=True)
    # "<category>:<language>", the thing that is drafted for at most once.
    key = Column(String(80), nullable=False, unique=True, index=True)
    rule_id = Column(String(120), default="")
    category = Column(String(40), default="")
    language = Column(String(20), default="")
    rule_yaml = Column(Text, default="")
    # proposed: passed every check, waiting for a person.  enabled: in scans.
    # rejected: a person said no.  failed: did not pass the checks.
    state = Column(String(16), default="proposed", index=True)
    checks = Column(Text, default="")
    origin_finding_id = Column(Integer)
    origin_repository = Column(String(320), default="")
    origin_matches = Column(Integer, default=0)
    tokens = Column(Integer, default=0)
    created_at = Column(DateTime(timezone=True), default=utcnow)
    decided_by = Column(String(255), default="")
    decided_at = Column(DateTime(timezone=True))


class CodeReasoningHead(Base):
    """The commit the code reasoning pass last finished reading on one branch.

    A scan that finds the branch still on that commit does not read it again,
    and does not even fetch it.  Only a branch that moved is read, and then
    only the handlers whose code changed are asked about: the cache below
    answers the rest.
    """

    __tablename__ = "code_reasoning_heads"
    __table_args__ = (
        UniqueConstraint("repository", "branch", name="uq_code_reasoning_head"),
    )

    id = Column(Integer, primary_key=True)
    repository = Column(String(320), nullable=False, index=True)
    branch = Column(String(255), nullable=False)
    head = Column(String(64), default="")
    at = Column(DateTime(timezone=True), default=utcnow)


class CodeReasoningCache(Base):
    """What the code reasoning pass was told about one handler, by digest.

    The digest covers exactly what was sent: the handler, the helpers beside
    it and the question's version.  The same digest is never asked about
    again, which is most of what keeps the pass cheap.
    """

    __tablename__ = "code_reasoning_cache"
    __table_args__ = (
        UniqueConstraint("repository", "digest", name="uq_code_reasoning"),
    )

    id = Column(Integer, primary_key=True)
    repository = Column(String(320), nullable=False, index=True)
    digest = Column(String(64), nullable=False)
    unit = Column(String(500), default="")
    # JSON list of what was kept, [] for nothing.
    result = Column(Text, default="[]")
    at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class RepoProposal(Base):
    """A change to what a repository is, asked for by somebody who cannot make it.

    The people reading findings are often the ones who know that the owner
    left or that it holds card numbers, and they cannot change the record.
    This keeps what they said until an administrator edits it, approves it or
    turns it down.  Nothing on the repository moves before that.

    `changes` is JSON, only the fields that differed from the repository when
    it was asked for.  One pending per person per repository: asking again
    replaces the last one.
    """

    __tablename__ = "repo_proposals"

    id = Column(Integer, primary_key=True)
    repo_id = Column(Integer, ForeignKey("repositories.id", ondelete="CASCADE"),
                     nullable=False, index=True)
    # pending, approved or rejected.
    status = Column(String(16), default="pending", nullable=False, index=True)
    changes = Column(Text, default="{}")
    # The finding it was asked from, so the reviewer can see what prompted it.
    finding_id = Column(Integer, nullable=True)
    proposed_by = Column(String(120), nullable=False)
    proposed_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    decided_by = Column(String(120), default="")
    decided_at = Column(DateTime(timezone=True))

    repo = relationship("Repository")


class WebAppTest(Base):
    """A dynamic scan or penetration test of one web application, done elsewhere.

    Recorded here so the Web Applications tab can say which sites have had
    code change since they were last tested.  The application is matched by
    `app_key`, the same key the tab groups by: its name without case, or the
    repository's full name when it has no name.  Every test is kept, and
    the newest is the one that counts.
    """

    __tablename__ = "webapp_tests"

    id = Column(Integer, primary_key=True)
    app_key = Column(String(320), nullable=False, index=True)
    app_name = Column(String(320), default="")
    # dast or pentest.
    kind = Column(String(16), default="pentest", nullable=False)
    tested_at = Column(DateTime(timezone=True), nullable=False)
    tested_by = Column(String(200), default="")
    report_ref = Column(String(500), default="")
    note = Column(Text, default="")
    recorded_by = Column(String(120), default="")
    recorded_at = Column(DateTime(timezone=True), default=utcnow)


class AIUsage(Base):
    """One question sent to a model, whatever asked it and however it ended.

    The tables that keep answers only keep the good ones, and a failed or cut
    off call is billed all the same.  This is the one place every call lands,
    so the cost page can add them up without missing the ones that went wrong.
    No prompt and no answer, just the counts.
    """

    __tablename__ = "ai_usage"

    id = Column(Integer, primary_key=True)
    at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)
    # validation, diagram, test, or whatever asked.
    purpose = Column(String(32), default="", nullable=False, index=True)
    provider = Column(String(32), default="")
    model = Column(String(120), default="")
    ok = Column(Boolean, default=True, nullable=False)
    # What the far end said about how the answer ended: stop, length, and so on.
    finish = Column(String(32), default="")
    input_tokens = Column(Integer, default=0)
    output_tokens = Column(Integer, default=0)
    cache_read_tokens = Column(Integer, default=0)
    cache_write_tokens = Column(Integer, default=0)
    duration_ms = Column(Integer, default=0)


class AuditEvent(Base):
    """Who did what.  Append only, nothing in the app deletes from here."""

    __tablename__ = "audit_events"

    id = Column(Integer, primary_key=True)
    at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)
    actor = Column(String(120), default="", index=True)
    action = Column(String(120), nullable=False, index=True)
    target = Column(String(512), default="")
    detail = Column(Text, default="")
    source_ip = Column(String(64), default="")
    outcome = Column(String(32), default="ok")


class _UtilizationRow:
    """One slot of CPU, memory, disk and network, for the Utilization page.

    The same columns at three resolutions: a minute kept two days, two
    minutes kept a month, ten minutes kept a year.  The time is whole epoch
    seconds rather than a DATETIME, so SQLite and MariaDB bucket it the same
    way and nobody has to think about zones.
    """

    node = Column(String(64), primary_key=True)
    ts = Column(BigInteger, primary_key=True, autoincrement=False, index=True)
    host_cpu = Column(Float, nullable=False, default=0)
    host_cpu_max = Column(Float, nullable=False, default=0)
    app_cpu = Column(Float, nullable=False, default=0)
    host_mem_used = Column(BigInteger, nullable=False, default=0)
    host_mem_total = Column(BigInteger, nullable=False, default=0)
    app_mem = Column(BigInteger, nullable=False, default=0)
    disk_used = Column(BigInteger, nullable=False, default=0)
    disk_total = Column(BigInteger, nullable=False, default=0)
    net_rx_bps = Column(BigInteger, nullable=False, default=0)
    net_tx_bps = Column(BigInteger, nullable=False, default=0)
    net_rx_max = Column(BigInteger, nullable=False, default=0)
    net_tx_max = Column(BigInteger, nullable=False, default=0)


class UtilizationMinute(_UtilizationRow, Base):
    __tablename__ = "utilization_minute"


class Utilization2Min(_UtilizationRow, Base):
    __tablename__ = "utilization_2min"


class Utilization10Min(_UtilizationRow, Base):
    __tablename__ = "utilization_10min"



class FindingCount(Base):
    """How many findings share one combination of everything a page filters on.

    Written by app.core.summary from the findings table, never by hand.  A
    dashboard that counts forty thousand wide rows on every visit reads a few
    thousand narrow ones here instead.  The columns carry the same names as
    on Finding, so the same filters apply to either.
    """

    __tablename__ = "finding_counts"

    id = Column(Integer, primary_key=True)
    organization = Column(String(255))
    repository = Column(String(320))
    connection = Column(String(120))
    branch = Column(String(255))
    kind = Column(Enum(FindingKind))
    severity = Column(Enum(Severity))
    state = Column(Enum(FindingState))
    excepted = Column(Boolean)
    out_of_scope = Column(Boolean)
    triage = Column(String(16))
    reachability = Column(String(16))
    confidence = Column(String(16))
    known_exploited = Column(Boolean)
    malicious = Column(Boolean)
    verified = Column(Boolean)
    impact = Column(String(16))
    likelihood = Column(String(16))
    findings = Column(Integer, nullable=False, default=0)


class FindingGroup(Base):
    """One piece of work on the findings list, for open findings only.

    The grouping key is the one app.core.grouping uses.  Split further by the
    columns a page filters on, so a filtered page groups these rows again
    rather than the findings themselves.  member_ids lists the findings in
    the row, so a page fetches its members by id.
    """

    __tablename__ = "finding_groups"

    id = Column(Integer, primary_key=True)
    repository = Column(String(320))
    branch = Column(String(255))
    head = Column(String(255))
    package_version = Column(String(128))
    fixed_in = Column(String(255))
    image_ref = Column(String(500))
    alone = Column(BigInteger)
    # The seven columns above as one number, the same for every row of one
    # group, so a page groups on an integer rather than on long strings.
    group_key = Column(BigInteger, index=True)
    organization = Column(String(255))
    connection = Column(String(120))
    kind = Column(Enum(FindingKind))
    severity = Column(Enum(Severity))
    state = Column(Enum(FindingState))
    excepted = Column(Boolean)
    out_of_scope = Column(Boolean)
    triage = Column(String(16))
    reachability = Column(String(16))
    confidence = Column(String(16))
    known_exploited = Column(Boolean)
    malicious = Column(Boolean)
    verified = Column(Boolean)
    impact = Column(String(16))
    likelihood = Column(String(16))
    worst = Column(Integer, nullable=False, default=0)
    score = Column(Integer, nullable=False, default=0)
    members = Column(Integer, nullable=False, default=0)
    member_ids = Column(LONG_JSON, default="")


class FindingBranch(Base):
    """Every branch name the findings mention, with the last time one was seen.

    Built in Python rather than grouped in the database, because the branch
    list is a long text column and the database compares only the start of
    one.  Two lists that differ past that point would fold into one row.
    """

    __tablename__ = "finding_branches"

    id = Column(Integer, primary_key=True)
    organization = Column(String(255))
    repository = Column(String(320))
    connection = Column(String(120))
    state = Column(Enum(FindingState))
    name = Column(String(255))
    last_found_at = Column(DateTime(timezone=True))


# ------------------------------------------------------------ external sites

class ExternalAsset(Base):
    """One domain or subdomain the company answers on, as seen from outside.

    Everything else in this product reads code.  This is the other end of it:
    the host name a customer types.  An administrator lists them, the
    telemetry pass says what is listening and how it looks, and dynamic scans
    are recorded against it, whichever server ran them.

    The last scan is copied onto the row so the list can sort and filter by
    it without reading the whole scan history for every host.
    """

    __tablename__ = "external_assets"

    id = Column(Integer, primary_key=True)
    host = Column(String(253), nullable=False, unique=True, index=True)
    # The registered domain it sits under.  The same as host for a domain.
    parent_domain = Column(String(253), default="", index=True)
    # domain or subdomain.
    kind = Column(String(16), default="subdomain", nullable=False)
    application = Column(String(200), default="", index=True)
    notes = Column(Text, default="")
    added_by = Column(String(120), default="")
    added_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    # Not ours to scan, usually a SaaS product on our name.  No port knocks,
    # no TLS version probing and no dynamic scan of any kind, from here or
    # sent to a DAST server.  A domain marked this way covers every host
    # under it.  What is left is what any browser does: look up the name,
    # load the front page once and read the certificate.
    no_scan = Column(Boolean, default=False, nullable=False)
    no_scan_reason = Column(String(300), default="")

    # How a scan signs in: header, cookie or form, or empty for not at all.
    # The secrets are in auth_data, encrypted the way settings secrets are,
    # and are never shown again once saved.
    auth_kind = Column(String(16), default="", nullable=False)
    auth_data = Column(Text, default="")
    auth_set_by = Column(String(120), default="")
    auth_set_at = Column(DateTime(timezone=True))
    # A second sign in, for the checks that compare what one account can reach
    # against another (broken object access).  Same shape as the first, slot b.
    auth_kind_b = Column(String(16), default="", nullable=False)
    auth_data_b = Column(Text, default="")
    auth_set_by_b = Column(String(120), default="")
    auth_set_at_b = Column(DateTime(timezone=True))
    # Certificates that did not verify, saved the first time credentials went
    # to them, as JSON {host: {fingerprint, at, why}}.  See app.core.tls_trust.
    tls_pins = Column(Text, default="")
    # A web proxy this site's pages, screenshots, sign in and engines go
    # through, for a site that only lets in some networks.  Encrypted, since
    # it can carry a password.  Empty for none.
    proxy = Column(Text, default="")
    # Links that open a page with no sign in, the way a customer gets one by
    # email (a document to sign, an invoice).  The scan loads each with no
    # sign in and reads what the page hands over.  Encrypted, since each one
    # is the key to what it opens.  Empty for none.
    sample_links = Column(Text, default="")
    # The code behind the site, lost: repositories an earlier scan read
    # routes from that the newest scan did not.  JSON written at the end of
    # each scan, "" when nothing was lost, NULL before it was ever worked out.
    code_lost = Column(Text)
    # The calls this site's own pages make to other sites on the list, read
    # from its scripts by the browser scan: {"at", "calls": {host: [path]}}.
    # A scan of one of those sites starts from them.
    client_calls = Column(Text, default="")

    # Who answers for the site, as addresses, comma separated.
    executive_owner = Column(String(500), default="")
    technical_owner = Column(String(500), default="")
    # active or obsolete.  An obsolete site is kept for its history and left
    # out of the nightly telemetry.
    status = Column(String(16), default="active", nullable=False)
    # One of the environments listed in Settings, by its name in lower case.
    # The list starts as Prod, Dev, Stage and Clone.
    environment = Column(String(40), default="prod", nullable=False)
    # Whether a scan needs to sign in through something outside the site, and
    # whether the scanner's address has to be let through a firewall first.
    external_auth_needed = Column(Boolean, default=False, nullable=False)
    whitelist_needed = Column(Boolean, default=False, nullable=False)
    # How often the site changes, in days, as somebody who knows it said.
    change_frequency_days = Column(Integer)
    # The scan profile a scan of this site starts with when nobody picks one.
    # Empty means the product's default, quick.
    default_profile = Column(String(80), default="")
    # How long each scan engine may run on this site, {engine: minutes}, as
    # JSON.  Empty, or an engine left out, means the product default.  For a big
    # site where an engine keeps hitting its default limit, this lets it run
    # longer without changing the default for every site.
    engine_timeouts = Column(LONG_JSON, default="")
    # An ad-hoc code source for the whitebox read, when the code behind this
    # site is not one of the scanned repositories: a git URL to clone, or an
    # uploaded archive (adhoc_archive holds its kind, zip or tgz; the file is in
    # the data volume).  Used only when set.
    adhoc_git_url = Column(String(1024), default="")
    adhoc_archive = Column(String(16), default="")
    # The Rapid7 InsightAppSec scan config this site is scanned with, when
    # that integration is on.  A scan there always runs from a config made in
    # Rapid7, which holds the start address, the attack template, the engine
    # and the sign in; this only says which one.
    ias_scan_config_id = Column(String(64), default="")

    # The last telemetry pass.  The whole record is kept as JSON, and the few
    # fields the list filters on are copied out.
    telemetry = Column(LONG_JSON, default="")
    telemetry_at = Column(DateTime(timezone=True))
    # idle, running, or failed.
    telemetry_status = Column(String(16), default="idle", nullable=False)
    telemetry_error = Column(String(500), default="")
    ip = Column(String(64), default="")
    category = Column(String(16), default="")
    status_code = Column(Integer, default=0)
    grade = Column(String(4), default="")
    score = Column(Integer, default=0)
    tls_days_left = Column(Integer)
    # ok, blank, waf, blocked, nobrowser, or empty when never tried.
    screenshot = Column(String(16), default="")
    # Exposure from the two vantage check: open, whitelisted, unreachable or
    # anomaly, with a sentence and when it was worked out.  Empty until the
    # check has run.
    exposure = Column(String(16), default="")
    exposure_detail = Column(Text, default="")
    exposure_at = Column(DateTime(timezone=True))
    # Telemetry fields somebody filled in by hand, as JSON {field: value}.
    # A value here wins over what the scan saw until it is cleared, so a
    # site the scanner cannot reach can still be described.
    manual_telemetry = Column(LONG_JSON, default="")

    # The newest dynamic scan that finished, copied from external_dast_scans.
    last_dast_at = Column(DateTime(timezone=True))
    last_dast_severity = Column(String(16), default="")
    last_dast_url = Column(String(1000), default="")
    last_dast_server = Column(String(120), default="")
    # How big a scan of the site is: the paths the newest scan that counted
    # them reached with a 200 that was a real page.  Empty until a scan run
    # here counts them.
    last_paths = Column(Integer)
    last_paths_at = Column(DateTime(timezone=True))
    last_paths_profile = Column(String(16), default="")

    # The last AI read across the dynamic and static findings.
    ai_status = Column(String(16), default="", nullable=False)
    ai_review = Column(LONG_JSON, default="")
    ai_at = Column(DateTime(timezone=True))
    ai_error = Column(String(500), default="")
    # What that read cost.  Every call is also in ai_usage, under
    # external-risk, which is what the AI cost page adds up.
    ai_input_tokens = Column(Integer, default=0)
    ai_output_tokens = Column(Integer, default=0)
    ai_cost = Column(String(32), default="")

    tags = relationship("ExternalAssetTag", cascade="all, delete-orphan",
                        lazy="selectin", order_by="ExternalAssetTag.tag")
    # The External sites groups whose members may look at this site, its
    # scans and their reports.  Only an administrator changes a site or scans
    # it; see rbac.visible_external_assets.
    groups = relationship("SiteGroup", secondary="external_asset_site_groups",
                          back_populates="sites", lazy="selectin",
                          order_by="SiteGroup.name")

    def tag_list(self) -> list:
        return [t.tag for t in self.tags]

    def group_names(self) -> list:
        return [g.name for g in self.groups]

    def __repr__(self) -> str:
        return f"<ExternalAsset {self.host}>"


# Which External sites groups may look at which sites.  A site in no group is
# seen by administrators only, which is how every site started.
external_asset_site_groups = Table(
    "external_asset_site_groups", Base.metadata,
    Column("asset_id", Integer, ForeignKey("external_assets.id", ondelete="CASCADE"),
           primary_key=True),
    Column("site_group_id", Integer, ForeignKey("site_groups.id", ondelete="CASCADE"),
           primary_key=True, index=True),
)

# Who is in which External sites group.
user_site_groups = Table(
    "user_site_groups", Base.metadata,
    Column("user_id", Integer, ForeignKey("users.id", ondelete="CASCADE"),
           primary_key=True),
    Column("site_group_id", Integer, ForeignKey("site_groups.id", ondelete="CASCADE"),
           primary_key=True, index=True),
)


class SiteGroup(Base):
    """A named set of external sites, and the people who may look at them.

    Its own kind of group, apart from ScanGroup.  A scanning group says which
    code somebody sees; this says which external sites.  The two can share a
    name, Digital Engineering say, and still be separate: giving a team its
    sites never changes what it sees of the code.  Members only look; an
    administrator adds, changes and scans sites.
    """

    __tablename__ = "site_groups"

    id = Column(Integer, primary_key=True)
    # Unique among External sites groups only.
    name = Column(String(120), nullable=False, unique=True, index=True)
    description = Column(Text, default="")
    created_by = Column(String(120), default="")
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    members = relationship("User", secondary=user_site_groups,
                           back_populates="site_groups")
    sites = relationship("ExternalAsset", secondary=external_asset_site_groups,
                         back_populates="groups")


class ExternalAssetTag(Base):
    """One application tag on one external site.  Matched without case."""

    __tablename__ = "external_asset_tags"
    __table_args__ = (
        UniqueConstraint("asset_id", "tag", name="uq_external_tag"),
    )

    id = Column(Integer, primary_key=True)
    asset_id = Column(Integer, ForeignKey("external_assets.id", ondelete="CASCADE"),
                      nullable=False, index=True)
    tag = Column(String(100), nullable=False, index=True)


class ExternalAssetRepo(Base):
    """A repository somebody said is behind an external site.

    Only the links a person made.  The ones found from a repository's web
    addresses or its application name are worked out when they are read, so
    they follow those fields instead of going stale beside them.
    """

    __tablename__ = "external_asset_repos"
    __table_args__ = (
        UniqueConstraint("asset_id", "repository_id", name="uq_external_repo"),
    )

    id = Column(Integer, primary_key=True)
    asset_id = Column(Integer, ForeignKey("external_assets.id", ondelete="CASCADE"),
                      nullable=False, index=True)
    repository_id = Column(Integer, ForeignKey("repositories.id", ondelete="CASCADE"),
                           nullable=False, index=True)
    # manual, code when a scan found the host in the code, or hidden when
    # somebody said a found link is wrong.
    source = Column(String(16), default="manual", nullable=False)
    # The branches somebody picked, as a JSON list.  Empty means the default
    # branch.  A list on the row rather than a row per branch, so the one
    # link per site and repository the table already enforces still holds.
    branches = Column(Text, default="")
    added_by = Column(String(120), default="")
    added_at = Column(DateTime(timezone=True), default=utcnow)


class DastServer(Base):
    """Something that runs dynamic scans and reports them here.

    A nextgen-dast server can be driven from this product: a scan is started
    through its API and the result read back when it ends.  Anything else is
    a name to record scans under, by hand or through the API.
    """

    __tablename__ = "dast_servers"

    id = Column(Integer, primary_key=True)
    name = Column(String(120), nullable=False, unique=True)
    # nextgen-dast or other.
    kind = Column(String(32), default="other", nullable=False)
    base_url = Column(String(500), default="")
    # Encrypted the same way the settings secrets are.
    token = Column(Text, default="")
    # quick, standard, thorough or premium, for nextgen-dast.
    profile = Column(String(16), default="quick")
    notes = Column(Text, default="")
    created_by = Column(String(120), default="")
    created_at = Column(DateTime(timezone=True), default=utcnow)


class DastRule(Base):
    """One premium curated rule: an enhanced, high fidelity check.

    The rule is a declarative spec (see app.core.dast_checks.spec), stored as
    JSON text.  The engine reads the spec and runs it; nothing here is code.
    The columns off to the side (class, safety, enabled) are the spec's own
    fields lifted out so the admin page can list, group and switch rules
    without parsing every spec.
    """

    __tablename__ = "dast_rules"

    id = Column(Integer, primary_key=True)
    # The spec's own id, a slug, unique across all rules.
    rule_id = Column(String(80), nullable=False, unique=True)
    rule_class = Column(String(32), default="injection", nullable=False)
    title = Column(String(300), default="")
    safety = Column(String(16), default="read", nullable=False)
    severity_floor = Column(String(16), default="medium", nullable=False)
    enabled = Column(Boolean, default=True, nullable=False)
    # curated (shipped), custom (an admin wrote it), or ai (the model drafted it).
    origin = Column(String(16), default="custom", nullable=False)
    # The whole spec as JSON.
    spec = Column(LONG_JSON, default="")
    # Extra ruleset names this rule belongs to, as JSON, on top of its class.
    # A saved scan profile picks rulesets, so "php" here lets a PHP profile run
    # this rule.  Every rule is always in a ruleset named after its class.
    rulesets = Column(Text, default="")
    version = Column(Integer, default=1, nullable=False)
    created_by = Column(String(120), default="")
    created_at = Column(DateTime(timezone=True), default=utcnow)
    updated_by = Column(String(120), default="")
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class DastRuleDraft(Base):
    """A rule the built in AI is drafting, or has drafted, from a prompt.

    Drafting runs in the background so a slow model never times the page out.
    A draft sits here until an administrator reviews it: a ready one can be
    opened in the editor and saved as a real rule, a failed one shows why so it
    can be fixed, and either can be dismissed.
    """

    __tablename__ = "dast_rule_drafts"

    id = Column(Integer, primary_key=True)
    prompt = Column(Text, default="")
    # working, ready or failed.
    status = Column(String(16), default="working", nullable=False)
    spec = Column(LONG_JSON, default="")
    error = Column(String(500), default="")
    model = Column(String(120), default="")
    created_by = Column(String(120), default="")
    created_at = Column(DateTime(timezone=True), default=utcnow)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class DastScanProfile(Base):
    """A saved scan profile: a depth plus the curated rulesets to run.

    A profile names a scan once and reuses it everywhere.  For example a PHP
    profile, premium depth with the php ruleset, applied to the PHP sites.  The
    depth is one of the engine profiles (baseline, quick, standard, thorough,
    premium); rulesets is a JSON list of ruleset names, or ["*"] for all.
    """

    __tablename__ = "dast_scan_profiles"

    id = Column(Integer, primary_key=True)
    name = Column(String(80), nullable=False, unique=True)
    depth = Column(String(16), default="premium", nullable=False)
    rulesets = Column(Text, default="")
    notes = Column(Text, default="")
    created_by = Column(String(120), default="")
    created_at = Column(DateTime(timezone=True), default=utcnow)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class DastOobHit(Base):
    """A hit on the out of band callback: a scanned site reached back to us.

    Written by the public callback endpoint when something fetches the callback
    URL (or looks up the callback host).  The enhanced engine mints a unique
    token per probe, puts it in the URL it feeds the site, and later checks here
    for a hit, which is how an out of band finding (such as SSRF) is proven.
    Rows are short lived and hold only what proves contact.
    """

    __tablename__ = "dast_oob_hits"

    id = Column(Integer, primary_key=True)
    token = Column(String(64), nullable=False, index=True)
    # http or dns.
    kind = Column(String(8), default="http", nullable=False)
    source_ip = Column(String(64), default="")
    detail = Column(String(300), default="")
    seen_at = Column(DateTime(timezone=True), default=utcnow, index=True)


class ExternalDastScan(Base):
    """One dynamic scan of one external site.

    Three ways in: the basic scan built into this product, a scan started on
    a DAST server and read back, or a scan somebody recorded by hand or by
    the API.  Every one keeps the server it came from by name, so deleting a
    server does not rewrite who found what.
    """

    __tablename__ = "external_dast_scans"

    id = Column(Integer, primary_key=True)
    asset_id = Column(Integer, ForeignKey("external_assets.id", ondelete="CASCADE"),
                      nullable=False, index=True)
    server_id = Column(Integer, ForeignKey("dast_servers.id", ondelete="SET NULL"),
                       nullable=True)
    server_name = Column(String(120), default="", nullable=False)
    # builtin, remote or recorded.
    source = Column(String(16), default="recorded", nullable=False)
    # queued, running, done or failed.
    status = Column(String(16), default="done", nullable=False, index=True)
    remote_id = Column(String(64), default="")
    # Which integration ran a remote scan: "" for a DAST server row, or
    # insightappsec.  Settings own an integration, so it has no server row.
    provider = Column(String(32), default="")
    started_at = Column(DateTime(timezone=True))
    scanned_at = Column(DateTime(timezone=True), index=True)
    # The worst severity found: critical, high, medium, low, info, or none.
    severity = Column(String(16), default="")
    critical = Column(Integer, default=0)
    high = Column(Integer, default=0)
    medium = Column(Integer, default=0)
    low = Column(Integer, default=0)
    info = Column(Integer, default=0)
    result_url = Column(String(1000), default="")
    findings = Column(LONG_JSON, default="")
    # Only the counts were kept, not the findings: a Rapid7 scan with more
    # than a few, whose detail stays in Rapid7.  Nothing recounts these from
    # findings, or they would drop to zero.
    summary_only = Column(Boolean, default=False, nullable=False)
    error = Column(String(500), default="")
    # For a scan run here: baseline, quick, standard, thorough or premium,
    # the step it is on, and what each engine did (JSON).
    profile = Column(String(80), default="")
    # The curated rulesets this scan ran, as JSON (["*"] for all).  Set from
    # the saved scan profile, so a scan records which enhanced checks it ran.
    curated_rulesets = Column(Text, default="")
    # Whether the engines were signed in, and how.  Never the secret.
    authenticated = Column(Boolean, default=False, nullable=False)
    auth_kind = Column(String(16), default="")
    step = Column(String(120), default="")
    engines = Column(LONG_JSON, default="")
    # The AI triage of the findings, when asked for.  Every call is also in
    # ai_usage under dast-triage, so the AI cost page counts it; these
    # columns say what this one scan spent.
    ai_status = Column(String(16), default="")
    ai_summary = Column(LONG_JSON, default="")
    ai_calls = Column(Integer, default=0)
    ai_input_tokens = Column(Integer, default=0)
    ai_output_tokens = Column(Integer, default=0)
    ai_cost = Column(String(32), default="")
    # Every path the engines got an answer for, with the status and which
    # engine saw it, and the repositories whose routes match those paths.
    # Both JSON, and only for a scan run here.
    paths = Column(LONG_JSON, default="")
    code_matches = Column(LONG_JSON, default="")
    # Dangerous code sinks from the mapped repositories, each marked reachable
    # by the dynamic scan or not, for the risk read and the areas to review.
    code_sinks = Column(LONG_JSON, default="")
    # The two counts out of paths, so a list of sites does not read every
    # scan's paths to say how big each one is: every path with an answer,
    # and the ones that were reachable (a 200 that was a real page).
    paths_count = Column(Integer)
    paths_real = Column(Integer)
    note = Column(Text, default="")
    recorded_by = Column(String(120), default="")
    recorded_at = Column(DateTime(timezone=True), default=utcnow)


class ExternalSitePath(Base):
    """One URI path found on an external site, deduplicated across scans.

    One row per (asset_id, path).  first_seen_at is set on insert and never
    updated.  last_seen_at, status and reachable are refreshed on every scan
    that sees the path again.  methods accumulates every HTTP method ever seen
    (ever-seen union across scans).  Rows absent from the last N completed
    scans are pruned after each scan.
    """

    __tablename__ = "external_site_paths"

    id = Column(Integer, primary_key=True)
    asset_id = Column(Integer, ForeignKey("external_assets.id", ondelete="CASCADE"),
                      nullable=False, index=True)
    path = Column(String(300), nullable=False)
    first_seen_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    last_seen_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    last_scan_id = Column(Integer, ForeignKey("external_dast_scans.id", ondelete="SET NULL"),
                          nullable=True)
    status = Column(Integer)
    reachable = Column(Boolean)
    methods = Column(String(100), default="")
    engines = Column(String(200), default="")
    from_code = Column(Boolean, default=False, nullable=False)

    __table_args__ = (
        UniqueConstraint("asset_id", "path", name="uq_site_path"),
        Index("ix_site_path_path", "path"),
    )


class ExternalScanSchedule(Base):
    """A dynamic scan of one site that starts on its own.

    once at a date and time, or daily, weekly or monthly at a time, read in
    the time zone set in Settings.  next_run_at is kept in UTC so the minute
    job only compares two times.  A run that finds the site already being
    scanned, or no longer allowed to be, is skipped and says why.
    """

    __tablename__ = "external_scan_schedules"

    id = Column(Integer, primary_key=True)
    asset_id = Column(Integer, ForeignKey("external_assets.id", ondelete="CASCADE"),
                      nullable=False, index=True)
    # once, daily, weekly or monthly.
    frequency = Column(String(16), nullable=False, default="weekly")
    # once: the local date and time to run.
    run_on = Column(String(16), default="")
    # HH:MM, local time.
    time_of_day = Column(String(5), default="02:00")
    # weekly: 0 is Monday.
    weekday = Column(Integer, default=0)
    # monthly: 1 to 31; past the end of a short month it runs on its last day.
    day_of_month = Column(Integer, default=1)
    profile = Column(String(80), default="")
    # A scan config id when the schedule runs on Rapid7 InsightAppSec
    # instead of here.  The config holds the profile and the sign in then.
    ias_config = Column(String(64), default="")
    authenticated = Column(Boolean, default=False, nullable=False)
    ai_triage = Column(Boolean, default=False, nullable=False)
    enabled = Column(Boolean, default=True, nullable=False)
    next_run_at = Column(DateTime(timezone=True), index=True)
    last_run_at = Column(DateTime(timezone=True))
    last_result = Column(String(300), default="")
    last_scan_id = Column(Integer)
    created_by = Column(String(120), default="")
    created_at = Column(DateTime(timezone=True), default=utcnow)


class ExternalFindingDecision(Base):
    """What a person decided about a dynamic scan finding on one site.

    Keyed by the site and the finding's key, a hash of its title and address,
    so the decision follows the finding into every later scan that finds it
    again.  false_positive and exception take it out of the counts; severity
    counts it at the severity given.  An exception stops counting when it
    expires, and the finding counts again.
    """

    __tablename__ = "external_finding_decisions"
    __table_args__ = (
        UniqueConstraint("asset_id", "finding_key", "only_scan_id", name="uq_external_decision"),
    )

    id = Column(Integer, primary_key=True)
    asset_id = Column(Integer, ForeignKey("external_assets.id", ondelete="CASCADE"),
                      nullable=False, index=True)
    finding_key = Column(String(32), nullable=False)
    title = Column(String(300), default="")
    url = Column(String(1000), default="")
    # false_positive, severity or exception.
    kind = Column(String(16), nullable=False)
    severity = Column(String(16), default="")
    reason = Column(Text, default="")
    expires_at = Column(DateTime(timezone=True))
    decided_by = Column(String(120), default="")
    decided_at = Column(DateTime(timezone=True), default=utcnow)
    scan_id = Column(Integer)
    # 0 for a decision kept for every scan of the site, new ones included.
    # A scan's id for one that applies to that scan only, which wins over the
    # site's decision on that scan.
    only_scan_id = Column(Integer, default=0, nullable=False)


# --- Finding.updated_at ------------------------------------------------------
#
# Set on any flush that changes one of these, or the waiver on a finding.
# A hook rather than a line at every write, because there are dozens of those
# and the one somebody adds next year will not know about this column.

_TRACKED = ("state", "severity", "excepted", "triage", "custom_severity",
            "out_of_scope", "resolved_at", "exception_expires_at")


def _touch_findings(session, _context, _instances) -> None:
    from sqlalchemy import inspect as sa_inspect

    now = utcnow()
    for obj in list(session.new) + list(session.dirty):
        if isinstance(obj, Finding):
            if obj in session.new:
                obj.updated_at = obj.updated_at or now
                continue
            state = sa_inspect(obj)
            if any(state.attrs[name].history.has_changes() for name in _TRACKED):
                obj.updated_at = now
        elif isinstance(obj, Waiver):
            finding = obj.finding
            if finding is None and obj.finding_id:
                finding = session.get(Finding, obj.finding_id)
            if finding is not None and (obj in session.new
                                        or session.is_modified(obj)):
                finding.updated_at = now
            # Every way an exception is asked for sets requested_at, so the
            # grade is taken here rather than at each of them.
            if finding is not None and (
                    obj in session.new
                    or sa_inspect(obj).attrs.requested_at.history.has_changes()):
                obj.severity_asked = getattr(finding.severity, "value",
                                             finding.severity or "") or ""


def _install_touch_hook() -> None:
    from sqlalchemy import event
    from sqlalchemy.orm import Session as OrmSession

    if not event.contains(OrmSession, "before_flush", _touch_findings):
        event.listen(OrmSession, "before_flush", _touch_findings)


_install_touch_hook()
