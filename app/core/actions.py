"""The work list as changes to make, not as rows.

One rebuild clears every fixable advisory in a stale base image, one upgrade
clears every advisory a package version answers, and two rules that land on
the same lines about the same weakness are one fix.  Like grouping.py this is
a way of reading findings, never of storing them: nothing is merged in the
database, and each action links to the findings behind it.
"""

from __future__ import annotations

import re
from urllib.parse import urlencode

from app.core.grouping import RANK
from app.core.models import Finding, FindingKind, FindingState, Severity

# Read at most this many findings, worst first, so a large estate stays quick.
MAX_ROWS = 20000
# Two code findings this close, sharing a CWE, are taken to be one problem.
NEAR_LINES = 3
QUIET = (Severity.LOW, Severity.INFO, Severity.UNKNOWN)

COLUMNS = (Finding.id, Finding.kind, Finding.severity, Finding.repository,
           Finding.file_path, Finding.line, Finding.rule, Finding.cwe,
           Finding.engines, Finding.package_name, Finding.package_source,
           Finding.package_version, Finding.fixed_in, Finding.manifest_path,
           Finding.image_ref, Finding.known_exploited, Finding.vulnerability_id,
           Finding.cvss_score, Finding.risk_score, Finding.title, Finding.reachability)


def _base(query):
    """Open findings on the work list: nothing waived, set aside or out of scope."""
    return query.filter(Finding.state == FindingState.OPEN,
                        Finding.excepted.is_(False),
                        Finding.out_of_scope.is_(False),
                        ~Finding.triage.in_(["third_party", "advisory", "not_applicable"]))


def _link(repo: str, q: str = "", kind: str = "") -> str:
    params = {"repo": repo}
    if q:
        params["q"] = q[:120]
    if kind:
        params["kind"] = kind
    return "/findings?" + urlencode(params)


def _version_key(text: str) -> tuple:
    return tuple(int(p) if p.isdigit() else 0 for p in re.split(r"[^0-9]+", text) if p)


def _cwes(row) -> set:
    return {c.strip().upper().replace("CWE-", "") for c in (row.cwe or "").split(",") if c.strip()}


class _Action:
    __slots__ = ("kind", "title", "detail", "members", "link", "rules", "engines")

    def __init__(self, kind, title, link):
        self.kind, self.title, self.link = kind, title, link
        self.detail = ""
        self.members, self.rules, self.engines = [], [], []

    def add(self, row):
        self.members.append(row)
        for name, bucket in ((row.rule, self.rules), *((e, self.engines) for e in
                             (row.engines or "").split(","))):
            name = (name or "").strip()
            if name and name not in bucket:
                bucket.append(name)

    def as_dict(self) -> dict:
        worst = max(self.members, key=lambda r: RANK.get(r.severity, 0))
        return {"kind": self.kind, "title": self.title, "detail": self.detail,
                "link": self.link, "count": len(self.members), "severity": worst.severity,
                "exploited": any(r.known_exploited for r in self.members),
                "score": max((r.risk_score or 0) for r in self.members),
                "rules": self.rules, "engines": self.engines}


def _dependency(rows: list, out: dict) -> None:
    for r in rows:
        name = r.package_source or r.package_name or ""
        fixed = (r.fixed_in or "").strip()
        if r.image_ref and fixed and not r.known_exploited:
            # One rebuild clears every advisory its distribution has a fix for.
            key = ("rebuild", r.repository, r.image_ref)
            act = out.get(key) or _Action(
                "rebuild", f"Rebuild from a current {r.image_ref}",
                _link(r.repository, r.image_ref, "dependency"))
        elif fixed:
            where = r.image_ref or r.manifest_path or ""
            key = ("upgrade", r.repository, name, where)
            act = out.get(key) or _Action(
                "upgrade", f"Upgrade {name}" + (f" in {where}" if where else ""),
                _link(r.repository, name, "dependency"))
        else:
            key = ("no-fix", r.repository, name, r.image_ref or "")
            act = out.get(key) or _Action(
                "no-fix", f"No fixed version of {name} yet",
                _link(r.repository, name, "dependency"))
        out[key] = act
        act.add(r)
    for key, act in out.items():
        if act.kind == "rebuild":
            top = max(act.members, key=lambda r: (RANK.get(r.severity, 0), r.cvss_score or 0))
            act.detail = (f"clears {len(act.members)} advisories with a fix in the image's own "
                          f"distribution (highest: {top.package_name} {top.vulnerability_id}"
                          + (f", CVSS {top.cvss_score}" if top.cvss_score is not None else "") + ")")
            runs = sum(1 for r in act.members if r.reachability == "reachable")
            idle = sum(1 for r in act.members if r.reachability == "unlikely")
            if runs or idle:
                act.detail += f"; {runs} in code the image runs, {idle} in code it does not"
        elif act.kind == "upgrade":
            fixes = sorted({(r.fixed_in or "").split(",")[0].strip() for r in act.members} - {""},
                           key=_version_key)
            act.detail = (f"to {fixes[-1]}" if fixes else "") + \
                f", answering {len(act.members)} advisor{'y' if len(act.members) == 1 else 'ies'}"


def _code(rows: list, out: dict) -> None:
    # One action per rule in a file, then rules that agree on the same lines
    # about the same weakness are folded into one.
    by_rule = {}
    for r in rows:
        key = (r.repository, r.file_path or "", r.rule or "")
        by_rule.setdefault(key, []).append(r)
    files = {}
    for (repo, path, rule), members in by_rule.items():
        files.setdefault((repo, path), []).append(members)
    for (repo, path), groups in files.items():
        merged = []
        for members in groups:
            home = None
            for other in merged:
                if _cwes(members[0]) & _cwes(other[0]) and any(
                        abs((a.line or 0) - (b.line or 0)) <= NEAR_LINES
                        for a in members for b in other):
                    home = other
                    break
            if home is None:
                merged.append(list(members))
            else:
                home.extend(members)
        for members in merged:
            first = min(members, key=lambda r: r.line or 0)
            rules = list(dict.fromkeys(r.rule for r in members if r.rule))
            places = len({r.line for r in members})
            title = (f"Fix {rules[0]}" if len(rules) == 1 else f"Fix what {len(rules)} rules agree on") \
                + f" in {path or 'the repository'}" + (f":{first.line}" if places == 1 and first.line else "")
            act = _Action("fix", title, _link(repo, path or rules[0]))
            for r in members:
                act.add(r)
            if places > 1:
                act.detail = f"{places} places in this file"
            elif len(rules) > 1:
                act.detail = "one problem, reported by more than one rule"
            out[("fix", repo, path, first.id)] = act


def build(query, limit: int = 200) -> dict:
    """-> {"actions": [...], "quiet": {...}, "total": n, "read": n, "trimmed": bool}."""
    rows = (_base(query).with_entities(*COLUMNS)
            .order_by(Finding.risk_score.desc(), Finding.id).limit(MAX_ROWS + 1).all())
    trimmed = len(rows) > MAX_ROWS
    rows = rows[:MAX_ROWS]
    loud = [r for r in rows if r.severity not in QUIET or r.known_exploited]
    quiet = [r for r in rows if not (r.severity not in QUIET or r.known_exploited)]

    out = {}
    _dependency([r for r in loud if r.kind == FindingKind.DEPENDENCY], out)
    _code([r for r in loud if r.kind in (FindingKind.CODE, FindingKind.MISCONFIGURATION)], out)
    for r in loud:
        if r.kind == FindingKind.CREDENTIAL:
            act = _Action("rotate", f"Rotate the credential in {r.file_path or 'the history'}"
                          + (f":{r.line}" if r.line else ""), f"/findings/{r.id}")
            act.add(r)
            out[("rotate", r.id)] = act

    actions = sorted((a.as_dict() for a in out.values()),
                     key=lambda a: (-int(a["exploited"]), -a["score"],
                                    -RANK.get(a["severity"], 0), -a["count"], a["title"]))
    tally = {}
    for r in quiet:
        k = getattr(r.kind, "value", r.kind)
        tally[k] = tally.get(k, 0) + 1
    return {"actions": actions[:limit], "more": max(0, len(actions) - limit),
            "quiet": tally, "quiet_total": len(quiet), "total": len(rows),
            "trimmed": trimmed, "action_count": len(actions)}
