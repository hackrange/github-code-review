"""Unique people writing code, by month and over a year.

Most code security tools are licensed per committer, so the number somebody
needs is how many different people wrote commits.  A yearly count overstates
it, since people come and go, so the page gives both: the people seen across
the whole year, and the average of each month's own count.

The scanner reads this off the clone on every scan: every branch, the month a
commit landed (UTC) and its author.  A person is an email address, folded to
lower case, with GitHub's numbered noreply form folded to the login.  Two
addresses for one person count twice unless the repository's .mailmap joins
them.  Bots are left out here, at read time, so changing the rule needs no
rescan.
"""

from __future__ import annotations

import csv
import io
import json
import re
from datetime import datetime, timedelta, timezone

MONTH = re.compile(r"^\d{4}-(0[1-9]|1[0-2])$")
PER_MONTH_CAP = 5000
_NOREPLY = re.compile(r"^\d+\+([^@]+)@users\.noreply\.github\.com$")
_BOT_NAMES = re.compile(
    r"\[bot\]$|^(dependabot|renovate|renovate-bot|snyk-bot|github-actions|"
    r"semantic-release-bot|greenkeeper|mend-bolt|whitesource|imgbot|"
    r"pre-commit-ci|codecov|allcontributors)\b", re.I)
_BOT_EMAILS = re.compile(
    r"\[bot\]@|^(noreply@github\.com|action@github\.com|bot@renovateapp\.com|"
    r"support@dependabot\.com|.*@dependabot\.com)$", re.I)
# Days without a fresh read before a repository's numbers are called old.
STALE_DAYS = 35


def identity(email: str) -> str:
    """The key one person is counted under."""
    email = (email or "").strip().lower()
    hit = _NOREPLY.match(email)
    return f"{hit.group(1)}@users.noreply.github.com" if hit else email


def is_bot(email: str, name: str) -> bool:
    return bool(_BOT_EMAILS.search((email or "").strip())
                or _BOT_NAMES.search((name or "").strip()))


def store(session, repo, said: dict) -> int:
    """Keep what one scan read.  -> how many months were written.

    Only the months the scan covered are replaced.  Anything malformed is
    dropped rather than allowed to fail the ingest.
    """
    from app.core.models import CommitterMonth, utcnow

    since = str(said.get("since") or "")
    months = said.get("months")
    if not MONTH.match(since) or not isinstance(months, dict):
        return 0
    (session.query(CommitterMonth)
     .filter(CommitterMonth.repository == repo.full_name,
             CommitterMonth.month >= since)
     .delete(synchronize_session=False))
    now = utcnow()
    written = 0
    for month, people in sorted(months.items()):
        if not (isinstance(month, str) and MONTH.match(month) and month >= since
                and isinstance(people, list)):
            continue
        kept, seen, commits = [], set(), 0
        for row in people:
            if not isinstance(row, list) or not row or not isinstance(row[0], str):
                continue
            email = row[0].strip()[:320]
            if not email or email.lower() in seen:
                continue
            seen.add(email.lower())
            name = str(row[1])[:200] if len(row) > 1 and row[1] is not None else ""
            count = row[2] if len(row) > 2 and isinstance(row[2], int) and row[2] > 0 else 1
            kept.append([email, name, count])
            commits += count
            if len(kept) >= PER_MONTH_CAP:
                break
        if not kept:
            continue
        session.add(CommitterMonth(repository=repo.full_name,
                                   organization=repo.organization or "",
                                   month=month, authors=json.dumps(kept),
                                   commits=commits, read_at=now))
        written += 1
    return written


# ------------------------------------------------------------------ periods

def _shift(month: str, by: int) -> str:
    year, mon = int(month[:4]), int(month[5:7])
    index = year * 12 + (mon - 1) + by
    return f"{index // 12:04d}-{index % 12 + 1:02d}"


def _this_month(now: datetime) -> str:
    return now.strftime("%Y-%m")


def period_months(period: str, now: datetime = None) -> tuple:
    """-> (label, months listed, months that are whole).

    "last12" is the twelve whole months before this one.  A year is its
    twelve months, cut at this month when it is the current year; the month
    in progress is shown but left out of the average.
    """
    now = now or datetime.now(timezone.utc)
    current = _this_month(now)
    if period and re.fullmatch(r"\d{4}", period):
        months = [f"{period}-{m:02d}" for m in range(1, 13)]
        months = [m for m in months if m <= current]
        whole = [m for m in months if m < current]
        return f"Calendar year {period}", months, whole
    months = [_shift(current, -i) for i in range(12, 0, -1)]
    return "Last 12 whole months", months, months


def periods(session, now: datetime = None) -> list:
    """The choices for the period picker: last 12 months, then each year held."""
    from sqlalchemy import func

    from app.core.models import CommitterMonth

    now = now or datetime.now(timezone.utc)
    years = set()
    low, high = session.query(func.min(CommitterMonth.month),
                              func.max(CommitterMonth.month)).one()
    if low and high:
        years.update(range(int(low[:4]), int(high[:4]) + 1))
    years.add(now.year)
    return [("last12", "Last 12 whole months")] + [
        (str(y), f"Calendar year {y}") for y in sorted(years, reverse=True)]


def clean_period(value: str) -> str:
    value = (value or "").strip()
    if re.fullmatch(r"\d{4}", value) and 2000 <= int(value) <= 2100:
        return value
    return "last12"


# ------------------------------------------------------------------ summary

def summary(session, period: str = "last12", organization: str = "",
            names=None, now: datetime = None) -> dict:
    """Everything the page shows.

    names is the set of repository full names the viewer may see, or None
    for everything.
    """
    from app.core.models import CommitterMonth, Repository

    now = now or datetime.now(timezone.utc)
    label, months, whole = period_months(period, now)
    query = session.query(CommitterMonth.repository, CommitterMonth.organization,
                          CommitterMonth.month, CommitterMonth.authors)
    if months:
        query = query.filter(CommitterMonth.month >= months[0],
                             CommitterMonth.month <= months[-1])
    else:
        query = query.filter(CommitterMonth.id.is_(None))
    if organization:
        query = query.filter(CommitterMonth.organization == organization)

    per_month = {m: {"people": set(), "commits": 0, "repos": set()} for m in months}
    people, orgs, bots = {}, {}, set()
    for repo, org, month, authors in query:
        if names is not None and repo not in names:
            continue
        bucket = per_month.get(month)
        if bucket is None:
            continue
        try:
            rows = json.loads(authors or "[]")
        except ValueError:
            continue
        for row in rows:
            if not isinstance(row, list) or not row:
                continue
            email = str(row[0])
            name = str(row[1]) if len(row) > 1 else ""
            count = row[2] if len(row) > 2 and isinstance(row[2], int) else 1
            key = identity(email)
            if not key:
                continue
            if is_bot(email, name):
                bots.add(key)
                continue
            bucket["people"].add(key)
            bucket["commits"] += count
            bucket["repos"].add(repo)
            person = people.setdefault(key, {"email": key, "name": "", "named": "",
                                             "months": set(), "commits": 0,
                                             "repos": set(), "orgs": set()})
            # The name from the newest month, since people change them.
            if name and month >= person["named"]:
                person["name"], person["named"] = name, month
            person["months"].add(month)
            person["commits"] += count
            person["repos"].add(repo)
            person["orgs"].add(org or "")
            orgs.setdefault(org or "", {m: set() for m in months})[month].add(key)

    seen_before = set()
    monthly = []
    for m in months:
        b = per_month[m]
        new = b["people"] - seen_before
        seen_before |= b["people"]
        monthly.append({"month": m, "label": datetime.strptime(m, "%Y-%m").strftime("%b %Y"),
                        "unique": len(b["people"]), "new": len(new),
                        "commits": b["commits"], "repos": len(b["repos"]),
                        "partial": m not in whole})
    counted = [r["unique"] for r in monthly if not r["partial"]]
    average = (sum(counted) / len(counted)) if counted else 0.0
    peak = max((r for r in monthly if not r["partial"]), key=lambda r: r["unique"], default=None)
    low = min((r for r in monthly if not r["partial"]), key=lambda r: r["unique"], default=None)

    org_rows = []
    for org, by_month in orgs.items():
        counts = [len(by_month[m]) for m in whole]
        everyone = set().union(*by_month.values())
        org_rows.append({"organization": org or "(none)", "unique": len(everyone),
                         "average": (sum(counts) / len(counts)) if counts else 0.0,
                         "peak": max(counts) if counts else 0})
    org_rows.sort(key=lambda r: (-r["unique"], r["organization"]))

    person_rows = sorted(
        ({"email": p["email"], "name": p["name"], "months": len(p["months"]),
          "first": min(p["months"]), "last": max(p["months"]),
          "commits": p["commits"], "repos": len(p["repos"]),
          "organizations": ", ".join(sorted(o for o in p["orgs"] if o))}
         for p in people.values()),
        key=lambda r: (-r["months"], -r["commits"], r["email"]))

    # How much of the estate this rests on.
    repos = session.query(Repository.full_name, Repository.organization,
                          Repository.archived)
    if organization:
        repos = repos.filter(Repository.organization == organization)
    in_scope = {r.full_name for r in repos
                if (names is None or r.full_name in names) and not r.archived}
    from sqlalchemy import func

    newest = dict(session.query(CommitterMonth.repository, func.max(CommitterMonth.read_at))
                  .group_by(CommitterMonth.repository).all())
    cutoff = now - timedelta(days=STALE_DAYS)

    def _aware(v):
        return v if v is None or v.tzinfo else v.replace(tzinfo=timezone.utc)

    read = {n for n in in_scope if n in newest}
    old = {n for n in read if newest[n] is not None and _aware(newest[n]) < cutoff}
    return {
        "period": period, "label": label, "organization": organization,
        "months": months, "whole_months": len(whole),
        "monthly": monthly, "average": round(average, 1),
        "unique": len(people), "peak": peak, "low": low,
        "organizations": org_rows, "people": person_rows,
        "bots": len(bots),
        "coverage": {"repositories": len(in_scope), "read": len(read),
                     "unread": len(in_scope - read), "old": len(old)},
        "generated_at": now.strftime("%Y-%m-%d %H:%M UTC"),
    }


def chart(monthly: list) -> dict:
    """Bars for the monthly chart, with the average drawn across them."""
    width, height = 720, 220
    pad_left, pad_top, pad_bottom = 48, 14, 28
    plot_w, plot_h = width - pad_left - 12, height - pad_top - pad_bottom
    values = [r["unique"] for r in monthly]
    top = max(values) if values and max(values) > 0 else 1
    # A round number at the top, so the grid reads cleanly.
    step_size = max(1, -(-top // 4))
    top = step_size * 4
    step = plot_w / max(1, len(monthly))
    gap = 6 if step > 20 else 2
    bars = []
    for i, r in enumerate(monthly):
        h = plot_h * r["unique"] / top
        bars.append({"x": round(pad_left + i * step + gap / 2, 1),
                     "y": round(pad_top + plot_h - h, 1),
                     "w": round(max(1.0, step - gap), 1), "h": round(h, 1),
                     "cx": round(pad_left + i * step + step / 2, 1),
                     "row": r})
    grid = [{"y": round(pad_top + plot_h * (1 - k / 4), 1), "value": step_size * k}
            for k in range(5)]
    counted = [r["unique"] for r in monthly if not r["partial"]]
    avg = (sum(counted) / len(counted)) if counted else 0
    return {"width": width, "height": height, "pad_left": pad_left,
            "bars": bars, "grid": grid,
            "avg_y": round(pad_top + plot_h * (1 - avg / top), 1) if counted else None,
            "label_y": height - 9, "empty": not any(values)}


# ------------------------------------------------------------------ exports

PEOPLE_COLUMNS = ["email", "name", "months", "first", "last", "commits",
                  "repos", "organizations"]
MONTHLY_COLUMNS = ["month", "unique", "new", "commits", "repos", "partial"]


def csv_text(found: dict, what: str) -> str:
    from app.core.reports import _quote_formula

    out = io.StringIO()
    writer = csv.writer(out)
    if what == "monthly":
        writer.writerow(MONTHLY_COLUMNS)
        for r in found["monthly"]:
            writer.writerow([_quote_formula(str("yes" if r[c] is True else
                                                "" if r[c] is False else r[c]))
                             for c in MONTHLY_COLUMNS])
        writer.writerow([])
        writer.writerow(["average_per_month", found["average"]])
        writer.writerow(["unique_in_period", found["unique"]])
    else:
        writer.writerow(PEOPLE_COLUMNS)
        for r in found["people"]:
            writer.writerow([_quote_formula(str(r[c])) for c in PEOPLE_COLUMNS])
    return out.getvalue()
