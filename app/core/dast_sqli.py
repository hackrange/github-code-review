"""Settle an engine's SQL injection guess with a safe re-test of our own.

Wapiti's SQL injection checks are heuristics: a database error word in the
answer, or a page that changed after a quote.  On a WordPress site, where
WordPress itself turns ?p= into a number, that is usually noise, and somebody
had to open a shell and try it by hand.

The test here asks the same question with requests that cannot change data:

* every request is a GET, to the scanned host only, a handful per finding;
* the only things added to a value are a quote, digits and a minus sign, and
  the operators that join two strings in SQL ( ' ' , || and + );
* no SQL keyword is ever sent: no SLEEP, UNION, AND, OR, comments or a second
  statement, so nothing runs that the page's own query would not;
* a parameter or address that sounds like an action (delete, logout, pay) is
  never re-sent at all, since even its normal value could do something.

What it can prove:

* Arithmetic.  For a number, 987654321-987650735 is sent.  If the page answers
  as it does for the real value, the database did the subtraction: injectable.
  If it answers as it does for 987654321, the input was cut to a number: safe.
* Joining.  For text, the value is split and joined back in SQL (js'||'on).
  If that answers like the real value while a bare quote breaks the page, the
  database read our quote as its own: injectable.
* Error text.  A database error that only the quote produced.

Anything else, a firewall block, a page that changes on its own, a parameter
that changes nothing visible, is reported as not settled, with the steps a
person can run.  A guess is never called safe without the proof above.
"""

from __future__ import annotations

import re
import shlex
import time
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

SQLI = re.compile(r"\bsql\b.*\binjection\b|\bsqli\b", re.I)
_PARAM = re.compile(r"\bin ([A-Za-z0-9_.\[\]-]{1,80})\s*$")
_ACTION = re.compile(
    r"(^|[^a-z])(delete|del|remove|drop|destroy|purge|logout|logoff|signout|"
    r"unsubscribe|cancel|approve|reject|pay|payment|purchase|checkout|transfer|"
    r"reset|update|edit|save|submit|send|action|do|cmd|exec|execute|run|"
    r"activate|deactivate|disable|enable|confirm|vote)([^a-z]|$)", re.I)
_DB_ERROR = re.compile(
    r"you have an error in your sql syntax|warning:\s*mysqli?_|mysql_fetch|"
    r"SQLSTATE\[|WordPress database error|ORA-\d{5}|PG::SyntaxError|"
    r"unterminated quoted string|quoted string not properly terminated|"
    r"unclosed quotation mark|Microsoft OLE DB Provider|ODBC SQL Server Driver|"
    r"SQLite3?::|sqlite_|syntax error at or near|Incorrect syntax near", re.I)
_WAF = re.compile(
    r"attention required!? \| cloudflare|sorry, you have been blocked|"
    r"cf-error-details|request rejected|access denied|web application firewall|"
    r"incapsula incident|mod_security|not acceptable!|the requested url was rejected",
    re.I)
_TOKEN = re.compile(r"[A-Za-z0-9+/_=-]{24,}")
_SPLIT = re.compile(r"[\n>,;]")
BIG = 987654321
JOINERS = ("' '", "'||'", "'+'")
PAUSE = 0.3
MAX_CANDIDATES = 4
MAX_PER_SCAN = 10


def param_of(f: dict) -> str:
    return str(f.get("param") or "") or (
        (_PARAM.search(str(f.get("title") or "")) or [None, ""])[1])


def _request_url(f: dict) -> str:
    line = str(f.get("request") or "").split("\n")[0].strip()
    m = re.match(r"GET\s+(\S+)", line)
    if m:
        target = m.group(1)
        if target.startswith("/"):
            u = urlparse(str(f.get("url") or ""))
            return urlunparse(u._replace(path=urlparse(target).path,
                                         query=urlparse(target).query))
        return target
    return str(f.get("url") or "")


def _method(f: dict) -> str:
    m = re.match(r"\s*([A-Z]+)\s", str(f.get("request") or f.get("evidence") or ""))
    return m.group(1) if m else "GET"


def why_not(f: dict, host: str) -> str:
    """Why this lead cannot be re-tested automatically, or "" when it can."""
    if f.get("tool") not in ("wapiti",) or not SQLI.search(str(f.get("title") or "")):
        return "not a SQL injection lead"
    name = param_of(f)
    if not name:
        return "the engine did not say which parameter"
    if _method(f) != "GET":
        return "it was found in a form post, and only a GET is ever re-sent"
    url = _request_url(f)
    if (urlparse(url).hostname or "").lower() != (host or "").lower():
        return "the address is not on the scanned host"
    if _ACTION.search(name) or _ACTION.search(urlparse(url).path or ""):
        return ("the parameter or the address sounds like an action, so even its normal "
                "value is not re-sent")
    return ""


def _with(url: str, name: str, value) -> str:
    u = urlparse(url)
    q = [(k, v) for k, v in parse_qsl(u.query, keep_blank_values=True) if k != name]
    if value is not None:
        q.append((name, str(value)))
    return urlunparse(u._replace(query=urlencode(q)))


def _sig(r: dict) -> dict:
    body = str(r.get("body") or "")
    lines = {_TOKEN.sub("#", x).strip() for x in _SPLIT.split(body)}
    lines.discard("")
    loc = ""
    for k, v in (r.get("headers") or {}).items():
        if str(k).lower() == "location":
            loc = str(v)
    return {"status": int(r.get("status") or 0), "location": loc, "lines": lines,
            "body": body, "size": len(body)}


def _gap(a: dict, b: dict) -> int:
    return len(a["lines"] ^ b["lines"])


def _blocked(s: dict) -> bool:
    return s["status"] in (403, 406, 429) or (s["status"] >= 400 and bool(_WAF.search(s["body"])))


class _Judge:
    """same() and differ() with the page's own noise taken into account."""

    def __init__(self, noise: int = 0):
        self.noise = noise

    def same(self, a, b) -> bool:
        if a["status"] != b["status"] or a["location"] != b["location"]:
            return False
        return 300 <= a["status"] < 400 or _gap(a, b) <= self.noise + 2

    def differ(self, a, b) -> bool:
        if a["status"] != b["status"] or a["location"] != b["location"]:
            return True
        return _gap(a, b) >= 2 * self.noise + 4


def _candidates(f: dict, url: str, name: str, page: dict) -> list:
    out = []
    for k, v in parse_qsl(urlparse(str(f.get("url") or "")).query):
        if k == name and v:
            out.append(v)
    body = page.get("body") or ""
    esc = re.escape(name)
    out += re.findall(r"[?&;]" + esc + r"=([A-Za-z0-9_.-]{1,40})", body)
    # Ids the page names its own records by: post-3586, data-id="12", item_7.
    out += re.findall(r"(?:post|postid|id|item|product|page|article)[-_=\"']{1,2}(\d{1,9})\b",
                      body, re.I)
    out += ["1", "2"]
    seen, keep = set(), []
    for v in out:
        if v not in seen and v != str(BIG):
            seen.add(v)
            keep.append(v)
    return keep[:MAX_CANDIDATES]


def retest(f: dict, host: str, fetch, allow_private: bool = False) -> dict:
    """-> {verdict, detail, value, steps}.  verdict is confirmed, refuted or
    unsettled.  steps lists every request sent, for the record."""
    steps = []

    def get(url, label):
        time.sleep(PAUSE)
        r = fetch(url, allow_private=allow_private, follow=False, body_limit=262144)
        s = _sig(r)
        steps.append({"label": label, "url": url, "status": s["status"],
                      "location": s["location"][:200], "size": s["size"]})
        return s

    def done(verdict, detail, value=""):
        return {"verdict": verdict, "detail": detail, "value": value, "steps": steps}

    reason = why_not(f, host)
    if reason:
        return done("unsettled", reason)
    name = param_of(f)
    url = _request_url(f)
    page = get(_with(url, name, None), "the page without the parameter")
    if page["status"] == 0:
        return done("unsettled", "the site did not answer the re-test")
    if _blocked(page):
        return done("unsettled", (f"a firewall answered {page['status']} to the plain page, so "
                                  f"this server is not let through to the site"))
    cands = _candidates(f, url, name, page)
    # Error text first: it needs no visible difference, only the quote.
    first = get(_with(url, name, cands[0]), f"a real looking value, {name}={cands[0]}")
    quote = get(_with(url, name, cands[0] + "'\""), "the value with a quote and a double quote")
    if _blocked(quote) and not _blocked(first):
        return done("unsettled", (f"a firewall answered {quote['status']} to a quote, so "
                                  f"the site behind it was not reached"), cands[0])
    if _DB_ERROR.search(quote["body"]) and not _DB_ERROR.search(first["body"]):
        return done("confirmed", (f"a quote added to {name}={cands[0]} made the page show a "
                                  f"database error, which the clean value does not"), cands[0])
    value = base = junk = junk_value = None
    for v in cands:
        j = str(BIG) if v.isdigit() else v + "zq9x"
        a = first if v == cands[0] else get(_with(url, name, v), f"a real looking value, {name}={v}")
        b = get(_with(url, name, j), f"a value that cannot exist, {name}={j}")
        if _blocked(a) or _blocked(b):
            continue
        if _Judge().differ(a, b):
            value, base, junk, junk_value = v, a, b, j
            break
    if value is None:
        return done("unsettled", (f"no value of {name} the scanner tried changed the page "
                                  f"it could see, so the parameter cannot be judged from "
                                  f"outside"), "")
    again = get(_with(url, name, value), f"the real value again, {name}={value}")
    junk2 = get(_with(url, name, junk_value), "the impossible value again")
    judge = _Judge(max(_gap(base, again), _gap(junk, junk2)))
    if not judge.differ(base, junk):
        return done("unsettled", "the page changes on its own between two identical "
                                 "requests, so a difference proves nothing", value)
    if value != cands[0]:
        quote = get(_with(url, name, value + "'\""), "the value with a quote and a double quote")
    if _blocked(quote):
        return done("unsettled", (f"a firewall answered {quote['status']} to a quote, so "
                                  f"the site behind it was not reached"), value)
    if _DB_ERROR.search(quote["body"]) and not _DB_ERROR.search(base["body"]):
        return done("confirmed", (f"a quote added to {name}={value} made the page show a "
                                  f"database error, which the clean value does not"), value)
    if value.isdigit():
        expr = f"{BIG}-{BIG - int(value)}"
        sums = get(_with(url, name, expr), f"arithmetic that equals the real value, {expr}")
        if _blocked(sums):
            return done("unsettled", f"a firewall answered {sums['status']} to {expr}", value)
        if judge.same(sums, base) and judge.differ(sums, junk):
            return done("confirmed", (f"{name}={expr} answered like {name}={value}, so the "
                                      f"database did the subtraction: the value reaches the "
                                      f"query as SQL"), value)
        if judge.same(sums, junk) and judge.same(quote, base):
            return done("refuted", (f"{name} is cut to a number before any query: "
                                    f"{name}={value} with a quote answered exactly like "
                                    f"{name}={value}, and {expr} answered like {BIG}, "
                                    f"not like {value}"), value)
        return done("unsettled", "the answers did not line up either way", value)
    for joiner in JOINERS:
        cut = value[:-1] + joiner + value[-1] if len(value) > 1 else value + joiner
        joined = get(_with(url, name, cut), f"the value split and joined in SQL, {cut}")
        if _blocked(joined):
            continue
        if judge.differ(quote, base) and judge.same(joined, base):
            return done("confirmed", (f"a quote broke {name}={value}, and {cut} answered "
                                      f"like the clean value, so the database joined our "
                                      f"two strings: the quote reached the query"), value)
    if judge.same(quote, base):
        return done("refuted", (f"a quote and a double quote in {name}={value} changed "
                                f"nothing, so the value does not reach a query as text "
                                f"the quote could break"), value)
    return done("unsettled", "the answers did not line up either way", value)


def apply(f: dict, result: dict) -> dict:
    """The finding with the re-test's answer.  The title stays, so a person's
    decision on it, which is keyed on the title, still applies."""
    verdict = result.get("verdict")
    out = dict(f, retest={k: result.get(k) for k in ("verdict", "detail", "value", "steps")})
    out["retest"]["at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    if verdict == "confirmed":
        out.update(severity="critical", answer="confirmed", verified=result["detail"])
    elif verdict == "refuted":
        out.update(severity="info", answer="not_reproduced", verified=result["detail"])
    out["how_to_test"] = how_to_test(out, result.get("value") or "", result.get("detail", "")
                                     if verdict == "unsettled" else "")
    return out


def _curl(url: str, fmt: str) -> str:
    return f"curl -sk -A gcr-retest -o /dev/null -w {shlex.quote(fmt)} {shlex.quote(url)}"


def how_to_test(f: dict, value: str = "", why: str = "") -> str:
    """Steps a person can run by hand, with what each answer means."""
    name = param_of(f)
    if not name:
        return ""
    url = _request_url(f)
    v = value or "VALUE"
    fmt = "%{http_code} %{redirect_url} %{size_download}\\n"
    lines = []
    if why:
        lines += [f"Why a person is needed: {why}.", ""]
    lines += [
        f"What this checks: whether {name} reaches a database query as SQL.  Every "
        "request is a plain GET with no SQL keywords, so nothing is changed or slowed.",
        "",
    ]
    if not value:
        lines += [f"First find a real value of {name}: open the site, find a link or form "
                  f"that sends {name}, and put its value where VALUE is below.", ""]
    lines += [
        "1. A real value and one that cannot exist.  They must answer differently, or "
        "the parameter changes nothing you can see and this test cannot judge it.",
        "   " + _curl(_with(url, name, v), fmt),
        "   " + _curl(_with(url, name, str(BIG) if (value or "1").isdigit() else v + "zq9x"), fmt),
        "",
        "2. The real value with a quote and a double quote.",
        "   " + _curl(_with(url, name, v + "'\""), fmt),
        "   The same answer as the real value in step 1 means the quote never reached a "
        "query.",
        "",
    ]
    if (value or "1").isdigit():
        expr = f"{BIG}-{BIG - int(value)}" if value else f"{BIG + 1}-1"
        lines += [
            "3. Ask the database to do arithmetic that equals the real value.",
            "   " + _curl(_with(url, name, expr), fmt),
            f"   Like the real value: the database did the math, it is injectable.  Like "
            f"{BIG}: the input was cut to a number, it is safe.",
            "",
        ]
    else:
        cut = v[:-1] + "'||'" + v[-1] if len(v) > 1 else v + "'||'"
        lines += [
            "3. Split the value and join it back in SQL (MySQL: ' ' , Oracle, PostgreSQL "
            "and SQLite: || , SQL Server: + ).",
            "   " + _curl(_with(url, name, cut), fmt),
            "   If step 2 broke the page but this answers like the real value, the database "
            "joined the two halves: it is injectable.",
            "",
        ]
    lines += [
        "4. Database error text after the quote.",
        f"   curl -sk -A gcr-retest {shlex.quote(_with(url, name, v + chr(39) + chr(34)))} "
        "| grep -iE 'sql syntax|mysqli?_|SQLSTATE|database error|ORA-[0-9]|syntax error'",
        "   Any line printed is a database error the quote caused: it is injectable.",
        "",
        "A 403, 406 or 429, or a firewall page, means a firewall stopped the request and "
        "proves nothing either way.  Ask for the testing address to be let through, or "
        "test the origin server.  Do not send SLEEP, UNION or similar to a live site "
        "without the owner's approval.",
    ]
    return "\n".join(lines)
