"""Which repositories a scan may skip because nothing in them has changed.

Skipped only on positive evidence: every branch head on the host is where it
was at the last full scan, and that scan was the same scan (scanner code,
engines, settings, rule files, the repository's branch scope).  Anything not
known means scan it.  A skipped repository is not counted as scanned, so none
of its findings is closed by the skip.
"""

from __future__ import annotations

import functools
import hashlib
import json
import logging
import os
import shutil
from datetime import timedelta
from pathlib import Path

log = logging.getLogger("gcr.incremental")

ENGINES = ("gitleaks", "trufflehog", "syft", "grype", "osv-scanner", "trivy",
           "semgrep", "codeql", "checkov", "zizmor")
# Settings that change how long a scan takes, not what it finds.
QUIET_SCAN_KEYS = ("branch_scope", "incremental", "parallel_repos",
                   "timeout_per_repo_sec", "randomize_order")
# Files rewritten on every run, whose contents say nothing about the rules.
QUIET_FILE_KEYS = ("resume_file", "known_file")
MAX_HASH_FILE = 64 * 1024 * 1024


@functools.lru_cache(maxsize=1)
def code_digest() -> str:
    """The scanner as installed: its code, rule files and engine versions."""
    from app.config import settings

    home = Path(settings.scanner_bin).resolve().parent.parent
    h = hashlib.sha256()
    for sub in ("bin", "lib", "config", "schema"):
        root = home / sub
        if not root.is_dir():
            continue
        for path in sorted(p for p in root.rglob("*") if p.is_file()):
            h.update(str(path.relative_to(home)).encode() + b"\0")
            try:
                h.update(path.read_bytes())
            except OSError:
                h.update(b"?")
    for name in ENGINES:
        found = shutil.which(name)
        if found:
            try:
                st = os.stat(found)
                h.update(f"{name}:{st.st_size}:{int(st.st_mtime)}\0".encode())
            except OSError:
                pass
    for info in sorted(home.glob("scanner-venv/lib/python*/site-packages/*.dist-info")):
        h.update(info.name.encode() + b"\0")
    return h.hexdigest()


def _with_file_digests(value, out_dir: str):
    # A path to a file stands for its contents: the temp directory's name
    # changes every run, and the rules inside the file are what matter.
    if isinstance(value, dict):
        return {k: _with_file_digests(v, out_dir) for k, v in value.items()
                if k not in QUIET_FILE_KEYS}
    if isinstance(value, list):
        return [_with_file_digests(v, out_dir) for v in value]
    if isinstance(value, str) and value.startswith("/") and len(value) < 4096:
        path = Path(value)
        try:
            if path.is_file() and path.stat().st_size <= MAX_HASH_FILE:
                return "file:" + hashlib.sha256(path.read_bytes()).hexdigest()
        except OSError:
            pass
        return value.replace(out_dir, "")
    return value


def fingerprint(document: dict, out_dir: Path) -> str:
    """What a scan with this config is, apart from which repositories it reads."""
    doc = json.loads(json.dumps(document))
    for key in ("output", "rate_limit"):
        doc.pop(key, None)
    github = doc.get("github") or {}
    doc["github"] = {"branches": github.get("branches")}
    clone = doc.get("clone") or {}
    for key in ("workdir", "keep_clones"):
        clone.pop(key, None)
    scan = doc.get("scan") or {}
    for key in QUIET_SCAN_KEYS:
        scan.pop(key, None)
    h = hashlib.sha256(code_digest().encode())
    h.update(json.dumps(_with_file_digests(doc, str(out_dir)), sort_keys=True).encode())
    return h.hexdigest()


def repo_fingerprint(scan_fingerprint: str, scope_rule) -> str:
    """The scan's fingerprint with this repository's branch scope folded in."""
    if not scan_fingerprint:
        return ""
    rule = json.dumps(scope_rule, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(f"{scan_fingerprint}\0{rule}".encode()).hexdigest()


def _kev_ids() -> set:
    path = Path(os.environ.get("GHSCAN_TI_CACHE")
                or Path(os.environ.get("HOME") or "/tmp") / ".cache/ghscan/intel") / "kev.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return {k for k in data if isinstance(k, str) and k.startswith("CVE-")}
    except (OSError, ValueError):
        return set()


def known(session, connection, scan_fp: str, scope_rules: dict, days: int) -> dict:
    """{full_name: heads digest} for every repository this run may skip."""
    from app.core.models import Finding, FindingKind, FindingState, Repository, utcnow

    since = (utcnow() - timedelta(days=max(1, int(days)))).replace(tzinfo=None)
    query = (session.query(Repository.full_name, Repository.remote_heads_digest,
                           Repository.scan_fingerprint)
             .filter(Repository.remote_heads_digest.isnot(None),
                     Repository.remote_heads_digest != "",
                     # A history walk still in progress continues on the next run.
                     Repository.history_complete.is_(True),
                     Repository.last_scanned_at.isnot(None),
                     Repository.last_scanned_at >= since))
    if connection is not None:
        query = query.filter(Repository.connection_id == connection.id)
    out = {}
    for name, digest, stored in query:
        if name and stored and stored == repo_fingerprint(scan_fp, scope_rules.get(name)):
            out[name] = digest
    if not out:
        return out
    # Exploited status is set at ingest.  A repository with an advisory that
    # has joined the exploited list since is scanned, so it gets the mark.
    kev = _kev_ids()
    if kev:
        stale = {name for (name,) in (
            session.query(Finding.repository).distinct()
            .filter(Finding.kind == FindingKind.DEPENDENCY,
                    Finding.state != FindingState.FIXED,
                    Finding.known_exploited.is_(False),
                    Finding.vulnerability_id.in_(sorted(kev))))}
        for name in stale:
            out.pop(name, None)
    return out
