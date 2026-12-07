#!/usr/bin/env python3
"""Reachability for operating system packages in a base image.

A grype row for an apk, deb or rpm package says only that it is installed.
This reads the image once, nothing run and nothing written to disk, and asks
two narrower questions: does a program the image starts link the package's
libraries, and does the image that ships start from this base at all.

  reachable  a program the image starts links it, directly or through
             another library, or opens it by name
  unlikely   only on evidence: the base is used by a build stage alone, or
             the package is libraries only, nothing started links or names
             them, and the build adds no native code this could not read
  unknown    everything else, with the reason

Usage: os_reach.py <rows.json> <ref> <checkout> <dockerfile> [--allow-private]
Prints the rows with `reachability` set where something could be said.  Any
failure prints the rows unchanged.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import re
import shlex
import sqlite3
import struct
import sys
import tarfile
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import image_fetch as F  # noqa: E402

VERSION = 1
REACHABLE, UNLIKELY, UNKNOWN = "reachable", "unlikely", "unknown"
OS_TYPES = ("apk", "deb", "rpm")
MAX_ELF = 256 * 1024 * 1024
MAX_SCRIPT = 256 * 1024
MAX_SCRIPTS_TOTAL = 64 * 1024 * 1024
MAX_DB_TOTAL = 256 * 1024 * 1024
MAX_FILES = 1_000_000
DEADLINE_SEC = 900

PKG_DB = re.compile(r"^(?:lib/apk/db/installed|var/lib/dpkg/status|var/lib/dpkg/info/[^/]+\.list|"
                    r"(?:var/lib/rpm|usr/lib/sysimage/rpm)/rpmdb\.sqlite)$")
LD_CONF = re.compile(r"^etc/(?:ld\.so\.conf|ld\.so\.conf\.d/[^/]+|ld-musl-[^/]+\.path)$")
DEFAULT_LIB_DIRS = ("lib", "usr/lib", "lib64", "usr/lib64", "usr/local/lib",
                    "lib/x86_64-linux-gnu", "usr/lib/x86_64-linux-gnu",
                    "lib/aarch64-linux-gnu", "usr/lib/aarch64-linux-gnu")
DEFAULT_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
# Loaded with dlopen by whatever runs, so a library here counts as started.
PLUGIN_DIR = re.compile(r"/(?:modules|extensions|lib-dynload|plugins?|site-packages|dist-packages|"
                        r"node_modules|gconv|engines(?:-\d+)?|ossl-modules|sasl2|security|jvm|"
                        r"gio|gdk-pixbuf[^/]*|krb5)/")
# Which program or library loads each kind of plugin.  A plugin counts only
# once its host is reached; a plugin directory not listed here always counts.
PLUGIN_HOSTS = [
    (re.compile(p), re.compile(h)) for p, h in (
        (r"/python[0-9.]*/|/(?:site|dist)-packages/|/lib-dynload/", r"^(?:python[0-9.]*|libpython)"),
        (r"/security/", r"^libpam\.so"),
        (r"/(?:ossl-modules|engines(?:-\d+)?)/", r"^libcrypto\.so"),
        (r"/gconv/", r"^libc\.so"),
        (r"/sasl2/", r"^libsasl2\.so"),
        (r"/krb5/", r"^libkrb5\.so"),
        (r"/php[0-9.]*/|/php/extensions/", r"^(?:php[0-9.]*|php-fpm[0-9.]*|php-cgi[0-9.]*|libphp)"),
        (r"/node_modules/", r"^node(?:js)?$"),
        (r"/jvm/", r"^(?:java|libjvm\.so)"),
        (r"/gio/", r"^libgio"),
        (r"/gdk-pixbuf", r"^libgdk_pixbuf"),
        (r"/nginx/modules/", r"^nginx$"),
        (r"/(?:apache2|httpd)/modules/", r"^(?:apache2|httpd)$"),
    )]
LIBC = re.compile(r"^(?:libc\.so|libc\.musl|ld-musl)")
ALWAYS_LOADED = re.compile(r"(?:^|/)(?:libnss_[^/]+|libgcc_s[^/]*|libresolv[^/]*)\.so")
SO_NAME = re.compile(rb"lib[A-Za-z0-9_+.-]{1,60}\.so(?:\.[0-9]+)*")
LIB_DIR = re.compile(r"(?:^|/)lib(?:32|64|x32)?/")
PATH_DIR = re.compile(r"^(?:usr/)?(?:local/)?s?bin/")
SHELLS = {"sh", "bash", "ash", "dash", "zsh", "busybox"}
WRAPPERS = {"tini", "dumb-init", "gosu", "su-exec", "env", "nohup", "exec", "setpriv",
            "runuser", "s6-setuidgid", "chpst", "timeout", "nice", "ionice", "stdbuf"}
KEYWORDS = {"if", "then", "else", "elif", "fi", "for", "while", "until", "do", "done", "case",
            "esac", "in", "function", "return", "local", "export", "set", "unset", "shift",
            "cd", "echo", "printf", "read", "test", "[", "[[", "]]", "true", "false", ":",
            ".", "source", "trap", "wait", "eval", "let", "declare", "readonly", "break",
            "continue", "exit", "umask", "ulimit", "type", "command", "hash", "alias", "{", "}"}
LEADING = {"then", "do", "else", "elif", "if", "while", "until", "!", "time"}
DROPS_USER = {"gosu", "su-exec", "s6-setuidgid", "chpst", "runuser"}
# Build steps that put native code into the image after this base.
ADDS_NATIVE = re.compile(r"\b(?:apk\s+add|apt(?:-get)?\s+(?:-\S+\s+)*install|(?:dnf|yum|microdnf|zypper)"
                         r"\s+(?:-\S+\s+)*install|rpm\s+-[iU]|dpkg\s+-i|docker-php-ext-install|"
                         r"pecl\s+install|make\s+install|cmake|gcc|cc\s|go\s+build|cargo\s+build|"
                         r"pip\d*\s+install|npm\s+(?:ci|install)|yarn|bundle\s+install|gem\s+install|"
                         r"curl\b|wget\b)", re.I)
SYSTEM_COPY = re.compile(r"^/(?:usr|lib|lib64|bin|sbin|etc|opt)(?:/|$)")


# --- reading the image ------------------------------------------------------

def parse_elf(data: bytes):
    """-> {"t", "needed", "soname", "paths", "interp", "dl"} or None."""
    if len(data) < 64 or data[:4] != b"\x7fELF":
        return None
    wide, end = data[4] == 2, "<" if data[5] == 1 else ">"
    try:
        e_type = struct.unpack_from(end + "H", data, 0x10)[0]
        if wide:
            phoff, = struct.unpack_from(end + "Q", data, 0x20)
            phent, phnum = struct.unpack_from(end + "HH", data, 0x36)
        else:
            phoff, = struct.unpack_from(end + "I", data, 0x1C)
            phent, phnum = struct.unpack_from(end + "HH", data, 0x2A)
        loads, dyn, interp = [], None, ""
        for i in range(min(phnum, 64)):
            at = phoff + i * phent
            if wide:
                p_type, = struct.unpack_from(end + "I", data, at)
                p_off, p_vaddr = struct.unpack_from(end + "QQ", data, at + 8)
                p_filesz, = struct.unpack_from(end + "Q", data, at + 32)
            else:
                p_type, p_off, p_vaddr = struct.unpack_from(end + "III", data, at)
                p_filesz, = struct.unpack_from(end + "I", data, at + 16)
            if p_type == 1:
                loads.append((p_vaddr, p_off, p_filesz))
            elif p_type == 2:
                dyn = (p_off, p_filesz)
            elif p_type == 3:
                interp = data[p_off:p_off + p_filesz].split(b"\0")[0].decode("utf-8", "replace")
        tags, size = {}, 16 if wide else 8
        if dyn:
            for at in range(dyn[0], min(dyn[0] + dyn[1], len(data) - size + 1), size):
                tag, val = struct.unpack_from(end + ("qQ" if wide else "iI"), data, at)
                if tag == 0:
                    break
                tags.setdefault(tag, []).append(val)

        def offset(vaddr):
            for v, o, n in loads:
                if v <= vaddr < v + n:
                    return o + vaddr - v
            return None

        strtab = offset((tags.get(5) or [0])[0]) if tags.get(5) else None

        def text(val):
            if strtab is None:
                return ""
            start = strtab + val
            stop = data.find(b"\0", start, start + 4096)
            return data[start:stop if stop >= 0 else start].decode("utf-8", "replace")

        paths = []
        for tag in (15, 29):            # DT_RPATH, DT_RUNPATH
            for val in tags.get(tag, []):
                paths.extend(p for p in text(val).split(":") if p)
        dl = sorted({m.decode() for m in SO_NAME.findall(data)})[:200]
        return {"t": e_type, "needed": [text(v) for v in tags.get(1, [])],
                "soname": text((tags.get(14) or [None])[0]) if tags.get(14) else "",
                "paths": paths, "interp": interp, "dl": dl}
    except struct.error:
        return None


class Image:
    """What the final image holds: files, links, ELF facts, package files."""

    def __init__(self):
        self.files = {}      # path -> "f" | ("l", target) ; ELF facts in self.elf
        self.elf = {}
        self.text = {}       # small executable scripts and loader config, by path
        self.db = {}         # package database files, by path
        self.config = {}
        self.digest = ""
        self.text_bytes = 0
        self.db_bytes = 0

    def _forget(self, p):
        for store in (self.files, self.elf, self.text, self.db):
            store.pop(p, None)

    def _drop(self, path, prefix_only=False):
        """A whiteout: the path, or only what is under it, is gone."""
        prefix = path + "/" if path else ""
        if not prefix_only:
            self._forget(path)
        for p in [p for p in self.files if p.startswith(prefix)]:
            self._forget(p)

    def layer(self, tar):
        for member in tar:
            path = F._clean(member.name)
            if not path:
                continue
            head, _, name = path.rpartition("/")
            if name == ".wh..wh..opq":
                self._drop(head, prefix_only=True)
                continue
            if name.startswith(".wh."):
                self._drop((head + "/" if head else "") + name[4:])
                continue
            self._forget(path)
            if len(self.files) >= MAX_FILES:
                raise F.FetchError("the image lists more files than this reads")
            if member.issym():
                self.files[path] = ("l", member.linkname)
            elif member.islnk():
                src = F._clean(member.linkname)
                self.files[path] = self.files.get(src, "f")
                for store in (self.elf, self.text, self.db):
                    if src in store:
                        store[path] = store[src]
            elif member.isreg():
                self.files[path] = "f"
                self._read(member, path, tar)

    def _read(self, member, path, tar):
        wants_db = PKG_DB.match(path) or LD_CONF.match(path)
        script = member.mode & 0o111 and member.size <= MAX_SCRIPT and \
            self.text_bytes + member.size <= MAX_SCRIPTS_TOTAL
        handle = tar.extractfile(member)
        if handle is None:
            return
        head = handle.read(4)
        if head == b"\x7fELF":
            if member.size <= MAX_ELF:
                facts = parse_elf(head + handle.read(MAX_ELF))
                if facts:
                    self.elf[path] = facts
            return
        if wants_db and member.size <= F.MAX_PACKAGE_RECORD and \
                self.db_bytes + member.size <= MAX_DB_TOTAL:
            self.db[path] = head + handle.read(F.MAX_PACKAGE_RECORD)
            self.db_bytes += len(self.db[path])
        elif script and head[:2] == b"#!":
            body = head + handle.read(MAX_SCRIPT)
            self.text[path] = body.decode("utf-8", "replace")
            self.text_bytes += len(body)

    def realpath(self, path: str) -> str:
        parts, out, hops = [p for p in path.strip("/").split("/")], [], 0
        while parts:
            part = parts.pop(0)
            if part in ("", "."):
                continue
            if part == "..":
                if out:
                    out.pop()
                continue
            here = "/".join(out + [part])
            entry = self.files.get(here)
            if isinstance(entry, tuple) and hops < 40:
                hops += 1
                target = entry[1]
                if target.startswith("/"):
                    out = []
                parts = [p for p in target.strip("/").split("/")] + parts
                continue
            out.append(part)
        return "/".join(out)


def open_image(ref: str, allow_private: bool) -> tuple:
    registry, repo, tag = F.parse_ref(ref)
    client = F.Client(allow_private)
    base = f"https://{registry}/v2/{repo}"
    manifest, digest = F.pick_manifest(client, base, tag)
    return client, base, manifest, digest


def read_image(client, base, manifest, digest) -> Image:
    img = Image()
    img.digest = digest
    cfg = (manifest.get("config") or {}).get("digest") or ""
    if re.fullmatch(r"sha256:[0-9a-f]{64}", cfg):
        doc, _, _ = client.get_json(f"{base}/blobs/{cfg}")
        img.config = (doc.get("config") or {}) if isinstance(doc, dict) else {}
    started = time.monotonic()
    for layer in manifest.get("layers") or []:
        if time.monotonic() - started > DEADLINE_SEC:
            raise F.FetchError("the image took too long to read")
        dg = layer.get("digest") or ""
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", dg):
            raise F.FetchError("a layer with no valid digest")
        resp, conn = client.get(f"{base}/blobs/{dg}")
        try:
            with tarfile.open(fileobj=F._layer_stream(resp, layer.get("mediaType") or ""),
                              mode="r|") as tar:
                img.layer(tar)
        finally:
            conn.close()
    return img


# --- packages ---------------------------------------------------------------

def _rpm_header(blob: bytes):
    if blob[:3] == b"\x8e\xad\xe8":
        blob = blob[8:]
    il, dl = struct.unpack_from(">II", blob, 0)
    store = 8 + il * 16
    tags = {}
    for i in range(min(il, 20000)):
        tag, typ, off, count = struct.unpack_from(">IIII", blob, 8 + i * 16)
        tags[tag] = (typ, store + off, count)

    def strings(tag):
        if tag not in tags:
            return []
        _t, at, count = tags[tag]
        out = []
        for _ in range(count):
            stop = blob.index(b"\0", at)
            out.append(blob[at:stop].decode("utf-8", "replace"))
            at = stop + 1
        return out

    def ints(tag):
        if tag not in tags:
            return []
        _t, at, count = tags[tag]
        return list(struct.unpack_from(">%dI" % count, blob, at))

    name = (strings(1000) or [""])[0]
    bases, dirs, idx = strings(1117), strings(1118), ints(1116)
    files = [(dirs[i] + b).lstrip("/") for b, i in zip(bases, idx) if i < len(dirs)]
    return name, files


def package_files(img: Image) -> dict:
    out = {}
    apk = img.db.get("lib/apk/db/installed")
    if apk:
        name, folder = "", ""
        for line in apk.decode("utf-8", "replace").splitlines():
            if line.startswith("P:"):
                name, folder = line[2:], ""
                out.setdefault(name, [])
            elif line.startswith("F:"):
                folder = line[2:]
            elif line.startswith("R:") and name:
                out[name].append((folder + "/" if folder else "") + line[2:])
    for path, data in img.db.items():
        if path.startswith("var/lib/dpkg/info/") and path.endswith(".list"):
            name = path.rsplit("/", 1)[1][:-5].split(":")[0]
            out.setdefault(name, []).extend(
                line.strip().lstrip("/") for line in data.decode("utf-8", "replace").splitlines()
                if line.strip() and line.strip() != "/.")
    for path in ("var/lib/rpm/rpmdb.sqlite", "usr/lib/sysimage/rpm/rpmdb.sqlite"):
        if path not in img.db:
            continue
        with tempfile.NamedTemporaryFile(dir="/dev/shm" if os.path.isdir("/dev/shm") else None,
                                         suffix=".sqlite") as tmp:
            tmp.write(img.db[path])
            tmp.flush()
            con = sqlite3.connect(f"file:{tmp.name}?mode=ro", uri=True)
            try:
                # The file comes from the image: no schema code runs, Packages
                # must be a plain table, and a query that runs long is stopped.
                con.execute("PRAGMA trusted_schema=OFF")
                kind = con.execute("SELECT type FROM sqlite_master WHERE name='Packages'").fetchone()
                if not kind or kind[0] != "table":
                    continue
                stop = time.monotonic() + 60
                con.set_progress_handler(lambda: time.monotonic() > stop, 10000)
                for (blob,) in con.execute("SELECT blob FROM Packages LIMIT 100000"):
                    try:
                        name, files = _rpm_header(bytes(blob))
                    except (struct.error, ValueError):
                        continue
                    if name:
                        out.setdefault(name, []).extend(files)
            except sqlite3.Error:
                pass         # an unreadable database says nothing about its packages
            finally:
                con.close()
    return out


# --- what starts -------------------------------------------------------------

def _logical_lines(text: str) -> list:
    out, cur = [], ""
    for line in text.splitlines():
        stripped = line.rstrip()
        if stripped.endswith("\\"):
            cur += stripped[:-1] + " "
            continue
        cur += stripped
        if cur.strip() and not cur.lstrip().startswith("#"):
            out.append(cur.strip())
        cur = ""
    return out


def _exec_form(value: str):
    value = value.strip()
    if value.startswith("["):
        try:
            parsed = json.loads(value)
            if isinstance(parsed, list) and all(isinstance(x, str) for x in parsed):
                return parsed
        except ValueError:
            pass
    return ["/bin/sh", "-c", value] if value else []


def _norm_ref(ref: str) -> str:
    ref = ref.strip().lower()
    for prefix in ("docker.io/", "index.docker.io/", "registry-1.docker.io/"):
        if ref.startswith(prefix):
            ref = ref[len(prefix):]
    if ref.startswith("library/"):
        ref = ref[8:]
    name = ref.split("@")[0]
    if ":" not in name.rsplit("/", 1)[-1]:
        ref = name + ":latest" + ref[len(name):]
    return ref


def dockerfile_plan(text: str, ref: str) -> dict:
    """The shipping stage's start command, and whether this base ships at all."""
    stages, cur = [], None
    for line in _logical_lines(text):
        word, _, rest = line.partition(" ")
        word = word.upper()
        if word == "FROM":
            parts = [p for p in rest.split() if not p.startswith("--")]
            image = parts[0] if parts else ""
            alias = parts[2].lower() if len(parts) >= 3 and parts[1].lower() == "as" else ""
            cur = {"from": image, "as": alias, "run": [], "copy_from": [], "ep": None,
                   "cmd": None, "health": None, "path": None, "copies": []}
            stages.append(cur)
        elif cur is None:
            continue
        elif word == "RUN":
            cur["run"].append(rest)
        elif word in ("COPY", "ADD"):
            m = re.search(r"--from=(\S+)", rest)
            args = [a for a in rest.split() if not a.startswith("--")]
            if m:
                cur["copy_from"].append((m.group(1).lower(), args[:-1]))
            elif word == "ADD" and any(re.search(r"\.(tar|tgz|gz|xz|bz2)$|^https?://", a) for a in args[:-1]):
                cur["run"].append("ADD " + rest)
            cur["copies"].append(args)
        elif word == "ENTRYPOINT":
            cur["ep"] = _exec_form(rest)
        elif word == "CMD":
            cur["cmd"] = _exec_form(rest)
        elif word == "HEALTHCHECK" and "CMD" in rest:
            cur["health"] = _exec_form(rest.split("CMD", 1)[1])
        elif word == "ENV":
            m = re.match(r"PATH[= ]\s*\"?([^\"]+)\"?", rest)
            if m:
                cur["path"] = m.group(1)
    if not stages:
        return {}
    names = {s["as"]: s for s in stages if s["as"]}

    def chain(stage):
        seen = []
        while stage and stage not in seen:
            seen.append(stage)
            stage = names.get(stage["from"].lower())
        return seen

    final = chain(stages[-1])
    root = final[-1]["from"]
    want = _norm_ref(ref)
    plan = {"ships": "$" in root or _norm_ref(root) == want, "final_from": root,
            "ep": None, "cmd": None, "health": None, "path": None, "native": [],
            "copies": []}
    # Root stage first, so later stages override.  An ENTRYPOINT clears the
    # command inherited from below it, as docker does.
    for stage in reversed(final):
        if stage["ep"] is not None:
            plan["ep"], plan["cmd"] = stage["ep"], []
        for key in ("cmd", "health", "path"):
            if stage[key] is not None:
                plan[key] = stage[key]
        plan["native"] += [r for r in stage["run"] if ADDS_NATIVE.search(r)]
        plan["native"] += ["COPY --from=%s %s" % (src, " ".join(a)) for src, a in stage["copy_from"]
                           if any(SYSTEM_COPY.match(x) for x in a) or src not in names]
        plan["copies"] += stage["copies"]
    if not plan["ships"]:
        # A build stage's base ships only through system files copied out of it.
        plan["leaked"] = [" ".join(a) for x in final for n, a in x["copy_from"]
                          if n in names and any(_norm_ref(c["from"]) == want for c in chain(names[n]))
                          and any(SYSTEM_COPY.match(p) for p in a)]
    return plan


def _commands(script: str) -> list:
    """First words of each command in a shell script, outside functions."""
    out = []
    funcs = set(re.findall(r"^\s*(?:function\s+)?([A-Za-z_][\w-]*)\s*\(\)", script, re.M))
    for line in _logical_lines(script):
        for part in re.split(r"\|\||&&|[;|&]|\$\(|`", line):
            try:
                words = shlex.split(part, comments=True)
            except ValueError:
                words = part.split()
            while words and (re.match(r"^[A-Za-z_]\w*=", words[0]) or words[0] in WRAPPERS
                             or words[0].startswith("-") or words[0] in LEADING):
                if words[0] in DROPS_USER and len(words) > 1:
                    words.pop(0)
                words.pop(0)
            if words and words[0] not in KEYWORDS and words[0] not in funcs \
                    and not words[0].startswith("$") and re.match(r"^[\w./+-]+$", words[0]):
                out.append(words[0])
    return out


class Reach:
    def __init__(self, img: Image, plan: dict, checkout: str = "", dockerfile: str = ""):
        self.img, self.plan = img, plan
        env = {e.split("=", 1)[0]: e.split("=", 1)[1] for e in img.config.get("Env") or []
               if isinstance(e, str) and "=" in e}
        self.path = (plan.get("path") or env.get("PATH") or DEFAULT_PATH).replace("$PATH", DEFAULT_PATH)
        self.lib_dirs = [d.strip("/") for d in env.get("LD_LIBRARY_PATH", "").split(":") if d]
        self.lib_dirs += self._ld_conf() + list(DEFAULT_LIB_DIRS)
        self.checkout, self.dockerfile = checkout, dockerfile
        self.parent = {}
        self.why = {}
        self.roots = []
        self.unresolved = []
        self.main_ok = False

    def _ld_conf(self):
        dirs = []
        for path, data in sorted(self.img.db.items()):
            if LD_CONF.match(path):
                for line in data.decode("utf-8", "replace").replace(":", "\n").splitlines():
                    line = line.split("#")[0].strip()
                    if line.startswith("/"):
                        dirs.append(line.strip("/"))
        return dirs

    def which(self, name: str) -> str:
        if "/" in name:
            real = self.img.realpath(name)
            return real if self.img.files.get(real) == "f" else ""
        for d in self.path.split(":"):
            real = self.img.realpath(d.strip("/") + "/" + name)
            if self.img.files.get(real) == "f":
                return real
        return ""

    def find_lib(self, name: str, origin: str, paths: list) -> str:
        if not name:
            return ""
        if "/" in name:
            real = self.img.realpath(name)
            return real if real in self.img.elf else ""
        dirs = [p.replace("$ORIGIN", "/" + origin).replace("${ORIGIN}", "/" + origin).strip("/")
                for p in paths] + self.lib_dirs
        for d in dirs:
            real = self.img.realpath(d + "/" + name)
            if real in self.img.elf:
                return real
        return ""

    def _repo_script(self, image_path: str) -> str:
        """A start script the Dockerfile copies in from the checkout."""
        if not self.checkout or not self.dockerfile:
            return ""
        base = os.path.dirname(os.path.join(self.checkout, self.dockerfile))
        for args in self.plan.get("copies") or []:
            if len(args) < 2:
                continue
            dest = args[-1]
            for src in args[:-1]:
                target = dest.rstrip("/") + "/" + os.path.basename(src) if dest.endswith("/") else dest
                if target.strip("/") == image_path.strip("/"):
                    full = os.path.realpath(os.path.join(base, src))
                    if full.startswith(os.path.realpath(self.checkout) + os.sep) and os.path.isfile(full):
                        with open(full, encoding="utf-8", errors="replace") as fh:
                            return fh.read(MAX_SCRIPT)
        return ""

    def start(self, argv: list, why: str, depth: int = 0, main: bool = False):
        if not argv or depth > 6:
            return
        name = argv[0]
        while os.path.basename(name) in WRAPPERS and len(argv) > 1:
            real = self.which(name)
            if real in self.img.elf:
                self.add_root(real, why)
            # Options, a user for the privilege droppers, a number for timeout.
            rest = [a for a in argv[1:] if not a.startswith("-")]
            if os.path.basename(name) in DROPS_USER and rest:
                rest = rest[1:]
            while rest and re.match(r"^[0-9.]+[smhd]?$", rest[0]):
                rest = rest[1:]
            if not rest:
                return
            argv, name = rest, rest[0]
        real = self.which(name)
        if not real:
            script = self._repo_script(name) if name.startswith("/") else ""
            if script:
                if main:
                    self.main_ok = True
                self._script(script, f"{why} ({name})", depth)
            else:
                self.unresolved.append(name)
            return
        if main:
            self.main_ok = True
        if real in self.img.elf:
            self.add_root(real, why)
            if os.path.basename(real) in SHELLS and "-c" in argv[1:]:
                at = argv.index("-c")
                if at + 1 < len(argv):
                    self._script(argv[at + 1], why, depth)
            return
        text = self.img.text.get(real) or self._repo_script("/" + real)
        if text:
            first = text.splitlines()[0][2:].split() if text.startswith("#!") else []
            if first:
                self.start(first, f"{why} ({name})", depth + 1)
            self._script(text, f"{why} ({name})", depth)

    def _script(self, text: str, why: str, depth: int):
        for name in dict.fromkeys(_commands(text)):
            self.start([name], why, depth + 1)

    def add_root(self, path: str, why: str):
        if path not in self.parent:
            self.parent[path] = None
            self.why[path] = why
            self.roots.append((path, why))

    def walk(self):
        plugins = {}
        start = [p for p, _w in self.roots]
        # Nothing loads a plugin until something runs.
        for p in self.img.elf if start else []:
            if ALWAYS_LOADED.search(p):
                plugins[p] = LIBC
            elif PLUGIN_DIR.search("/" + p):
                host = next((h for pat, h in PLUGIN_HOSTS if pat.search("/" + p)), None)
                if host is None:
                    start.append(p)
                    self.why.setdefault(p, "a plugin in a folder programs load from")
                else:
                    plugins[p] = host
        for p in start:
            self.parent.setdefault(p, None)
        self._follow(list(dict.fromkeys(start)))
        # Plugins whose host is now reached are loaded too, until nothing changes.
        while plugins:
            names = {os.path.basename(p) for p in self.parent}
            ready = [p for p, host in plugins.items()
                     if p not in self.parent and any(host.match(n) for n in names)]
            if not ready:
                break
            for p in ready:
                host = plugins.pop(p)
                self.parent[p] = None
                self.why[p] = "loaded by the C library" if host is LIBC else "a plugin its host loads"
            self._follow(ready)

    def _follow(self, queue):
        while queue:
            path = queue.pop()
            facts = self.img.elf.get(path) or {}
            origin = os.path.dirname(path)
            wanted = list(facts.get("needed") or []) + [facts.get("interp") or ""]
            wanted += list(facts.get("dl") or [])
            for name in wanted:
                lib = self.find_lib(name, origin, facts.get("paths") or [])
                if lib and lib not in self.parent:
                    self.parent[lib] = path
                    queue.append(lib)

    def top(self, path: str) -> str:
        seen = set()
        while self.parent.get(path) and path not in seen:
            seen.add(path)
            path = self.parent[path]
        return path

    def via(self, path: str) -> str:
        chain, seen, top = [], set(), path
        while path and path not in seen:
            seen.add(path)
            chain.append(os.path.basename(path))
            top, path = path, self.parent.get(path)
        return "%s, %s" % (" -> ".join(reversed(chain)), self.why.get(top, "started"))


def judge(reach: Reach, files: list) -> tuple:
    img = reach.img
    real = {img.realpath(f) for f in files}
    elfs = [f for f in real if f in img.elf]
    linked = [f for f in elfs if f in reach.parent]
    if linked:
        # The shortest chain is the plainest reason.
        best = min(linked, key=lambda f: (reach.top(f) not in dict(reach.roots),
                                          reach.via(f).count("->"), f))
        return REACHABLE, ("runs in the image: %s" % reach.via(best))
    if not elfs:
        return UNKNOWN, ("holds no program or library, so whether it matters depends on "
                         "what reads its files")
    # An executable has a loader and no soname; a library is the other way round.
    programs = [f for f in elfs if PATH_DIR.match(f) or img.elf[f].get("t") == 2
                or (img.elf[f].get("interp") and not img.elf[f].get("soname"))]
    if programs:
        return UNKNOWN, ("installed with programs on the PATH (%s) that the image does not "
                         "start; the application could still run them"
                         % ", ".join(sorted({os.path.basename(p) for p in programs})[:4]))
    if not reach.main_ok:
        return UNKNOWN, ("libraries only, but the start command is not in this base image, so "
                         "what it links is not known")
    if reach.plan.get("native"):
        return UNKNOWN, ("libraries only, and nothing the base image starts links them, but the "
                         "build adds native code this does not read (%s)"
                         % reach.plan["native"][0][:80])
    started = ", ".join(sorted({os.path.basename(p) for p, _w in reach.roots})[:4])
    return UNLIKELY, ("libraries only, and nothing the image starts (%s) links them or opens "
                      "them by name" % started)


# --- glue ---------------------------------------------------------------------

def _cache_dir() -> str:
    root = os.environ.get("GHSCAN_CACHE_DIR") or os.path.join(
        os.environ.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache"), "gcr")
    return os.path.join(root, "os-reach")


def _cache_load(key: str):
    path = os.path.join(_cache_dir(), key + ".json.gz")
    try:
        with gzip.open(path, "rt", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def _cache_save(key: str, value) -> None:
    folder = _cache_dir()
    try:
        os.makedirs(folder, exist_ok=True)
        tmp = os.path.join(folder, key + ".tmp")
        with gzip.open(tmp, "wt", encoding="utf-8") as fh:
            json.dump(value, fh)
        os.replace(tmp, os.path.join(folder, key + ".json.gz"))
        kept = sorted((os.path.getmtime(os.path.join(folder, n)), n) for n in os.listdir(folder))
        for _t, name in kept[:-200]:
            os.remove(os.path.join(folder, name))
    except OSError:
        pass


def image_facts(ref: str, allow_private: bool):
    """-> (Image, package files), from the cache when this digest was read before."""
    client, base, manifest, digest = open_image(ref, allow_private)
    key = hashlib.sha256(f"{VERSION}:{digest}".encode()).hexdigest()[:32]
    cached = _cache_load(key)
    if cached:
        img = Image()
        img.files = {k: (tuple(v) if isinstance(v, list) else v) for k, v in cached["files"].items()}
        img.elf, img.text, img.config = cached["elf"], cached["text"], cached["config"]
        img.db = {k: v.encode("latin-1") for k, v in cached.get("conf", {}).items()}
        return img, cached["packages"]
    img = read_image(client, base, manifest, digest)
    packages = package_files(img)
    _cache_save(key, {"at": time.time(), "digest": img.digest, "files": img.files,
                      "elf": img.elf, "text": img.text, "config": img.config,
                      "conf": {k: v.decode("latin-1") for k, v in img.db.items()
                               if LD_CONF.match(k)},
                      "packages": packages})
    return img, packages


def apply(rows: list, img: Image, packages: dict, plan: dict, checkout="", dockerfile="") -> list:
    if plan and not plan.get("ships", True):
        leaked = plan.get("leaked") or []
        for row in rows:
            if (row.get("package") or {}).get("type") not in OS_TYPES:
                continue
            if leaked:
                verdict, reason = UNKNOWN, ("this base builds; the image that ships starts from "
                                            "%s but copies %s out of it" % (plan["final_from"], leaked[0][:80]))
            else:
                verdict, reason = UNLIKELY, ("this base is only a build stage; the image that ships "
                                             "starts from %s and copies no system files out of it"
                                             % plan["final_from"])
            row.setdefault("reachability", {}).update(verdict=verdict, reason=reason)
        return rows
    plan = plan or {}
    reach = Reach(img, plan, checkout, dockerfile)
    cfg = img.config
    ep = plan["ep"] if plan.get("ep") is not None else (cfg.get("Entrypoint") or [])
    cmd = plan["cmd"] if plan.get("cmd") is not None else (cfg.get("Cmd") or [])
    main = list(ep or []) or list(cmd or [])
    reach.start(main, "started by the image", main=True)
    if ep and cmd:
        reach.start(list(cmd), "the image's command")
    if plan and plan.get("health"):
        reach.start(plan["health"], "its health check")
    reach.walk()
    if os.environ.get("OS_REACH_DEBUG"):
        print("roots:", reach.roots[:20], "main_ok:", reach.main_ok,
              "unresolved:", reach.unresolved[:20], "native:", plan.get("native", [])[:3],
              file=sys.stderr)
    for row in rows:
        pkg = row.get("package") or {}
        if pkg.get("type") not in OS_TYPES:
            continue
        files = packages.get(pkg.get("name") or "")
        if files is None:
            continue
        verdict, reason = judge(reach, files)
        row.setdefault("reachability", {}).update(verdict=verdict, reason=reason)
    return rows


def main(argv) -> int:
    args = [a for a in argv[1:] if not a.startswith("--")]
    allow_private = "--allow-private" in argv[1:]
    if len(args) != 4:
        print(__doc__, file=sys.stderr)
        return 2
    rows_path, ref, checkout, dockerfile = args
    with open(rows_path, encoding="utf-8") as fh:
        rows = json.load(fh)
    try:
        if not any((r.get("package") or {}).get("type") in OS_TYPES for r in rows):
            raise F.FetchError("no operating system packages")
        text = ""
        full = os.path.realpath(os.path.join(checkout, dockerfile))
        if dockerfile and full.startswith(os.path.realpath(checkout) + os.sep) and os.path.isfile(full):
            with open(full, encoding="utf-8", errors="replace") as fh:
                text = fh.read(1024 * 1024)
        plan = dockerfile_plan(text, ref) if text else {}
        if plan and not plan.get("ships", True):
            rows = apply(rows, Image(), {}, plan)
        else:
            img, packages = image_facts(ref, allow_private)
            rows = apply(rows, img, packages, plan, checkout, dockerfile)
    except Exception as exc:  # noqa: BLE001  any failure keeps the rows as they were
        print(f"{type(exc).__name__}: {exc}", file=sys.stderr)
    json.dump(rows, sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
