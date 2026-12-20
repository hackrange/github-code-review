"""Trace a PHP expression back to what it is built from.

One question is answered here: can anything but fixed text and numbers reach
this expression?  Whatever is not understood counts as "yes", so a wrong
answer keeps a finding in front of a person rather than hiding it.
"""
import bisect
import copy
import os
import re

SUPERGLOBALS = {"$_GET", "$_POST", "$_REQUEST", "$_COOKIE", "$_SERVER",
                "$_FILES", "$_ENV", "$_SESSION", "$GLOBALS", "$argv",
                "$http_response_header", "$php_errormsg"}
NUMERIC_TYPES = {"int", "float", "bool", "integer", "double", "boolean"}
MODIFIERS = {"public", "private", "protected", "readonly", "null"}

# The result is a number or a truth value whatever went in.
NUMERIC_CALLS = {
    "intval", "floatval", "doubleval", "boolval", "count", "sizeof", "strlen",
    "mb_strlen", "round", "abs", "ceil", "floor", "time", "mt_rand", "rand",
    "random_int", "strtotime", "array_sum", "array_product", "crc32", "ord",
    "is_array", "is_string", "is_numeric", "is_int", "is_null", "is_bool",
    "in_array", "array_key_exists", "ctype_digit", "ctype_alnum",
    "ctype_alpha", "strcmp", "strcasecmp", "str_contains", "str_starts_with",
    "str_ends_with", "function_exists", "method_exists", "defined", "microtime",
    "bin2hex", "dechex", "hexdec", "mktime", "filemtime", "filesize",
}
# The result holds nothing the arguments did not.
PURE_CALLS = {
    "implode", "join", "array_keys", "array_values", "array_unique",
    "array_filter", "array_merge", "array_slice", "array_reverse",
    "array_fill", "array_fill_keys", "array_combine", "array_flip",
    "array_column", "array_diff", "array_intersect", "array_pad", "range",
    "str_repeat", "str_pad", "trim", "rtrim", "ltrim", "strtoupper",
    "strtolower", "ucfirst", "ucwords", "lcfirst", "sprintf", "vsprintf",
    "substr", "mb_substr", "min", "max", "str_replace", "nl2br", "date",
    "gmdate", "number_format", "array_map", "strval", "mb_strtolower",
    "mb_strtoupper", "strrev", "array_shift", "array_pop", "end", "reset",
    "current", "array_key_first", "array_key_last", "array_chunk",
}
# These produce a plain list, so its keys are numbers.
LIST_CALLS = {"array_values", "explode", "range", "array_keys", "str_split",
              "preg_split", "array_fill", "file", "mb_str_split"}
# argument positions these write to
OUT_PARAMS = {
    "preg_match": {2}, "preg_match_all": {2}, "parse_str": {1},
    "mb_parse_str": {1}, "exec": {1, 2}, "array_push": {0},
    "array_unshift": {0}, "array_splice": {0}, "array_walk": {0},
    "settype": {0}, "proc_open": {2}, "sscanf": {2, 3, 4, 5, 6},
    "str_replace": {3}, "similar_text": {2}, "getimagesize": {1},
    "openssl_sign": {1}, "openssl_encrypt": {7}, "openssl_seal": {1, 3},
    "openssl_open": {1}, "preg_replace_callback": {4}, "headers_sent": {0, 1},
    "extract": {0}, "str_ireplace": {3}, "preg_replace": {4}, "preg_filter": {4},
    "system": {1}, "passthru": {1}, "dns_get_record": {2, 3}, "getmxrr": {1, 2},
    "is_callable": {2}, "fsockopen": {2, 3}, "stream_socket_client": {1, 2},
    "socket_recv": {1}, "socket_recvfrom": {1, 4, 5}, "flock": {2},
    "openssl_private_encrypt": {1}, "openssl_public_encrypt": {1},
    "openssl_private_decrypt": {1}, "openssl_public_decrypt": {1},
    "openssl_pkey_export": {1}, "openssl_csr_export": {1}, "openssl_x509_export": {1},
    "ldap_get_option": {2}, "ldap_parse_result": {2, 3, 4, 5, 6},
    "bindcolumn": {1}, "bindparam": {1}, "curl_multi_exec": {1},
}
# every argument may be written
OUT_ALL = {"bind_result", "mysqli_stmt_bind_result", "fscanf", "mb_convert_variables",
           "array_multisort"}
LOOPS = {"for", "foreach", "while"}
POISON = {"extract", "eval", "get_defined_vars", "create_function"}
STOPS = {"exit", "die", "return", "throw", "continue", "break"}
ASSIGN_VALUE = {"=", ".=", "+=", "??=", "|=", "&=", "^="}
ASSIGN_NUMBER = {"-=", "*=", "/=", "%=", "**=", "<<=", ">>="}
COMPARE = {"===", "!==", "==", "!=", "<>", "<", ">", "<=", ">=", "<=>",
           "&&", "||"}
WORD_OPS = {"and", "or", "xor", "instanceof"}
ARITH = {"-", "*", "/", "%", "**", "<<", ">>"}

_OPS = ["<=>", "===", "!==", "**=", "...", "<<=", ">>=", "??=", "?->", "==",
        "!=", "<>", "<=", ">=", "&&", "||", "??", "?:", "->", "=>", "::",
        "++", "--", "+=", "-=", "*=", "/=", ".=", "%=", "|=", "&=", "^=",
        "<<", ">>", "**"]
TOKEN = re.compile(
    r"(?P<ws>\s+)"
    r"|(?P<com>(?://|\#(?!\[))[^\n]*?(?=\?>|\n|$)|/\*.*?(?:\*/|$))"
    r"|(?P<close>\?>)"
    r"|(?P<here><<<[ \t]*(?P<hq>['\"]?)(?P<hid>[A-Za-z_]\w*)(?P=hq)\r?\n)"
    r"|(?P<s>'(?:[^'\\]|\\.)*')"
    r"|(?P<d>\"(?:[^\"\\]|\\.)*\")"
    r"|(?P<bt>`(?:[^`\\]|\\.)*`)"
    r"|(?P<v>\$[A-Za-z_]\w*)"
    r"|(?P<n>0[xX][0-9a-fA-F_]+|\d[\d_]*(?:\.\d+)?(?:[eE][+-]?\d+)?|\.\d+)"
    r"|(?P<i>[A-Za-z_\\][\w\\]*)"
    r"|(?P<o>" + "|".join(re.escape(op) for op in _OPS) + r"|[^\s\w])"
    r"|(?P<x>.)", re.S)
OPEN_TAG = re.compile(r"<\?(?:php(?=\s|$)|=|(?!xml))")
# Anchored, and nothing in it but letters, digits and a few marks.
SAFE_REGEX = re.compile(
    r"^(.)\^(?:\[(?:a-z|A-Z|0-9|a-f|A-F|\\d|\\w|[_.\-])+\]|\\d|\\w)"
    r"(?:[+*]|\{\d+(?:,\d*)?\})?\$\1[iuD]*$")


class Tok:
    __slots__ = ("k", "v", "pos")

    def __init__(self, kind, value, pos):
        self.k, self.v, self.pos = kind, value, pos


def _interpolations(body: str) -> list:
    """The expressions a double quoted string or heredoc writes in."""
    found, index, size = [], 0, len(body)
    while index < size:
        char = body[index]
        if char == "\\":
            index += 2
            continue
        if char == "{" and body[index + 1:index + 2] == "$":
            depth, end = 0, index
            while end < size:
                if body[end] == "{":
                    depth += 1
                elif body[end] == "}":
                    depth -= 1
                    if depth == 0:
                        break
                end += 1
            found.append(body[index + 1:end])
            index = end + 1
            continue
        if char == "$" and body[index + 1:index + 2] == "{":
            found.append("?")           # ${expr}: not followed
            index += 2
            continue
        if char == "$":
            name = re.match(r"\$[A-Za-z_]\w*", body[index:])
            if name:
                expression = name.group(0)
                rest = body[index + len(expression):]
                sub = re.match(r"\[(\$[A-Za-z_]\w*|-?\d+|[A-Za-z_]\w*)\]", rest)
                prop = re.match(r"->[A-Za-z_]\w*", rest)
                if sub:
                    key = sub.group(1)
                    if not (key.startswith("$") or key.lstrip("-").isdigit()):
                        key = "'%s'" % key
                    expression += "[%s]" % key
                    index += len(sub.group(0))
                elif prop:
                    expression += prop.group(0)
                    index += len(prop.group(0))
                found.append(expression)
                index += len(name.group(0))
                continue
        index += 1
    return found


def tokenize(text: str, php: bool = False) -> list:
    toks, index, size = [], 0, len(text)
    while index < size:
        if not php:
            opened = OPEN_TAG.search(text, index)
            if not opened:
                break
            index = opened.end()
            php = True
            if opened.group(0) == "<?=":
                toks.append(Tok("i", "echo", opened.start()))
            continue
        found = TOKEN.match(text, index)
        if not found:
            break
        kind = found.lastgroup
        if kind in ("hq", "hid"):
            kind = "here"
        value = found.group(0)
        start = index
        index = found.end()
        if kind in ("ws", "com"):
            continue
        if kind == "close":
            toks.append(Tok("o", ";", start))
            php = False
        elif kind == "here":
            closing = re.compile(r"^[ \t]*" + re.escape(found.group("hid")) + r"\b", re.M)
            end = closing.search(text, index)
            body = text[index:end.start() if end else size]
            index = end.end() if end else size
            if found.group("hq") == "'":
                toks.append(Tok("s", body, start))
            else:
                toks.append(Tok("d", _interpolations(body), start))
        elif kind == "s":
            toks.append(Tok("s", value[1:-1], start))
        elif kind == "d":
            inside = _interpolations(value[1:-1])
            if not inside and "\\" not in value:
                toks.append(Tok("s", value[1:-1], start))
            else:
                toks.append(Tok("d", inside, start))
        elif kind == "bt":
            toks.append(Tok("x", value, start))
        elif kind == "o" and value == "$":
            toks.append(Tok("x", value, start))
        else:
            toks.append(Tok(kind, value, start))
    return toks


class TokList:
    """Tokens and where each bracket closes."""

    def __init__(self, toks):
        self.t = toks
        self.match = {}
        stack = []
        pairs = {")": "(", "]": "[", "}": "{"}
        for index, tok in enumerate(toks):
            if tok.k != "o":
                continue
            if tok.v in "([{" and len(tok.v) == 1:
                stack.append(index)
            elif tok.v in pairs:
                while stack and toks[stack[-1]].v != pairs[tok.v]:
                    stack.pop()
                if stack:
                    opened = stack.pop()
                    self.match[opened] = index
                    self.match[index] = opened

    def is_op(self, index, *values):
        if index < 0 or index >= len(self.t):
            return False
        tok = self.t[index]
        return tok.k == "o" and tok.v in values

    def word(self, index):
        """A lower case identifier at this place, or ""."""
        if index < 0 or index >= len(self.t) or self.t[index].k != "i":
            return ""
        return self.t[index].v.lower()

    def top(self, a, b):
        """Indexes between a and b that are not inside a bracket."""
        index = a
        while index < b:
            yield index
            tok = self.t[index]
            if tok.k == "o" and tok.v in ("(", "[", "{") and self.match.get(index, -1) > index:
                index = self.match[index] + 1
            else:
                index += 1

    def split(self, a, b, *separators):
        parts, start = [], a
        for index in self.top(a, b):
            if self.is_op(index, *separators):
                parts.append((start, index))
                start = index + 1
        parts.append((start, b))
        return parts

    def expr_end(self, a, limit=None):
        """Where the expression starting at a stops."""
        end = len(self.t) if limit is None else limit
        index = a
        while index < end:
            tok = self.t[index]
            if tok.k == "o":
                if tok.v in ("(", "[", "{") and self.match.get(index, -1) > index:
                    index = self.match[index] + 1
                    continue
                if tok.v in (";", ",", ")", "]", "}"):
                    return index
            index += 1
        return end


class Func:
    """A function, method, closure or arrow function.  The file is one too."""

    def __init__(self):
        self.name = None
        self.cls = None
        self.params = []        # (name, numeric, by reference, default range)
        self.uses = {}          # name -> captured by reference
        self.head = 0
        self.body = (0, 0)
        self.arrow = False
        self.var = None         # the variable a closure is kept in
        self.parent = None
        self.children = []
        self.file = None
        self.assumed = None
        self.use_range = (0, 0)

    @property
    def kind(self):
        if self.parent is None and self.name is None and not self.arrow and self.head < 0:
            return "file"
        if self.arrow:
            return "arrow"
        return "function" if self.name else "closure"

    def param(self, name):
        for entry in self.params:
            if entry[0] == name:
                return entry
        return None


class Parsed:
    """One PHP file: its tokens and the functions in it."""

    def __init__(self, text: str, path: str = ""):
        self.path = path
        self.text = text
        self.tl = TokList(tokenize(text))
        self.lines = [m.start() for m in re.finditer(r"\n", text)]
        self.root = Func()
        self.root.head = -1
        self.root.body = (0, len(self.tl.t))
        self.root.file = self
        self.funcs = []
        self._own = {}
        self._structure()

    def line_of(self, index):
        if index >= len(self.tl.t):
            return len(self.lines) + 1
        return bisect.bisect_left(self.lines, self.tl.t[index].pos) + 1

    def first_at_line(self, line):
        """The first token on or after this line."""
        if line <= 1:
            return 0
        offset = self.lines[line - 2] + 1 if line - 2 < len(self.lines) else len(self.text)
        low, high = 0, len(self.tl.t)
        while low < high:
            mid = (low + high) // 2
            if self.tl.t[mid].pos < offset:
                low = mid + 1
            else:
                high = mid
        return low

    def _params(self, a, b):
        tl, out = self.tl, []
        for start, end in tl.split(a, b, ","):
            names = [i for i in range(start, end) if tl.t[i].k == "v"]
            if not names:
                continue
            at = names[0]
            types = {tl.t[i].v.lower().lstrip("\\") for i in range(start, at)
                     if tl.t[i].k == "i"} - MODIFIERS
            spread = any(tl.is_op(i, "...") for i in range(start, at))
            numeric = bool(types) and types <= NUMERIC_TYPES and not spread
            by_ref = any(tl.is_op(i, "&") for i in range(start, at))
            default = (at + 2, end) if tl.is_op(at + 1, "=") else None
            out.append((tl.t[at].v, numeric, by_ref or spread, default))
        return out

    def _structure(self):
        tl = self.tl
        toks = tl.t
        classes = []
        index = 0
        while index < len(toks):
            word = tl.word(index)
            if word in ("class", "trait", "interface", "enum") and tl.word(index + 1) \
                    and not tl.is_op(index - 1, "::", "->"):
                brace = index + 2
                while brace < len(toks) and not tl.is_op(brace, "{", ";"):
                    brace += 1
                if tl.is_op(brace, "{") and brace in tl.match:
                    classes.append((brace, tl.match[brace], toks[index + 1].v))
            if word in ("function", "fn") and not tl.is_op(index - 1, "->", "::"):
                func = self._function(index, word == "fn")
                if func:
                    func.cls = next((name for a, b, name in reversed(classes)
                                     if a < index < b), None)
                    self.funcs.append(func)
            index += 1
        for func in self.funcs:
            holder = self.root
            for other in self.funcs:
                if other is not func and other.body[0] <= func.head < other.body[1]:
                    if holder is self.root or other.body[0] >= holder.body[0]:
                        holder = other
            func.parent = holder
            holder.children.append(func)

    def _function(self, index, arrow):
        tl = self.tl
        func = Func()
        func.file = self
        func.head = index
        func.arrow = arrow
        at = index + 1
        if tl.is_op(at, "&"):
            at += 1
        if tl.t[at].k == "i" if at < len(tl.t) else False:
            func.name = tl.t[at].v
            at += 1
        if not tl.is_op(at, "(") or at not in tl.match:
            return None
        func.params = self._params(at + 1, tl.match[at])
        at = tl.match[at] + 1
        if tl.word(at) == "use" and tl.is_op(at + 1, "(") and at + 1 in tl.match:
            close = tl.match[at + 1]
            func.use_range = (at + 1, close)
            for i in range(at + 2, close):
                if tl.t[i].k == "v":
                    func.uses[tl.t[i].v] = tl.is_op(i - 1, "&")
            at = close + 1
        if arrow:
            while at < len(tl.t) and not tl.is_op(at, "=>", ";", "{"):
                at += 1
            if not tl.is_op(at, "=>"):
                return None
            func.body = (at + 1, tl.expr_end(at + 1))
        else:
            while at < len(tl.t) and not tl.is_op(at, "{", ";"):
                at += 1
            if not tl.is_op(at, "{") or at not in tl.match:
                return None
            func.body = (at + 1, tl.match[at])
        before = index - 1
        if tl.word(before) == "static":
            before -= 1
        if func.name is None and tl.is_op(before, "=") and before >= 1 \
                and tl.t[before - 1].k == "v" and not tl.is_op(before - 2, "->", "::", "]"):
            func.var = tl.t[before - 1].v
        return func

    def own(self, scope):
        """Token indexes that belong to this scope and to no function inside it."""
        key = id(scope)
        if key not in self._own:
            skip = sorted((c.head, c.body[1]) for c in scope.children)
            out, index, at = [], scope.body[0], 0
            while index < scope.body[1]:
                while at < len(skip) and skip[at][1] < index:
                    at += 1
                if at < len(skip) and skip[at][0] <= index <= skip[at][1]:
                    index = skip[at][1] + 1
                    continue
                out.append(index)
                index += 1
            self._own[key] = out
        return self._own[key]

    def scope_at(self, index):
        best = self.root
        for func in self.funcs:
            if func.body[0] <= index < func.body[1]:
                if best is self.root or func.body[0] >= best.body[0]:
                    best = func
        return best


class Budget(Exception):
    pass


class Tracer:
    def __init__(self, repo_root: str = "", limit: int = 4000):
        self.repo_root = repo_root if repo_root and os.path.isdir(repo_root) else ""
        self.file_limit = limit
        self.files = {}
        self.names = None
        self.paths = []
        self.memo = {}
        self.active = set()
        self.loops = 0
        self.depth = 0
        self.steps = 0
        self.used = set()
        self._defs_memo = {}
        self._strings = {}
        self._views = {}
        self.partial = False

    # --- the repository ----------------------------------------------------

    def parse(self, path, text=None):
        if path not in self.files:
            if text is None:
                try:
                    if os.path.getsize(path) > 600000:
                        text = ""
                    else:
                        with open(path, encoding="utf-8", errors="replace") as handle:
                            text = handle.read()
                except OSError:
                    text = ""
            self.files[path] = Parsed(text, path)
        return self.files[path]

    def _index(self):
        if self.names is not None:
            return
        self.names = {}
        if not self.repo_root:
            return
        seen = 0
        for folder, directories, files in os.walk(self.repo_root):
            directories[:] = [d for d in directories
                              if d not in ("vendor", "node_modules", ".git", "third_party")]
            for name in files:
                if not name.endswith((".php", ".inc", ".phtml")):
                    continue
                seen += 1
                if seen > self.file_limit:
                    # too many to know a name is defined once: resolve none
                    self.names = {}
                    self.partial = True
                    return
                full = os.path.join(folder, name)
                if os.path.islink(full):
                    continue
                self.paths.append(full)
                try:
                    if os.path.getsize(full) > 600000:
                        continue
                    with open(full, encoding="utf-8", errors="replace") as handle:
                        text = handle.read()
                except OSError:
                    continue
                for found in re.finditer(r"\bfunction\s+&?\s*([A-Za-z_]\w*)\s*\(", text):
                    self.names.setdefault(found.group(1).lower(), set()).add(full)

    def functions(self, name, here=None):
        """Every function or method of this name in the repository."""
        self._index()
        if self.partial:
            return []
        out = []
        paths = set(self.names.get(name.lower(), ()))
        if here is not None:
            paths.add(here.path)
        for path in sorted(paths):
            parsed = here if here is not None and path == here.path else self.parse(path)
            out += [f for f in parsed.funcs if f.name and f.name.lower() == name.lower()]
        return out

    # --- expressions -------------------------------------------------------

    def string(self, expression):
        if expression not in self._strings:
            self._strings[expression] = TokList(tokenize(expression, php=True))
        return self._strings[expression]

    def text_safe(self, expression, scope, limit):
        tl = self.string(expression)
        return self.ev(tl, 0, len(tl.t), scope, limit)

    def _strip(self, tl, a, b):
        while b - a >= 2 and tl.is_op(a, "(") and tl.match.get(a) == b - 1:
            a, b = a + 1, b - 1
        return a, b

    def _subscripts_only(self, tl, a, b):
        while a < b:
            if not tl.is_op(a, "[") or tl.match.get(a, -1) < a:
                return False
            a = tl.match[a] + 1
        return a == b

    def _key(self, tl, a, b):
        """The fixed key of a first subscript at a, or None."""
        if a < b and tl.is_op(a, "[") and tl.match.get(a) == a + 2 and tl.t[a + 1].k == "s":
            return tl.t[a + 1].v
        return None

    def ev(self, tl, a, b, scope, limit):
        """Is this expression fixed text and numbers only?"""
        self.steps += 1
        if self.steps > 20000:
            raise Budget()
        a, b = self._strip(tl, a, b)
        if a >= b:
            return False
        tops = list(tl.top(a, b))
        t = tl.t

        # $x = value, written inside a larger expression
        if t[a].k == "v":
            at = a + 1
            while tl.is_op(at, "[") and tl.match.get(at, -1) > at:
                at = tl.match[at] + 1
            if at < b and t[at].k == "o" and t[at].v in ASSIGN_VALUE:
                return self.ev(tl, at + 1, b, scope, limit)

        question = next((i for i in tops if tl.is_op(i, "?")), None)
        if question is not None:
            depth, colon = 0, None
            for i in tops:
                if i <= question:
                    continue
                if tl.is_op(i, "?"):
                    depth += 1
                elif tl.is_op(i, ":"):
                    if depth == 0:
                        colon = i
                        break
                    depth -= 1
            if colon is None:
                return False
            if colon == question + 1:
                return self.ev(tl, a, question, scope, limit) and self.ev(tl, colon + 1, b, scope, limit)
            then = self._picked_from_list(tl, a, question, question + 1, colon, scope, limit) \
                or self.ev(tl, question + 1, colon, scope, limit)
            return then and self.ev(tl, colon + 1, b, scope, limit)

        if any(tl.is_op(i, "??", "?:") for i in tops):
            return all(self.ev(tl, x, y, scope, limit) for x, y in tl.split(a, b, "??", "?:"))

        if any((t[i].k == "o" and t[i].v in COMPARE) or tl.word(i) in WORD_OPS for i in tops):
            return True

        def binary(i):
            return i > a and not (t[i - 1].k == "o" and t[i - 1].v not in (")", "]", "}"))

        joins = [i for i in tops if tl.is_op(i, ".", "+") and binary(i)]
        if joins:
            parts, start = [], a
            for i in joins:
                parts.append((start, i))
                start = i + 1
            parts.append((start, b))
            return all(self.ev(tl, x, y, scope, limit) for x, y in parts)

        if any(tl.is_op(i, *ARITH) for i in tops):
            return True
        return self._primary(tl, a, b, scope, limit)

    def _picked_from_list(self, tl, c0, c1, t0, t1, scope, limit):
        """`in_array($x, LIST, true) ? $x : ...` and `isset(MAP[$x]) ? $x : ...`."""
        c0, c1 = self._strip(tl, c0, c1)
        word = tl.word(c0)
        if word not in ("in_array", "isset", "array_key_exists") or tl.match.get(c0 + 1) != c1 - 1:
            return False
        picked = [(tok.k, tok.v) for tok in tl.t[t0:t1]]
        args = tl.split(c0 + 2, c1 - 1, ",")

        def same(x, y):
            return [(tok.k, tok.v) for tok in tl.t[x:y]] == picked

        if word == "in_array" and len(args) == 3 and same(*args[0]) \
                and tl.word(args[2][0]) == "true":
            return self.ev(tl, args[1][0], args[1][1], scope, limit)
        if word == "array_key_exists" and len(args) == 2 and same(*args[0]):
            return self.ev(tl, args[1][0], args[1][1], scope, limit)
        if word == "isset" and len(args) == 1:
            x, y = args[0]
            if tl.is_op(y - 1, "]") and same(tl.match[y - 1] + 1, y - 1):
                return self.ev(tl, x, tl.match[y - 1], scope, limit)
        return False

    def _array(self, tl, a, close, scope, limit):
        for x, y in tl.split(a, close, ","):
            if x >= y:
                continue
            if tl.is_op(x, "&"):
                return False
            if tl.is_op(x, "..."):
                x += 1
            pair = [i for i in tl.top(x, y) if tl.is_op(i, "=>")]
            if pair:
                if not (self.ev(tl, x, pair[0], scope, limit)
                        and self.ev(tl, pair[0] + 1, y, scope, limit)):
                    return False
            elif not self.ev(tl, x, y, scope, limit):
                return False
        return True

    def _primary(self, tl, a, b, scope, limit):
        t = tl.t
        tok = t[a]
        if tok.k == "o":
            if tok.v == "(" and tl.match.get(a) == a + 2 and t[a + 1].k == "i":
                kind = t[a + 1].v.lower()
                if kind in NUMERIC_TYPES:
                    return True
                if kind in ("string", "array"):
                    return self.ev(tl, a + 3, b, scope, limit)
                return False
            if tok.v == "!":
                return True
            if tok.v in ("@", "-", "+"):
                return self.ev(tl, a + 1, b, scope, limit)
            if tok.v == "[" and tl.match.get(a, -1) > a:
                close = tl.match[a]
                return self._subscripts_only(tl, close + 1, b) \
                    and self._array(tl, a + 1, close, scope, limit)
            if tok.v == "(" and tl.match.get(a, -1) > a:
                close = tl.match[a]
                return self._subscripts_only(tl, close + 1, b) \
                    and self.ev(tl, a + 1, close, scope, limit)
            return False
        if tok.k == "n":
            return b == a + 1
        if tok.k == "s":
            return self._subscripts_only(tl, a + 1, b)
        if tok.k == "d":
            return self._subscripts_only(tl, a + 1, b) and all(
                self.text_safe(expression, scope, limit) for expression in tok.v)
        if tok.k == "i":
            return self._word(tl, a, b, scope, limit)
        if tok.k == "v":
            return self._variable(tl, a, b, scope, limit)
        return False

    def _word(self, tl, a, b, scope, limit):
        t = tl.t
        word = t[a].v.lower().lstrip("\\")
        if tl.is_op(a + 1, "(") and tl.match.get(a + 1, -1) > a:
            close = tl.match[a + 1]
            if word == "array":
                return self._subscripts_only(tl, close + 1, b) \
                    and self._array(tl, a + 2, close, scope, limit)
            if word in ("isset", "empty"):
                return close + 1 == b
            if word in ("function", "fn", "new", "match", "include", "require",
                        "include_once", "require_once", "clone", "print", "echo"):
                return False
            if not self._subscripts_only(tl, close + 1, b):
                return False
            args = [p for p in tl.split(a + 2, close, ",") if p[0] < p[1]]
            return self.call(tl, word, t[a].v, args, self._key(tl, close + 1, b),
                             None, scope, limit)
        if tl.is_op(a + 1, "::") and a + 2 < b:
            if t[a + 2].k == "i" and tl.is_op(a + 3, "(") and tl.match.get(a + 3, -1) > a:
                close = tl.match[a + 3]
                if not self._subscripts_only(tl, close + 1, b):
                    return False
                args = [p for p in tl.split(a + 4, close, ",") if p[0] < p[1]]
                return self.call(tl, t[a + 2].v.lower(), t[a + 2].v, args,
                                 self._key(tl, close + 1, b), ("class", word), scope, limit)
            # a class constant is written in the source
            return t[a + 2].k == "i" and self._subscripts_only(tl, a + 3, b)
        if word in ("function", "fn", "new", "match", "clone", "print", "echo",
                    "include", "require", "include_once", "require_once", "yield",
                    "static", "self", "parent", "await"):
            return False
        # true, false, null, or a constant
        return b == a + 1

    def _variable(self, tl, a, b, scope, limit):
        t = tl.t
        name = t[a].v
        at = a + 1
        if tl.is_op(at, "->", "?->"):
            if at + 1 < b and t[at + 1].k == "i" and tl.is_op(at + 2, "(") \
                    and tl.match.get(at + 2, -1) > at:
                close = tl.match[at + 2]
                if not self._subscripts_only(tl, close + 1, b):
                    return False
                args = [p for p in tl.split(at + 3, close, ",") if p[0] < p[1]]
                receiver = ("this",) if name == "$this" else ("object",)
                return self.call(tl, t[at + 1].v.lower(), t[at + 1].v, args,
                                 self._key(tl, close + 1, b), receiver, scope, limit)
            return False
        if tl.is_op(at, "(") and tl.match.get(at, -1) > at:
            close = tl.match[at]
            if not self._subscripts_only(tl, close + 1, b):
                return False
            closure = self._closure_of(scope, name, limit)
            if closure is None:
                return False
            return self._returns_safe(closure, self._key(tl, close + 1, b))
        key = self._key(tl, at, b)
        while tl.is_op(at, "[") and tl.match.get(at, -1) > at:
            at = tl.match[at] + 1
        if at != b:
            return at + 1 == b and tl.is_op(at, "++", "--")
        return self.var_safe(scope, name, limit, key)

    # --- calls -------------------------------------------------------------

    def call(self, tl, word, written, args, key, receiver, scope, limit):
        def all_safe():
            return all(self.ev(tl, x, y, scope, limit) for x, y in args)

        if receiver is None:
            if word in NUMERIC_CALLS:
                return True
            if word in ("md5", "sha1") and len(args) == 1:
                return True
            if word == "filter_var" and len(args) >= 2:
                flag = tl.t[args[1][0]].v if args[1][1] == args[1][0] + 1 else ""
                return flag in ("FILTER_VALIDATE_INT", "FILTER_VALIDATE_FLOAT",
                                "FILTER_VALIDATE_BOOLEAN", "FILTER_VALIDATE_BOOL")
            if word == "array_map" and args and args[0][1] == args[0][0] + 1 \
                    and tl.t[args[0][0]].k == "s" \
                    and tl.t[args[0][0]].v.lower() in ("intval", "floatval", "absint"):
                return True
            if word in PURE_CALLS:
                if word in ("implode", "join") and all_safe():
                    self.used.add("implode")
                    return True
                return all_safe()

        here = scope.file
        found = self.functions(written, here)
        if receiver is None:
            found = [f for f in found if f.cls is None]
        elif receiver[0] == "class" and receiver[1] not in ("self", "static", "parent"):
            found = [f for f in found if f.cls and f.cls.lower() == receiver[1]]
        elif receiver[0] in ("this", "class"):
            mine = [f for f in found if f.file is here and f.cls == scope_class(scope)]
            found = mine or [f for f in found if f.cls]
        else:
            # An object of unknown class: only PDO::quote, when the project has none.
            return word == "quote" and len(args) == 1 and not [f for f in found if f.cls]
        if len(found) != 1 or self.depth >= 5:
            return False
        func = found[0]
        if any(x < y and tl.is_op(x, "...") for x, y in args):
            return False
        safety = []
        for position, entry in enumerate(func.params):
            if entry[2]:
                safety.append(False)
            elif position < len(args):
                safety.append(self.ev(tl, args[position][0], args[position][1], scope, limit))
            elif entry[3]:
                ftl = func.file.tl
                safety.append(self.ev(ftl, entry[3][0], entry[3][1], func.file.root, None))
            else:
                safety.append(False)
        view_key = (id(func), tuple(safety))
        if view_key not in self._views:
            view = copy.copy(func)
            view.assumed = {entry[0]: (entry[1] or safety[i])
                            for i, entry in enumerate(func.params)}
            self._views[view_key] = view
        return self._returns_safe(self._views[view_key], key)

    def _returns(self, func):
        """The expression of every return in this function, or None."""
        tl = func.file.tl
        if func.arrow:
            return [func.body]
        out = []
        for index in self._own(func):
            word = tl.word(index)
            if word == "yield":
                return None
            if word == "return" and not tl.is_op(index - 1, "->", "::"):
                out.append((index + 1, tl.expr_end(index + 1, func.body[1])))
        return out

    def _own(self, func):
        return func.file.own(self._base(func))

    def _base(self, func):
        """The function a view with assumed arguments was copied from."""
        if func.assumed is None:
            return func
        for candidate in func.file.funcs:
            if candidate.head == func.head:
                return candidate
        return func

    def _returns_safe(self, func, key):
        memo = ("returns", id(func), key)
        if memo in self.memo:
            return self.memo[memo]
        if memo in self.active:
            self.loops += 1
            return True
        returns = self._returns(func)
        if returns is None:
            return False
        tl = func.file.tl
        self.active.add(memo)
        self.depth += 1
        loops = self.loops
        try:
            result = True
            for x, y in returns:
                if x >= y:
                    continue
                x, y = self._strip(tl, x, y)
                parts = self._element(tl, x, y, key) if key is not None else None
                for px, py in (parts or [(x, y)]):
                    if not self.ev(tl, px, py, func, x):
                        result = False
                        break
                if not result:
                    break
        finally:
            self.depth -= 1
            self.active.discard(memo)
        if loops == self.loops:
            self.memo[memo] = result
        return result

    def _element(self, tl, a, b, key):
        """Where a fixed key gets its value in an array written out here, or None."""
        if tl.word(a) == "array" and tl.match.get(a + 1) == b - 1:
            a += 1
        if not (tl.is_op(a, "[") and tl.match.get(a) == b - 1):
            return None
        found = []
        for x, y in tl.split(a + 1, b - 1, ","):
            if x >= y:
                continue
            # every key has to be written out, or another entry could replace this one
            if not (y - x >= 3 and tl.t[x].k == "s" and tl.is_op(x + 1, "=>")):
                return None
            if tl.t[x].v == key:
                found.append((x + 2, y))
        return found or None

    def _closure_of(self, scope, name, limit=None):
        """The closure kept in this variable at this point, when it can be nothing else."""
        holder = scope
        while holder is not None:
            base = self._base(holder)
            if any(c.var == name for c in base.children):
                defs, by_ref = self._defs(base, name)
                reach = self._reach(base, limit)
                defs = [d for d in defs if reach is None or d["pos"] < reach]
                if by_ref or len(defs) != 1 or not defs[0].get("whole"):
                    return None
                return self._closure_at(base, name, defs[0])
            if holder.kind in ("function", "file"):
                return None
            if holder.kind == "closure" and name not in holder.uses:
                return None
            holder = holder.parent
            limit = None
        return None

    def _closure_at(self, scope, name, definition):
        start = definition["rhs"][0]
        for child in scope.children:
            if child.var == name and child.head in (start, start + 1):
                return child
        return None

    def _block(self, tl, index, scope):
        """The braces this token sits directly inside, or the whole scope."""
        at = index - 1
        while at >= scope.body[0]:
            tok = tl.t[at]
            if tok.k == "o":
                if tok.v in (")", "]", "}") and tl.match.get(at, at) < at:
                    at = tl.match[at] - 1
                    continue
                if tok.v == "{" and tl.match.get(at, -1) > index:
                    return at, tl.match[at]
            at -= 1
        return scope.body[0] - 1, scope.body[1]

    def _overwritten(self, tl, scope, defs, own, use):
        """Is the variable always given another value before this use?"""
        for d in defs:
            if d is own or d["scope"] is not scope or not d.get("whole") or d["pos"] >= use:
                continue
            if d["pos"] < own["pos"] < use:
                continue
            if not tl.is_op(d["pos"] - 1, ";", "{", "}"):
                continue
            opened, closed = self._block(tl, d["pos"], scope)
            if opened < use < closed and self._straight(scope.file, d["pos"], use):
                return True
        return False

    def _straight(self, parsed, a, b):
        """Nothing between two places in one block lets control skip from one to the other."""
        tl = parsed.tl
        if not hasattr(parsed, "has_goto"):
            parsed.has_goto = any(tok.k == "i" and tok.v.lower() == "goto" for tok in tl.t)
        if parsed.has_goto:
            return False
        for index in tl.top(a, b):
            word = tl.word(index)
            if word in ("endif", "endforeach", "endwhile", "endfor", "endswitch",
                        "case", "default"):
                return False
            if word == "else" and tl.is_op(index + 1, ":"):
                return False
            if word == "elseif" and tl.is_op(index + 1, "(") \
                    and tl.is_op(tl.match.get(index + 1, -2) + 1, ":"):
                return False
        return True

    def _call_sites(self, closure):
        """Argument lists of every call to a closure kept in a variable, or None."""
        parent = closure.parent
        if closure.var is None or parent is None:
            return None
        parsed, tl = closure.file, closure.file.tl
        defs, by_ref = self._defs(parent, closure.var)
        own = next((d for d in defs if d["scope"] is parent and d.get("whole")
                    and self._closure_at(parent, closure.var, d) is closure), None)
        if by_ref or own is None:
            return None
        written = {d["pos"] for d in defs}
        # (tokens to look at, the scope they are in)
        places = [(parsed.own(parent), parent)]
        pending = list(parent.children)
        while pending:
            child = pending.pop()
            if child.kind == "function":
                continue
            if child.kind == "arrow" or closure.var in child.uses:
                places.append((parsed.own(child), child))
                pending += child.children
        sites = []
        for indexes, where in places:
            for index in indexes:
                tok = tl.t[index]
                if tok.k != "v" or tok.v != closure.var or index in written:
                    continue
                if where is parent and self._overwritten(tl, parent, defs, own, index):
                    continue
                if tl.is_op(index + 1, "(") and tl.match.get(index + 1, -1) > index:
                    close = tl.match[index + 1]
                    args = [p for p in tl.split(index + 2, close, ",") if p[0] < p[1]]
                    if any(tl.is_op(x, "...") for x, y in args):
                        return None
                    sites.append((args, where, index if where is parent else None))
                    continue
                return None        # handed to something else, which may call it
        for child in parsed.funcs:
            if child.use_range[0] < child.use_range[1] and closure.var in child.uses \
                    and child.uses[closure.var]:
                return None
        return sites

    def _reach(self, scope, limit):
        """A use inside a loop also sees what the rest of the loop assigns."""
        if limit is None:
            return None
        memo = ("reach", id(scope), limit)
        if memo not in self._defs_memo:
            parsed, tl = scope.file, scope.file.tl
            best = limit
            for index in parsed.own(scope):
                word = tl.word(index)
                end = None
                if word in LOOPS and tl.is_op(index + 1, "(") and tl.match.get(index + 1, -1) > 0:
                    body = tl.match[index + 1] + 1
                    end = tl.match.get(body) if tl.is_op(body, "{") else tl.expr_end(body)
                elif word == "do" and tl.is_op(index + 1, "{"):
                    end = tl.match.get(index + 1)
                if end is not None and index < limit <= end:
                    best = max(best, end + 1)
            self._defs_memo[memo] = best
        return self._defs_memo[memo]

    def _param_values(self, scope, name):
        """(tokens, from, to, scope) for every value this parameter is given, or None."""
        entry = scope.param(name)
        if entry is None or entry[2] or scope.kind not in ("closure", "arrow"):
            return None
        sites = self._call_sites(scope)
        if sites is None:
            return None
        position = [e[0] for e in scope.params].index(name)
        tl, out = scope.file.tl, []
        for args, where, index in sites:
            if position < len(args):
                out.append((tl, args[position][0], args[position][1], where, index))
            elif entry[3]:
                out.append((tl, entry[3][0], entry[3][1], scope.parent, None))
            else:
                return None
        return out

    # --- variables ---------------------------------------------------------

    def _defs(self, scope, name):
        """Everything that gives this variable a value in this scope."""
        memo = (id(scope), name)
        if memo in self._defs_memo:
            return self._defs_memo[memo]
        parsed, tl = scope.file, scope.file.tl
        t = tl.t
        defs, by_ref = [], False
        if scope.kind == "file" and name in self._globals(parsed):
            by_ref = True
        for index in parsed.own(scope):
            tok = t[index]
            if tok.k == "x" or (tok.k == "i" and tok.v.lower() in POISON
                                and tl.is_op(index + 1, "(")):
                by_ref = True
            if tok.k != "v" or tok.v != name:
                continue
            if tl.is_op(index - 1, "&"):
                by_ref = True
                continue
            before = tl.word(index - 1)
            if before in ("global", "static"):
                by_ref = True
                continue
            if tl.is_op(index - 1, ",") and self._declared(tl, index):
                by_ref = True
                continue
            opened = self._enclosing(tl, index, scope.body[0])
            outer = opened
            while outer is not None and self._pattern(tl, outer) \
                    and not self._destructured(tl, outer):
                outer = self._enclosing(tl, outer, scope.body[0])
            if outer is not None and outer != opened and (
                    self._destructured(tl, outer)
                    or (tl.word(outer - 1) == "foreach" and tl.is_op(outer, "("))):
                by_ref = True
                continue
            if opened is not None and tl.word(opened - 1) == "foreach" and tl.is_op(opened, "("):
                close = tl.match.get(opened, len(t))
                at = next((i for i in tl.top(opened + 1, close) if tl.word(i) == "as"), None)
                if at is not None and index > at:
                    if index == at + 1 and tl.is_op(index + 1, "=>"):
                        defs.append({"kind": "key", "pos": index, "expr": (opened + 1, at),
                                     "scope": scope})
                    elif index == at + 1 or (tl.is_op(index - 1, "=>") and index == at + 3):
                        defs.append({"kind": "elem", "pos": index, "expr": (opened + 1, at),
                                     "scope": scope})
                    else:
                        by_ref = True
                    continue
                if at is not None and any(tl.is_op(i, "&") for i in range(at, close)):
                    by_ref = True       # foreach ($list as &$item) writes into the list
                    continue
            if opened is not None and self._destructured(tl, opened):
                by_ref = True
                continue
            if opened is not None and self._written_by_call(tl, opened, index, parsed):
                by_ref = True
                continue
            at = index + 1
            subs = []
            while tl.is_op(at, "[") and tl.match.get(at, -1) > at:
                subs.append((at + 1, tl.match[at]))
                at = tl.match[at] + 1
            if at < len(t) and t[at].k == "o" and t[at].v in ASSIGN_VALUE \
                    and not tl.is_op(index - 1, "->", "::"):
                defs.append({"kind": "assign", "pos": index, "op": t[at].v, "subs": subs,
                             "whole": not subs and t[at].v == "=",
                             "rhs": (at + 1, self._value_end(tl, at + 1, scope.body[1])),
                             "scope": scope})
        for child in scope.children:
            if child.kind == "closure" and child.uses.get(name):
                inner, inner_ref = self._defs(child, name)
                defs += inner
                by_ref = by_ref or inner_ref
        self._defs_memo[memo] = (defs, by_ref)
        return defs, by_ref

    def _value_end(self, tl, a, limit):
        """`$x = f() or die()` assigns f(): and, or and xor bind looser than =."""
        end = tl.expr_end(a, limit)
        for index in tl.top(a, end):
            if tl.word(index) in ("and", "or", "xor"):
                return index
        return end

    def _pattern(self, tl, opened):
        """An array written out or a list(), which may be one side of a destructuring."""
        if tl.is_op(opened, "("):
            return tl.word(opened - 1) == "list"
        if not tl.is_op(opened, "["):
            return False
        before = tl.t[opened - 1] if opened > 0 else None
        return before is None or not (before.k == "v" or (before.k == "o" and before.v in ("]", ")")))

    def _globals(self, parsed):
        """Names some function in this file reaches as globals."""
        if not hasattr(parsed, "global_names"):
            tl, names = parsed.tl, set()
            for index, tok in enumerate(tl.t):
                if tok.k == "i" and tok.v.lower() == "global":
                    at = index + 1
                    while at < len(tl.t) and (tl.t[at].k == "v" or tl.is_op(at, ",")):
                        names.add(tl.t[at].v)
                        at += 1
                elif tok.k == "v" and tok.v == "$GLOBALS":
                    if tl.is_op(index + 1, "[") and tl.t[index + 2].k == "s":
                        names.add("$" + tl.t[index + 2].v)
                    else:
                        names = _Everything()
                        break
            parsed.global_names = names
        return parsed.global_names

    def _declared(self, tl, index):
        """Is this one of several names after global or static?"""
        at = index - 1
        while at > 0 and (tl.t[at].k == "v" or tl.is_op(at, ",")):
            at -= 1
        return tl.word(at) in ("global", "static")

    def _enclosing(self, tl, index, floor):
        """The bracket this token sits directly inside, or None."""
        at = index - 1
        steps = 0
        while at >= floor and steps < 5000:
            tok = tl.t[at]
            if tok.k == "o":
                if tok.v in (")", "]", "}") and tl.match.get(at, at) < at:
                    at = tl.match[at] - 1
                    steps += 1
                    continue
                if tok.v in ("(", "["):
                    return at
                if tok.v in ("{", ";"):
                    return None
            at -= 1
            steps += 1
        return None

    def _destructured(self, tl, opened):
        """[$a, $b] = ... and list($a, $b) = ..."""
        close = tl.match.get(opened)
        if close is None or not tl.is_op(close + 1, "="):
            return False
        if tl.is_op(opened, "("):
            return tl.word(opened - 1) == "list"
        before = tl.t[opened - 1] if opened > 0 else None
        return before is None or not (before.k == "v" or (before.k == "o" and before.v in ("]", ")")))

    def _written_by_call(self, tl, opened, index, parsed):
        """Is this variable an argument some function writes into?"""
        after = index + 1
        while tl.is_op(after, "[") and tl.match.get(after, -1) > after:
            after = tl.match[after] + 1
        if not tl.is_op(opened, "(") or not (tl.is_op(index - 1, "(", ",")
                                               and tl.is_op(after, ")", ",")):
            return False
        callee = tl.t[opened - 1] if opened > 0 else None
        if callee is None:
            return False
        position = sum(1 for i in tl.top(opened + 1, index) if tl.is_op(i, ","))
        if callee.k == "v":
            # a callable kept in a variable: only its own definition can say
            kept = [f for f in parsed.funcs if f.var == callee.v]
            return not kept or any(position < len(f.params) and f.params[position][2]
                                   for f in kept)
        if callee.k != "i":
            return False
        word = callee.v.lower().lstrip("\\")
        if word in OUT_ALL:
            return True
        if word in OUT_PARAMS and position in OUT_PARAMS[word]:
            return True
        found = self.functions(callee.v, parsed)
        if tl.word(opened - 2) == "new":
            found = [f for f in self.functions("__construct", parsed)
                     if f.cls and f.cls.lower() == word]
        return any(position < len(f.params) and f.params[position][2] for f in found)

    def var_safe(self, scope, name, limit, key=None):
        if name in SUPERGLOBALS or name == "$this":
            return False
        memo = ("var", id(scope), name, limit, key)
        if memo in self.memo:
            return self.memo[memo]
        if memo in self.active:
            self.loops += 1
            return True
        self.active.add(memo)
        loops = self.loops
        try:
            result = self._var_safe(scope, name, limit, key)
        finally:
            self.active.discard(memo)
        if loops == self.loops:
            self.memo[memo] = result
        return result

    def _var_safe(self, scope, name, limit, key):
        base = self._base(scope)
        parsed, tl = scope.file, scope.file.tl
        given = None
        entry = scope.param(name) if scope.kind != "file" else None
        if entry is not None:
            if entry[1]:
                given = True
            elif scope.assumed is not None:
                given = bool(scope.assumed.get(name))
            else:
                values = self._param_values(scope, name)
                given = values is not None and all(
                    self.ev(vtl, x, y, where, at) for vtl, x, y, where, at in values)
            if not given:
                return False
        elif scope.kind == "closure" and name in scope.uses:
            if not self.var_safe(scope.parent, name, None):
                return False
            given = True
        defs, by_ref = self._defs(base, name)
        if by_ref:
            return False
        reach = self._reach(base, limit)
        defs = [d for d in defs if reach is None or d["scope"] is not base or d["pos"] < reach]
        if scope.kind == "arrow" and given is None and not defs:
            return self.var_safe(scope.parent, name, None)
        if given is None and not defs:
            return False
        mine = sorted((d for d in defs if d["scope"] is base), key=lambda d: d["pos"])
        if scope.kind == "file" and given is None:
            # An include shares this scope, so the value has to start here.
            if not mine or not (mine[0]["kind"] != "assign" or mine[0]["whole"]):
                return False
            if mine[0]["kind"] == "assign" and limit is not None \
                    and not self._always_passed(tl, base, mine[0]["pos"], limit):
                return False
            if self._included_between(parsed, base, name, mine[0]["pos"], limit):
                return False

        if key is not None and len(defs) == 1 and defs[0]["kind"] == "assign" and defs[0]["whole"]:
            x, y = defs[0]["rhs"]
            answer = self._keyed_call(tl, x, y, key, base, limit)
            if answer is not None:
                return answer

        guards = None
        for d in defs:
            # what a value was made of is judged where it was made
            inner_limit = d["pos"] if d["scope"] is base else None
            where = scope if d["scope"] is base else d["scope"]
            if d["kind"] == "assign":
                ok = all(self.ev(tl, x, y, where, inner_limit) for x, y in d["subs"] if x < y) \
                    and self.ev(tl, d["rhs"][0], d["rhs"][1], where, inner_limit)
            elif d["kind"] == "elem":
                ok = self.ev(tl, d["expr"][0], d["expr"][1], where, inner_limit)
            else:
                ok = self.keys_numeric(tl, d["expr"][0], d["expr"][1], where, inner_limit) \
                    or self.ev(tl, d["expr"][0], d["expr"][1], where, inner_limit)
            if ok:
                continue
            if d["scope"] is not base:
                return False
            if guards is None:
                guards = self._guards(scope, name, limit)
            if not any(g > d["pos"] for g in guards):
                return False
        return True

    def _keyed_call(self, tl, a, b, key, scope, limit):
        """`$x = helper(...)` read as `$x['key']`: judge that one element."""
        a, b = self._strip(tl, a, b)
        if not _single_call(tl, a, b):
            return None
        keyed = TokList(list(tl.t[a:b]) + [Tok("o", "[", 0), Tok("s", key, 0), Tok("o", "]", 0)])
        return self.ev(keyed, 0, len(keyed.t), scope, limit)

    def _included_between(self, parsed, scope, name, first, limit):
        """Does a file included after the first assignment mention this variable?"""
        tl = parsed.tl
        for index in parsed.own(scope):
            if index <= first or (limit is not None and index >= limit):
                continue
            if tl.word(index) not in ("include", "require", "include_once", "require_once"):
                continue
            end = tl.expr_end(index + 1)
            literal = [tl.t[i].v for i in range(index + 1, end) if tl.t[i].k == "s"]
            target = os.path.basename(literal[-1]) if literal else ""
            if not target or not self.repo_root:
                return True
            self._index()
            wanted = literal[-1].lstrip("./")
            hits = [p for p in self.paths if p.endswith("/" + wanted)] \
                or [p for p in self.paths if os.path.basename(p) == target]
            if not hits:
                return True
            mention = re.compile(re.escape(name) + r"(?![A-Za-z0-9_])")
            for path in hits[:20]:
                try:
                    with open(path, encoding="utf-8", errors="replace") as handle:
                        if mention.search(handle.read()):
                            return True
                except OSError:
                    return True
        return False

    def keys_numeric(self, tl, a, b, scope, limit, seen=None):
        """Is this a plain list, whose keys are numbers?"""
        self.steps += 1
        if self.steps > 20000:
            raise Budget()
        seen = seen or set()
        a, b = self._strip(tl, a, b)
        if a >= b:
            return False
        t = tl.t
        tops = list(tl.top(a, b))
        if t[a].k == "v":
            at = a + 1
            if tl.is_op(at, "=") :
                return self.keys_numeric(tl, at + 1, b, scope, limit, seen)
        if any(tl.is_op(i, "?", "??", "?:", ":") for i in tops):
            parts = [p for p in tl.split(a, b, "?", "??", "?:", ":")]
            if any(tl.is_op(i, "?") for i in tops):
                parts = parts[1:]
            return all(x < y and self.keys_numeric(tl, x, y, scope, limit, seen)
                       for x, y in parts)
        word = tl.word(a)
        if word in ("null", "false") and b == a + 1:
            return True
        if tl.is_op(a, "[") and tl.match.get(a) == b - 1:
            return not any(tl.is_op(i, "=>", "...") for i in tl.top(a + 1, b - 1))
        if word and tl.is_op(a + 1, "(") and tl.match.get(a + 1) == b - 1:
            return word.lstrip("\\") in LIST_CALLS
        if t[a].k != "v":
            return False
        name = t[a].v
        if tl.is_op(a + 1, "(") and tl.match.get(a + 1) == b - 1:
            closure = self._closure_of(scope, name, limit)
            returns = self._returns(closure) if closure is not None else None
            if returns is None or ("k", id(closure)) in seen:
                return False
            ctl = closure.file.tl
            return all(self.keys_numeric(ctl, x, y, closure, None, seen | {("k", id(closure))})
                       for x, y in returns if x < y)
        if b != a + 1 or name in SUPERGLOBALS or name == "$this":
            return False
        mark = (id(scope), name)
        if mark in seen:
            return True
        seen = seen | {mark}
        base = self._base(scope)
        if scope.kind != "file" and scope.param(name) is not None:
            values = self._param_values(scope, name)
            if values is None:
                return False
            if not all(self.keys_numeric(vtl, x, y, where, at, seen)
                       for vtl, x, y, where, at in values):
                return False
            defs, by_ref = self._defs(base, name)
            if by_ref:
                return False
        else:
            defs, by_ref = self._defs(base, name)
            if by_ref or not defs:
                return False
        ftl = scope.file.tl
        for d in defs:
            if d["kind"] != "assign" or d["scope"] is not base:
                return False
            if d["whole"]:
                if not self.keys_numeric(ftl, d["rhs"][0], d["rhs"][1], scope, limit, seen):
                    return False
            elif not (d["op"] == "=" and len(d["subs"]) == 1 and d["subs"][0][0] == d["subs"][0][1]):
                return False
        return True

    # --- a value checked against a fixed list ------------------------------

    def _guards(self, scope, name, limit):
        """Places where anything not on a fixed list is replaced or refused."""
        base = self._base(scope)
        parsed, tl = scope.file, scope.file.tl
        found = []
        for index in parsed.own(base):
            if limit is not None and index >= limit:
                break
            if tl.word(index) != "if" or not tl.is_op(index + 1, "(") \
                    or tl.match.get(index + 1, -1) < index:
                continue
            if not self._always_passed(tl, base, index, limit):
                continue
            close = tl.match[index + 1]
            if not self._refuses_unlisted(tl, index + 2, close, name, scope, limit):
                continue
            at = close + 1
            if tl.is_op(at, "{") and tl.match.get(at, -1) > at:
                body = (at + 1, tl.match[at])
            else:
                body = (at, tl.expr_end(at))
            if self._enforced(tl, body[0], body[1], name, scope, limit):
                found.append(index)
        return found

    def _always_passed(self, tl, scope, index, limit):
        """Does every path to the use run through the statement that starts here?"""
        if index > scope.body[0] and not tl.is_op(index - 1, ";", "{", "}"):
            return False
        opened, closed = self._block(tl, index, scope)
        if limit is None:
            return opened < scope.body[0] and self._straight(scope.file, index, closed)
        return opened < limit <= closed and self._straight(scope.file, index, limit)

    def _refuses_unlisted(self, tl, a, b, name, scope, limit):
        a, b = self._strip(tl, a, b)
        t = tl.t

        def is_name(x, y):
            return y == x + 1 and t[x].k == "v" and t[x].v == name

        terms = tl.split(a, b, "&&")
        if all(y - x == 3 for x, y in terms):
            ok = True
            for x, y in terms:
                first, op, last = t[x], t[x + 1], t[x + 2]
                if first.k == "s":
                    first, last = last, first
                if not (first.k == "v" and first.v == name and last.k == "s"
                        and op.k == "o" and op.v in ("!==", "!=")):
                    ok = False
                    break
                if op.v == "!=" and _numeric_text(last.v):
                    ok = False
                    break
            if ok:
                return True
        if not tl.is_op(a, "!"):
            return False
        a, b = self._strip(tl, a + 1, b)
        word = tl.word(a)
        if not word or tl.match.get(a + 1) != b - 1:
            return False
        args = [p for p in tl.split(a + 2, b - 1, ",") if p[0] < p[1]]
        if word == "in_array" and len(args) in (2, 3) and is_name(*args[0]):
            strict = len(args) == 3 and tl.word(args[2][0]) == "true"
            if not strict and not self._plain_words(tl, *args[1]):
                return False
            return self.ev(tl, args[1][0], args[1][1], scope, limit)
        if word == "array_key_exists" and len(args) == 2 and is_name(*args[0]):
            return self.ev(tl, args[1][0], args[1][1], scope, limit)
        if word == "isset" and len(args) == 1:
            x, y = args[0]
            if tl.is_op(y - 1, "]") and is_name(tl.match[y - 1] + 1, y - 1):
                return self.ev(tl, x, tl.match[y - 1], scope, limit)
            return False
        if word == "preg_match" and len(args) == 2 and is_name(*args[1]):
            x, y = args[0]
            return y == x + 1 and t[x].k == "s" and bool(SAFE_REGEX.match(t[x].v))
        if word in ("ctype_digit", "ctype_alnum", "ctype_alpha", "ctype_xdigit", "is_numeric",
                    "is_int") and len(args) == 1:
            return is_name(*args[0])
        return False

    def _plain_words(self, tl, a, b):
        """An array written out here whose every entry is a word, not a number."""
        if not (tl.is_op(a, "[") and tl.match.get(a) == b - 1):
            return False
        entries = [p for p in tl.split(a + 1, b - 1, ",") if p[0] < p[1]]
        return bool(entries) and all(
            y == x + 1 and tl.t[x].k == "s" and not _numeric_text(tl.t[x].v) for x, y in entries)

    def _enforced(self, tl, a, b, name, scope, limit):
        statements = [p for p in tl.split(a, b, ";") if p[0] < p[1]]
        if not statements:
            return False
        if len(statements) == 1:
            x, y = statements[0]
            if tl.t[x].k == "v" and tl.t[x].v == name and tl.is_op(x + 1, "="):
                return self.ev(tl, x + 2, y, scope, limit)
        x, y = statements[-1]
        if tl.word(x) in STOPS:
            return True
        if tl.t[x].k == "i" and tl.is_op(x + 1, "(") and tl.match.get(x + 1) == y - 1:
            return self._never_returns(tl.t[x].v, scope.file)
        return False

    def _never_returns(self, name, here):
        found = [f for f in self.functions(name, here) if f.cls is None]
        if len(found) != 1:
            return False
        func = found[0]
        tl = func.file.tl
        if any(tl.word(i) in ("return", "yield") for i in func.file.own(func)):
            return False
        statements = [p for p in tl.split(func.body[0], func.body[1], ";") if p[0] < p[1]]
        return bool(statements) and tl.word(statements[-1][0]) in ("exit", "die", "throw")


class _Everything(set):
    def __contains__(self, item):
        return True


def _numeric_text(value: str) -> bool:
    return bool(re.match(r"^\s*[+-]?(?:\d|\.\d)", value or "")) or value == ""


def scope_class(scope):
    while scope is not None:
        if scope.cls:
            return scope.cls
        scope = scope.parent
    return None


def _single_call(tl, a, b):
    """name(...), Class::name(...), $this->name(...) or $closure(...) and nothing more."""
    if b - a < 3 or not tl.is_op(b - 1, ")"):
        return False
    opened = tl.match.get(b - 1, -1)
    if opened <= a:
        return False
    head = [(tok.k, tok.v) for tok in tl.t[a:opened]]
    if [k for k, v in head] in (["i"], ["v"]):
        return True
    return len(head) == 3 and head[1] == ("o", "::") or len(head) == 3 \
        and head[1][0] == "o" and head[1][1] in ("->", "?->") and head[2][0] == "i"


def trace(source: str, expression: str, line: int, repo_root: str = "",
          path: str = "", tracer: Tracer = None, col: int = 0, end: tuple = ()) -> dict:
    """Judge an expression found on this line of a PHP file.

    With `end` (line, column) the expression is read from the file itself, and
    one that is only part of a longer concatenation is not judged at all.

    -> {"safe": bool, "traced": [names], "untraced": [names], "used": set}
    """
    tracer = tracer or Tracer(repo_root)
    parsed = tracer.parse(path or "<source>", source)
    toks = parsed.tl.t

    def offset(at_line, at_col):
        return (parsed.lines[at_line - 2] + 1 if at_line >= 2 else 0) + max(at_col, 1) - 1

    limit = parsed.first_at_line(line)
    if col > 1:
        # what the same line assigns before the match counts too
        while limit < len(toks) and toks[limit].pos < offset(line, col):
            limit += 1
    scope = parsed.scope_at(limit) if limit < len(toks) else parsed.root
    out = {"safe": False, "traced": [], "untraced": [], "used": set()}
    tl, a, b = tracer.string(expression), 0, None
    if len(end) == 2:
        tl, a, b = parsed.tl, limit, limit
        while b < len(toks) and toks[b].pos < offset(*end):
            b += 1
        # "SELECT ..." . $more: the match stops short of what is joined on
        if parsed.tl.is_op(a - 1, ".", ".=") or parsed.tl.is_op(b, "."):
            return out
    if b is None:
        b = len(tl.t)
    names = sorted({tok.v for tok in tl.t[a:b] if tok.k == "v"}
                   | {n for tok in tl.t[a:b] if tok.k == "d" for e in tok.v
                      for n in re.findall(r"\$[A-Za-z_]\w*", e)})
    if not names:
        return out          # nothing spliced in here: the finding is about something else
    tracer.steps = 0
    tracer.used = set()
    try:
        out["safe"] = a < b and tracer.ev(tl, a, b, scope, limit)
        for name in ([] if out["safe"] else names):
            tracer.steps = 0
            (out["traced"] if tracer.var_safe(scope, name, limit) else out["untraced"]).append(name)
    except (Budget, RecursionError):
        out["safe"] = False
    out["used"] = set(tracer.used)
    return out
