#!/usr/bin/env python3
"""
Detection test for NemesIIS (CVE-2026-142748, ASP.NET) and the related IIS flaws
CVE-2026-105519 and CVE-2026-145705 (IIS2Bleed) - inert, for authorised testing only.

No exploit and no payload.

Just run it:
  python nemesiis_detection_test.py

Nothing to pip install and nothing else to download but the public rule files: only
Python 3.8+. YARA rules are run by a small matcher built into this script (pure Python),
so no yara64.exe, yara-python or compiler is needed. It downloads the latest public rules,
then runs the offline rule test and, on Windows after you type RUN, the live test: harmless
commands from a look-alike w3wp.exe, an empty DLL, inert files and, as Administrator, a
never-started task and service. Everything is removed again.
If GitHub is blocked too, put the rule files by hand under nemesiis_rules/<name>/<path>
(see REPOS, YARA_FILES and SIGMA_DIRS below); the script then uses those local copies.
To change what it does, edit SETTINGS below.
"""
import csv, hashlib, http.client, io, json, operator, os, random, re, shutil, string, struct
import subprocess, sys, tempfile, time, urllib.request, zipfile
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from pathlib import Path

# ---------------------------------------------------------------- SETTINGS
RUN_LIVE_TEST = True      # False = offline rule test only
HOLD_SECONDS = 300        # keep test files for scans (Ctrl+C skips the wait)
IIS_PORT = 80             # local IIS for two marker requests; None = never send
SYSTEM_CHANGES = True     # task and service test (only when run as Administrator)

HERE = Path(__file__).resolve().parent

REPOS = {
    "watchtowr": "watchtowrlabs/nemesiis-cve-2026-142748-iocs",
    "saiedatef": "saiedatef/CVE-2026-142748-NemesIIS-Detections",
    "benyoungnz": "benyoungnz/nemesiis-iis2bleed-detection",
    "nextron": "Neo23x0/signature-base",
}
YARA_FILES = {
    "watchtowr": "detection-rules/yara/nemesiis_cve_2026_142748.yar",
    "saiedatef": "yara/nemesiis.yar",
    "benyoungnz": "rules/nemesiis_iis2bleed.yar",
    "nextron": "yara/expl_nemesiis_cve_2026_142748.yar",
}
SIGMA_DIRS = {"watchtowr": "detection-rules/sigma", "saiedatef": "sigma"}

# ---------------------------------------------------------------- YAML reader
# Reads the subset of YAML that these Sigma rules use, so PyYAML is not needed.
KEY = re.compile(r"""^([^\s'"#\[{-][^:]*|-[^\s:][^:]*):(?:\s+(.*))?$""")

def yaml_scalar(value):
    value = value.strip()
    if value.startswith("'"):
        m = re.match(r"'((?:[^']|'')*)'\s*(?:#.*)?$", value)
        if not m:
            raise ValueError("cannot read " + value)
        return m.group(1).replace("''", "'")
    if value.startswith('"'):
        m = re.match(r'("(?:[^"\\]|\\.)*")\s*(?:#.*)?$', value)
        if not m:
            raise ValueError("cannot read " + value)
        return json.loads(m.group(1))
    value = re.split(r"\s#", value)[0].strip()
    if value.startswith("[") and value.endswith("]"):
        return [yaml_scalar(v) for v in value[1:-1].split(",") if v.strip()]
    if value[:1] in ("{", "&", "*", "!"):
        raise ValueError("unsupported YAML: " + value)
    if re.fullmatch(r"-?\d+", value):
        return int(value)
    return {"true": True, "false": False, "null": None, "~": None, "": None}.get(value, value)

def indent_of(line):
    return len(line) - len(line.lstrip(" "))

def skip_blank(lines, i):
    while i < len(lines) and (not lines[i].strip() or lines[i].lstrip().startswith("#")):
        i += 1
    return i

def is_item(line):
    return line.lstrip() == "-" or line.lstrip().startswith("- ")

def yaml_node(lines, i):
    """Parse the block starting at line i; return (value, next line)."""
    i = skip_blank(lines, i)
    indent = indent_of(lines[i])
    result = [] if is_item(lines[i]) else {}
    while i < len(lines) and indent_of(lines[i]) == indent:
        text = lines[i].strip()
        if isinstance(result, list):
            if not is_item(lines[i]):
                break
            rest = text[1:].strip()
            if KEY.match(rest):        # "- key: value" starts a map
                lines[i] = " " * (lines[i].index("-") + 1) + lines[i].split("-", 1)[1]
                item, i = yaml_node(lines, i)
            elif rest:
                item, i = yaml_scalar(rest), i + 1
            else:
                item, i = yaml_node(lines, i + 1)
            result.append(item)
        else:
            m = KEY.match(text)
            if not m:
                raise ValueError("cannot read line: " + text)
            key, rest, i = m.group(1), (m.group(2) or "").strip(), i + 1
            if rest[:1] in ("|", ">"):     # block text
                body = []
                while i < len(lines) and (not lines[i].strip() or indent_of(lines[i]) > indent):
                    body.append(lines[i].strip())
                    i += 1
                value = ("\n" if rest[0] == "|" else " ").join(body).strip()
            elif rest and not rest.startswith("#"):
                if rest[0] not in "'\"":   # unquoted text may wrap onto deeper lines
                    while i < len(lines) and lines[i].strip() and indent_of(lines[i]) > indent:
                        rest, i = rest + " " + lines[i].strip(), i + 1
                value = yaml_scalar(rest)
            else:
                j = skip_blank(lines, i)
                nested = j < len(lines) and (indent_of(lines[j]) > indent or
                                             (indent_of(lines[j]) == indent and is_item(lines[j])))
                value, i = yaml_node(lines, j) if nested else (None, j)
            result[key] = value
        i = skip_blank(lines, i)
    return result, i

def load_yaml_all(text):
    docs, chunk = [], []
    for line in text.lstrip("﻿").split("\n") + ["---"]:
        line = line.rstrip("\r")
        if line != "---":
            chunk.append(line)
            continue
        if skip_blank(chunk, 0) < len(chunk):
            doc, end = yaml_node(chunk, 0)
            if skip_blank(chunk, end) < len(chunk):
                raise ValueError("unsupported YAML layout")
            docs.append(doc)
        chunk = []
    return docs

# ---------------------------------------------------------------- built-in YARA engine
# A small pure-Python reader and matcher for YARA rules, so no yara program, no yara-python
# and no download are needed. It covers what detection rules normally use: text, hex and
# regex strings (nocase, wide, ascii, fullword, xor, private), the usual condition
# operators, "N of", "for ... of", counts, offsets, uintNN(), filesize and rule references.
# A rule that needs more (modules such as pe or hash, base64 strings, ...) is reported as
# SKIPPED together with the reason. It is never silently counted as silent or as passed.

class YaraUnsupported(Exception):
    """A rule uses something this small engine does not implement."""

MODIFIERS = {"nocase", "wide", "ascii", "fullword", "private", "xor", "base64", "base64wide"}
INT_FN = re.compile(r"(u?int)(8|16|32|64)(be)?$")

def truthy(value):
    return bool(value) if value is not None else False

_TOKEN = re.compile(r"""
    (?P<skip>\s+|//[^\n]*|/\*.*?\*/)
  | (?P<num>(?:0x[0-9A-Fa-f]+|\d+)(?:KB|MB)?)
  | (?P<sid>\$\w*\*?)
  | (?P<id>[A-Za-z_]\w*)
  | (?P<sym>==|!=|<=|>=|<<|>>|\.\.|[{}()\[\]:,=<>+\-*%&|^~.\\])
  | (?P<ref>[#@!]\w+|[#@!])
""", re.X | re.S)

def read_string(text, pos):
    """Read a quoted YARA string starting at text[pos]; return (next position, bytes)."""
    simple = {"n": 10, "t": 9, "r": 13, "\\": 92, '"': 34}
    out, i = bytearray(), pos + 1
    while i < len(text):
        ch = text[i]
        if ch == '"':
            return i + 1, bytes(out)
        if ch == "\\":
            nxt = text[i + 1:i + 2]
            if nxt == "x" and re.fullmatch(r"[0-9A-Fa-f]{2}", text[i + 2:i + 4]):
                out.append(int(text[i + 2:i + 4], 16))
                i += 4
                continue
            if nxt in simple:
                out.append(simple[nxt])
                i += 2
                continue
        out += ch.encode("utf-8")
        i += 1
    raise YaraUnsupported("unterminated string")

def lex(text):
    toks, pos = [], 0
    while pos < len(text):
        prev = toks[-1] if toks else None
        if text[pos] == '"':
            pos, raw = read_string(text, pos)
            toks.append(("STR", raw))
        elif (text[pos] == "/" and prev in (("SYM", "="), ("ID", "matches"))
              and not text.startswith(("//", "/*"), pos)):
            end = pos + 1                       # regular expression /.../flags
            while end < len(text) and text[end] != "/":
                if text[end] == "\n":
                    raise YaraUnsupported("unterminated regular expression")
                end += 2 if text[end] == "\\" else 1
            if end >= len(text):
                raise YaraUnsupported("unterminated regular expression")
            flags = re.compile(r"[is]*").match(text, end + 1)
            toks.append(("RE", (text[pos + 1:end], flags.group())))
            pos = flags.end()
        elif text[pos] == "{" and prev == ("SYM", "="):
            hexpart = re.compile(r"(?:[^}/]|//[^\n]*|/\*.*?\*/|/)*", re.S).match(text, pos + 1)
            end = hexpart.end()                 # hex string { 4D 5A ?? }, comments allowed inside
            if end >= len(text) or text[end] != "}":
                raise YaraUnsupported("unterminated hex string")
            toks.append(("HEX", re.sub(r"//[^\n]*|/\*.*?\*/", " ", text[pos + 1:end], flags=re.S)))
            pos = end + 1
        else:
            m = _TOKEN.match(text, pos)
            if not m:
                raise YaraUnsupported(f"cannot read {text[pos:pos + 20]!r}")
            pos, kind, val = m.end(), m.lastgroup, m.group()
            if kind == "num":
                mult = 1024 if val.endswith("KB") else 1048576 if val.endswith("MB") else 1
                val = val[:-2] if mult > 1 else val
                toks.append(("NUM", (int(val, 16) if val[:2].lower() == "0x" else int(val)) * mult))
            elif kind == "sid":
                toks.append(("SID", val[1:]))
            elif kind == "id":
                toks.append(("ID", val))
            elif kind == "sym":
                toks.append(("SYM", val))
            elif kind == "ref":
                toks.append(({"#": "CNT", "@": "OFS", "!": "LEN"}[val[0]], val[1:]))
    return toks

# ---- strings -> compiled byte patterns
def hex_to_regex(text):
    out = []
    for p in re.findall(r"~?[0-9A-Fa-f?]{2}|\[[^\]]*\]|[()|]|\S", text):
        if p in ("(", ")", "|"):
            out.append({"(": b"(?:", ")": b")", "|": b"|"}[p])
        elif p[0] == "[":
            m = re.fullmatch(r"\[\s*(\d*)\s*(-)?\s*(\d*)\s*\]", p)
            if not m:
                raise YaraUnsupported("hex jump " + p)
            lo, dash, hi = m.group(1) or "0", m.group(2), m.group(3)
            out.append(b"." + (f"{{{lo},{hi}}}" if dash else f"{{{lo}}}").encode())
        elif re.fullmatch(r"~?[0-9A-Fa-f?]{2}", p):
            neg, h = p[0] == "~", p.lstrip("~")
            if "?" in h:
                if neg:
                    raise YaraUnsupported("negated wildcard " + p)
                if h == "??":
                    out.append(b".")
                else:
                    vals = ([int(h[0], 16) * 16 + k for k in range(16)] if h[1] == "?"
                            else [k * 16 + int(h[1], 16) for k in range(16)])
                    out.append(b"[" + b"".join(b"\\x%02x" % v for v in vals) + b"]")
            else:
                lit = b"\\x%02x" % int(h, 16)
                out.append(b"[^" + lit + b"]" if neg else lit)
        else:
            raise YaraUnsupported("hex syntax " + p)
    if not out:
        raise YaraUnsupported("empty hex string")
    return b"".join(out)

def build_pattern(kind, value, mods):
    flags = re.S
    if kind == "HEX":
        body = hex_to_regex(value)
    elif kind == "RE":
        if "wide" in mods:
            raise YaraUnsupported("wide regular expression")
        source, rflags = value
        flags = (re.I if "i" in rflags or "nocase" in mods else 0) | (re.S if "s" in rflags else 0)
        body = source.encode("utf-8")
        if "fullword" in mods:
            body = rb"(?<![A-Za-z0-9])(?:" + body + rb")(?![A-Za-z0-9])"
    else:
        forms = []
        if "ascii" in mods or "wide" not in mods:
            forms.append((value, False))
        if "wide" in mods:
            forms.append((bytes(x for c in value for x in (c, 0)), True))
        if "xor" in mods:
            lo, hi = mods["xor"]
            forms = [(bytes(b ^ k for b in f), w) for f, w in forms for k in range(lo, hi + 1)]
        parts = []
        for form, wide in forms:
            piece = re.escape(form)
            if "fullword" in mods:
                edge = rb"[A-Za-z0-9]\x00" if wide else rb"[A-Za-z0-9]"
                piece = rb"(?<!" + edge + rb")" + piece + rb"(?!" + edge + rb")"
            parts.append(piece)
        body = b"|".join(parts)
        if "nocase" in mods:
            flags |= re.I
    return re.compile(b"(?:" + body + b")", flags)

# ---- rules and evaluation
class StrDef:
    def __init__(self, pattern):
        self.pattern = pattern

class Rule:
    def __init__(self, name, private, glob):
        self.name, self.private, self.glob = name, private, glob
        self.strings, self.cond, self.skip = {}, None, None

class RuleSet:
    def __init__(self):
        self.rules = {}

    def scan(self, data):
        ctx = Context(data, self)
        if not all(ctx.rule(n) for n, r in self.rules.items() if r.glob and not r.skip):
            return set()
        return {n for n, r in self.rules.items() if not r.private and not r.skip and ctx.rule(n)}

class Context:
    def __init__(self, data, ruleset):
        self.data, self.size, self.ruleset = data, len(data), ruleset
        self.env, self._hits, self._rules = {}, {}, {}

    def hits(self, sd):
        """[(offset, length)] of every match, overlapping ones included."""
        if id(sd) not in self._hits:
            found, pos = [], 0
            while len(found) < 100000:
                m = sd.pattern.search(self.data, pos)
                if not m:
                    break
                found.append((m.start(), m.end() - m.start()))
                pos = m.start() + 1
            self._hits[id(sd)] = found
        return self._hits[id(sd)]

    def rule(self, name):
        if name not in self._rules:
            self._rules[name] = False          # guards against a rule that refers to itself
            self._rules[name] = truthy(self.ruleset.rules[name].cond(self))
        return self._rules[name]

def _and(a, b):
    return lambda c: truthy(a(c)) and truthy(b(c))

def _or(a, b):
    return lambda c: truthy(a(c)) or truthy(b(c))

def _bin(op, a, b):
    def run(c):
        x, y = a(c), b(c)
        if x is None or y is None:
            return None
        try:
            return op(x, y)
        except (ArithmeticError, TypeError, ValueError):
            return None
    return run

def _cmp(op, a, b):
    def run(c):
        x, y = a(c), b(c)
        if x is None or y is None:
            return False
        try:
            return bool(op(x, y))
        except (ArithmeticError, TypeError, ValueError):
            return False
    return run

def _within(lo, hi, hits, c):
    a, b = lo(c), hi(c)
    return a is not None and b is not None and any(a <= o <= b for o, _ in hits)

CMP_OPS = {"==": operator.eq, "!=": operator.ne, "<": operator.lt, "<=": operator.le,
           ">": operator.gt, ">=": operator.ge}
STR_OPS = {"contains": lambda a, b: b in a, "icontains": lambda a, b: b.lower() in a.lower(),
           "startswith": lambda a, b: a.startswith(b), "istartswith": lambda a, b: a.lower().startswith(b.lower()),
           "endswith": lambda a, b: a.endswith(b), "iendswith": lambda a, b: a.lower().endswith(b.lower()),
           "iequals": lambda a, b: a.lower() == b.lower()}
LEVELS = [("|",), ("^",), ("&",), ("<<", ">>"), ("+", "-"), ("*", "\\", "%")]
ARITH = {"|": operator.or_, "^": operator.xor, "&": operator.and_, "<<": operator.lshift,
         ">>": operator.rshift, "+": operator.add, "-": operator.sub, "*": operator.mul,
         "\\": operator.floordiv, "%": operator.mod}
QUANT = {"any": lambda f, t: f >= 1, "all": lambda f, t: f == t, "none": lambda f, t: f == 0}

class Parser:
    def __init__(self, toks, rule, ruleset):
        self.t, self.i, self.rule, self.rs, self.vars = toks, 0, rule, ruleset, set()

    # -- token helpers
    def peek(self, k=0):
        return self.t[min(self.i + k, len(self.t) - 1)]

    def take(self):
        tok = self.peek()
        self.i += 1
        return tok

    def sym(self, s):
        if self.peek() == ("SYM", s):
            self.i += 1
            return True
        return False

    def kw(self, w):
        if self.peek() == ("ID", w):
            self.i += 1
            return True
        return False

    def need(self, s):
        if not self.sym(s):
            raise YaraUnsupported(f"expected {s!r}, found {self.peek()[1]!r}")

    # -- rule body
    def sections(self):
        have_condition = False
        while self.peek()[0] != "EOF":
            kind, name = self.take()
            if kind != "ID" or not self.sym(":"):
                raise YaraUnsupported(f"unexpected {name!r}")
            if name == "meta":
                while self.peek()[0] == "ID" and self.peek(1) == ("SYM", "="):
                    self.i += 2
                    self.sym("-")
                    self.take()
            elif name == "strings":
                self.strings()
            elif name == "condition":
                self.rule.cond = self.expr()
                have_condition = True
            else:
                raise YaraUnsupported("unknown section " + name)
        if not have_condition:
            raise YaraUnsupported("no condition")

    def strings(self):
        while self.peek()[0] == "SID":
            name = self.take()[1] or f"_anon{len(self.rule.strings)}"
            self.need("=")
            kind, value = self.take()
            if kind not in ("STR", "HEX", "RE"):
                raise YaraUnsupported("bad string definition")
            mods = {}
            while self.peek()[0] == "ID" and self.peek()[1] in MODIFIERS:
                mod = self.take()[1]
                if mod in ("base64", "base64wide"):
                    raise YaraUnsupported("base64 string")
                if mod == "xor":
                    lo = hi = 0
                    if self.sym("("):
                        lo = hi = self.take()[1]
                        if self.sym("-"):
                            hi = self.take()[1]
                        self.need(")")
                    else:
                        hi = 255
                    mods["xor"] = (lo, hi)
                else:
                    mods[mod] = True
            self.rule.strings[name] = StrDef(build_pattern(kind, value, mods))

    # -- expressions, lowest precedence first
    def expr(self):
        left = self.and_()
        while self.kw("or"):
            left = _or(left, self.and_())
        return left

    def and_(self):
        left = self.not_()
        while self.kw("and"):
            left = _and(left, self.not_())
        return left

    def not_(self):
        if self.kw("not"):
            inner = self.not_()
            return lambda c: not truthy(inner(c))
        return self.cmp_()

    def cmp_(self):
        left = self.arith(0)
        while True:
            kind, val = self.peek()
            if kind == "SYM" and val in CMP_OPS:
                self.i += 1
                left = _cmp(CMP_OPS[val], left, self.arith(0))
            elif kind == "ID" and val in STR_OPS:
                self.i += 1
                left = _cmp(STR_OPS[val], left, self.arith(0))
            elif kind == "ID" and val == "matches":
                self.i += 1
                rk, (source, rflags) = self.take()
                if rk != "RE":
                    raise YaraUnsupported("matches without a regular expression")
                rx = re.compile(source.encode("utf-8"), re.I if "i" in rflags else 0)
                operand = left
                left = lambda c, a=operand, r=rx: (lambda v: v is not None and r.search(v) is not None)(a(c))
            else:
                return left

    def arith(self, level):
        if level == len(LEVELS):
            return self.unary()
        left = self.arith(level + 1)
        while self.peek()[0] == "SYM" and self.peek()[1] in LEVELS[level]:
            op = ARITH[self.take()[1]]
            left = _bin(op, left, self.arith(level + 1))
        return left

    def unary(self):
        if self.sym("-"):
            inner = self.unary()
            return lambda c: None if inner(c) is None else -inner(c)
        if self.sym("~"):
            inner = self.unary()
            return lambda c: None if inner(c) is None else ~inner(c)
        return self.primary()

    def sdef(self, name):
        if name == "":
            return lambda c: c.env["$"]
        sd = self.rule.strings.get(name)
        if sd is None:
            raise YaraUnsupported("undefined string $" + name)
        return lambda c: sd

    def range_(self):
        self.need("(")
        lo = self.arith(0)
        self.need("..")
        hi = self.arith(0)
        self.need(")")
        return lo, hi

    def index(self):
        if self.sym("["):
            e = self.expr()
            self.need("]")
            return e
        return lambda c: 1

    def primary(self):
        kind, val = self.take()
        if kind == "NUM":
            if self.peek() == ("ID", "of"):
                self.i += 1
                return self.of_expr(lambda f, t, n=val: f >= n)
            if self.peek() == ("SYM", "%") and self.peek(1) == ("ID", "of"):
                self.i += 2
                return self.of_expr(lambda f, t, p=val: t > 0 and f * 100 >= p * t)
            return lambda c: val
        if kind == "STR":
            return lambda c: val
        if (kind, val) == ("SYM", "("):
            inner = self.expr()
            self.need(")")
            return inner
        if kind == "SID":
            get = self.sdef(val)
            if self.kw("at"):
                where = self.arith(0)
                return lambda c: where(c) is not None and any(o == where(c) for o, _ in c.hits(get(c)))
            if self.kw("in"):
                lo, hi = self.range_()
                return lambda c: _within(lo, hi, c.hits(get(c)), c)
            return lambda c: bool(c.hits(get(c)))
        if kind == "CNT":
            get = self.sdef(val)
            if self.kw("in"):
                lo, hi = self.range_()
                return lambda c: sum(1 for o, _ in c.hits(get(c)) if _within(lo, hi, [(o, 0)], c))
            return lambda c: len(c.hits(get(c)))
        if kind in ("OFS", "LEN"):
            get, idx, field = self.sdef(val), self.index(), 0 if kind == "OFS" else 1
            def nth(c):
                hits, i = c.hits(get(c)), idx(c)
                return hits[i - 1][field] if i is not None and 1 <= i <= len(hits) else None
            return nth
        if kind == "ID":
            return self.identifier(val)
        raise YaraUnsupported(f"unexpected {val!r}")

    def identifier(self, val):
        if val in ("true", "false"):
            return lambda c: val == "true"
        if val == "filesize":
            return lambda c: c.size
        if val in QUANT and self.peek() == ("ID", "of"):
            self.i += 1
            return self.of_expr(QUANT[val])
        if val == "for":
            return self.for_expr()
        m = INT_FN.match(val)
        if m and self.peek() == ("SYM", "("):
            self.i += 1
            where = self.expr()
            self.need(")")
            size = int(m.group(2)) // 8
            code = {1: "b", 2: "h", 4: "i", 8: "q"}[size]
            fmt = (">" if m.group(3) else "<") + (code if m.group(1) == "int" else code.upper())
            def read(c):
                off = where(c)
                if off is None or off < 0 or off + size > c.size:
                    return None
                return struct.unpack_from(fmt, c.data, off)[0]
            return read
        if val in self.vars:
            return lambda c: c.env[val]
        dep = self.rs.rules.get(val)
        if dep is not None:
            if dep.skip:
                raise YaraUnsupported(f"uses rule {val}, which was skipped")
            return lambda c: c.rule(val)
        raise YaraUnsupported(f"'{val}' (module or unsupported keyword)")

    def string_set(self):
        if self.kw("them"):
            return [("s", sd) for sd in self.rule.strings.values()]
        self.need("(")
        items = []
        while True:
            kind, val = self.take()
            if kind == "SID":
                if val.endswith("*"):
                    items += [("s", sd) for n, sd in self.rule.strings.items() if n.startswith(val[:-1])]
                elif val in self.rule.strings:
                    items.append(("s", self.rule.strings[val]))
                else:
                    raise YaraUnsupported("undefined string $" + val)
            elif kind == "ID":
                names = ([n for n in self.rs.rules if n.startswith(val)] if self.sym("*")
                         else [val] if val in self.rs.rules else [])
                if not names:
                    raise YaraUnsupported(f"unknown rule '{val}' in set")
                for n in names:
                    if self.rs.rules[n].skip:
                        raise YaraUnsupported(f"uses rule {n}, which was skipped")
                    items.append(("r", n))
            else:
                raise YaraUnsupported("bad set")
            if not self.sym(","):
                break
        self.need(")")
        return items

    def of_expr(self, test):
        items = self.string_set()
        rng = self.range_() if self.kw("in") else None
        def run(c):
            found = 0
            for kind, obj in items:
                if kind == "r":
                    found += bool(c.rule(obj))
                elif rng:
                    found += _within(rng[0], rng[1], c.hits(obj), c)
                else:
                    found += bool(c.hits(obj))
            return test(found, len(items))
        return run

    def quantifier(self):
        kind, val = self.take()
        if kind == "ID" and val in QUANT:
            return QUANT[val]
        if kind == "NUM":
            if self.sym("%"):
                return lambda f, t: t > 0 and f * 100 >= val * t
            return lambda f, t: f >= val
        raise YaraUnsupported("bad quantifier in for")

    def for_expr(self):
        test = self.quantifier()
        if self.kw("of"):                        # for any of ($a*) : ( ... $ ... )
            items = [o for k, o in self.string_set() if k == "s"]
            self.need(":")
            self.need("(")
            body = self.expr()
            self.need(")")
            def run_of(c):
                found, saved = 0, c.env.get("$")
                for sd in items:
                    c.env["$"] = sd
                    found += truthy(body(c))
                c.env["$"] = saved
                return test(found, len(items))
            return run_of
        kind, var = self.take()                  # for any i in (1..#a) : ( ... i ... )
        if kind != "ID" or not self.kw("in") or self.peek() != ("SYM", "("):
            raise YaraUnsupported("unsupported 'for' form")
        self.i += 1
        self.vars.add(var)
        first = self.arith(0)
        if self.sym(".."):
            last = self.arith(0)
            values = lambda c: range(first(c), last(c) + 1) if None not in (first(c), last(c)) else []
        else:
            exprs = [first]
            while self.sym(","):
                exprs.append(self.arith(0))
            values = lambda c: [e(c) for e in exprs]
        self.need(")")
        self.need(":")
        self.need("(")
        body = self.expr()
        self.need(")")
        def run_in(c):
            vals, found = list(values(c))[:100000], 0
            for v in vals:
                c.env[var] = v
                found += truthy(body(c))
            return test(found, len(vals))
        return run_in

def parse_rules(text):
    toks = lex(text.lstrip("\ufeff")) + [("EOF", None)]
    ruleset, i = RuleSet(), 0
    while toks[i][0] != "EOF":
        if toks[i] in (("ID", "import"), ("ID", "include")):
            i += 2
            continue
        flags = set()
        while toks[i] in (("ID", "private"), ("ID", "global")):
            flags.add(toks[i][1])
            i += 1
        if toks[i] != ("ID", "rule") or toks[i + 1][0] != "ID":
            raise YaraUnsupported(f"unexpected {toks[i][1]!r} outside a rule")
        name, i = toks[i + 1][1], i + 2
        if toks[i] == ("SYM", ":"):              # tags
            i += 1
            while toks[i][0] == "ID":
                i += 1
        if toks[i] != ("SYM", "{"):
            raise YaraUnsupported("rule body not found")
        depth, j = 0, i                          # find the matching closing brace
        while toks[j][0] != "EOF":
            depth += (toks[j] == ("SYM", "{")) - (toks[j] == ("SYM", "}"))
            if depth == 0:
                break
            j += 1
        if toks[j][0] == "EOF":
            raise YaraUnsupported("unbalanced braces")
        rule = Rule(name, "private" in flags, "global" in flags)
        try:
            Parser(toks[i + 1:j] + [("EOF", None)], rule, ruleset).sections()
        except (YaraUnsupported, IndexError, KeyError, ValueError, TypeError,
                OverflowError, RecursionError, re.error) as exc:
            rule.skip = str(exc) or type(exc).__name__
        ruleset.rules[name] = rule
        i = j + 1
    return ruleset

_LOADED = {}

def load_rules(rulefile):
    key = str(rulefile)
    if key not in _LOADED:
        text = Path(rulefile).read_text(encoding="utf-8", errors="replace")
        try:
            _LOADED[key] = parse_rules(text)
        except (YaraUnsupported, IndexError, RecursionError) as exc:
            ruleset = RuleSet()                  # unreadable file: list its rules as skipped
            for flags, name in re.findall(r"^[ \t]*((?:(?:private|global)[ \t]+)*)rule[ \t]+(\w+)", text, re.M):
                rule = Rule(name, "private" in flags, False)
                rule.skip = f"rule file not readable by the built-in engine: {exc}"
                ruleset.rules[name] = rule
            _LOADED[key] = ruleset
    return _LOADED[key]

def yara_rules(rulefile):
    """(public rule names, {name: reason} for those the built-in engine cannot run)."""
    rules = load_rules(rulefile).rules
    public = {n for n, r in rules.items() if not r.private}
    return public, {n: r.skip for n, r in rules.items() if r.skip and not r.private}

def yara_match(rulefile, target):
    """Names of the public rules that match the file at target."""
    return load_rules(rulefile).scan(Path(target).read_bytes())

SELFTEST_RULES = r'''
import "pe"
private rule helper { strings: $x = "ZZtop" condition: $x }
rule t_all { meta: score = 5
  strings: $a = "hello" nocase  $w = "wide" wide  $h = { 4D 5A ?? [1-2] ( 90 | 91 ) }  $r = /ab+c\d/
  condition: all of them }
rule t_pos { strings: $a = "needle" fullword condition: $a at 5 and #a == 1 and filesize < 1KB and uint16(0) == 0x4141 }
rule t_for { strings: $a1 = "AAA" $a2 = "bbb" $b = "zzz" condition: for any of ($a*) : ( @ < 3 ) and not $b and not helper }
rule t_range { strings: $a = "needle" condition: $a in (0..4) }
rule t_module { condition: pe.is_dll() }
rule t_miss { strings: $a = "needle" wide condition: $a }
rule t_ref { condition: t_pos and not t_miss }
'''
SELFTEST_DATA = (b"AAAA needle HELLO " + "wide".encode("utf-16-le")
                 + b" MZ\x00\x01\x91 abbc7")

def engine_selftest():
    """Check the built-in engine on a tiny sample; return an error text or None."""
    try:
        rules = parse_rules(SELFTEST_RULES)
        got = rules.scan(SELFTEST_DATA)
        want = {"t_all", "t_pos", "t_for", "t_ref"}
        if got != want:
            return f"expected {sorted(want)}, got {sorted(got)}"
        if not rules.rules["t_module"].skip:
            return "a module rule was not skipped"
    except Exception as exc:  # noqa: BLE001 - any failure means the engine is not trustworthy
        return f"{type(exc).__name__}: {exc}"
    return None

# ---------------------------------------------------------------- inert fixtures
Q, LS = "\u201d", "\u2028"   # curly quote and line separator that the rules look for

LOG_HEADER = (
    "#Software: Microsoft Internet Information Services 10.0\n"
    "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username "
    "c-ip cs(User-Agent) cs(Referer) sc-status\n"
)

def log_line(stem):
    # 192.0.2.x is a reserved documentation address
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    return (f"{now} 192.0.2.10 GET {stem} - 80 - 192.0.2.20 "
            "INERT-DETECTION-TEST - 200\n")

# Detection markers only: no working path, token or code.
BAD_STEMS = [
    f"/:{Q},1){LS}Shared+Sub+New+INERT_TEST_HttpContext.Current.Response/.../INERT",
    "/.../.../.../.../.../.../.../Windows/WinSxS/INERT_TEST/aspnet_webadmin/INERT.txt",
    "/INERT/Shared+Sub+New+INERT_TEST+WScript.Shell",
    "/INERT_TEST_AddHeader_X-Trace-Id_Math.Pow(999,2)",
    "/cache_y3rso1.aspx",
    "/aspnet_client/_vti_0a1b2c.aspx",
    "/(X(INERT_TEST))/../INERT",           # CVE-2026-105519 log shape
    "/(S(INERT))/INERT/.../INERT",         # traversal markers
    "/WEB~1.CON",                          # IIS2Bleed short-name request
]
GOOD_STEMS = ["/", "/index.aspx", "/images/logo.png", "/api/orders", "/help/.well-known/x"]

FILES = {
    "u_ex_test.log": LOG_HEADER + "".join(map(log_line, BAD_STEMS)),
    "build_record.txt": (
        '<preserve resultType="INERT_TEST" virtualPath="/INERT/WinSxS/INERT/'
        f'aspnet_webadmin/{Q},1){LS}INERT">\n'),
    "generated_source.txt": (
        f'#ExternalSource("INERT_TEST/aspnet_webadmin/{Q},1){LS}\n'
        "INERT markers, not code: Sub R(__ctrl) | #Const P=1 | #EndIf\n"),
    "captured_request.txt": "INERT TEST ,1)%E2%80%A8 %E2%80%9D %E2%80%A8 End%20INERT\n",
    # Keyword-only text files for the generic post-exploitation rules; none can run.
    "keywords_shell.txt": "INERT TEXT <%@ Page | Process.Start | Request.Form\n",
    "keywords_loader.txt": (
        "INERT TEXT <%@ Page | RijndaelManaged | CipherMode.ECB | Assembly.Load | CreateInstance\n"),
    "keywords_headers.txt": 'INERT TEXT <%@ | System.Web | "X-K" "X-Op" "X-Exe"\n',
    "webconfig_posture.txt": '<configuration><machineKey validationKey="' + "0" * 64 + '"/>\n',
    # Fake headers only: not a real event log or memory dump
    "fake_evtx.bin": b"ElfFile\0" + "Cannot use a leading .. to exit above the top directory"
                     .encode("utf-16-le"),
    "fake_dump.bin": b"PAGEDU64" + bytes(48) + (0x3B).to_bytes(4, "little"),
}
BENIGN_FILES = {
    "u_ex_benign.log": LOG_HEADER + "".join(map(log_line, GOOD_STEMS)),
    "benign.txt": "Ordinary release notes. Nothing to detect here.\n",
}

FAKE = r"C:\Temp\nemlive\w3wp.exe"
CMD = r"C:\Windows\System32\cmd.exe"
VBC = r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\vbc.exe"

def proc(image, cmdline, parent=FAKE):
    return {"Image": image, "CommandLine": cmdline, "ParentImage": parent}

WINTEMP = r"C:\Windows\Temp"
PROC_EVENTS = [   # vbc first: the correlation rule wants compile, then shell
    proc(VBC, VBC + ' /? "Temporary ASP.NET Files"'),
    proc(r"C:\Windows\System32\whoami.exe", "whoami"),
    proc(CMD, "cmd /d /c echo NEMESIIS-RCE:SAFETEST"),
    proc(CMD, "cmd /d /c set /a 12345678-1"),
    proc(FAKE, r'w3wp.exe /d /c "echo SAFETEST> C:\Windows\TEMP\o_abc123.txt"',
         r"C:\Python\python.exe"),
    proc(r"C:\Windows\System32\findstr.exe", "findstr machineKey inert.txt"),
    proc(WINTEMP + r"\gp.exe", WINTEMP + r"\gp.exe"),
    proc(r"C:\Windows\System32\schtasks.exe", "schtasks /create /tn SysSh2", CMD),
]
EVENTS = {
    "process_creation": PROC_EVENTS,
    "file_event": [
        {"Image": CMD, "TargetFilename": WINTEMP + r"\o_abc123.txt"},
        {"Image": FAKE, "TargetFilename": r"C:\Temp\nemlive\inert.aspx"},
    ],
    "image_load": [{"Image": FAKE, "ImageLoaded":
                    r"C:\Windows\Temporary ASP.NET Files\inert\App_Web_inert.dll"}],
    "windefend": [{"EventID": "1116", "ThreatName": "Exploit:Script/IISNemes.INERT"}],
    "security": [
        {"EventID": "4698", "TaskName": "\\SysSh2"},
        {"EventID": "4663", "ProcessName": FAKE, "AccessList": "%%4416",
         "ObjectName": r"C:\Windows\WinSxS\inert\aspnet_webadmin\default.aspx"},
    ],
    "system": [{"EventID": "7045", "Provider_Name": "Service Control Manager",
                "ServiceName": "zc00000000000000"}],
}
BENIGN = {
    "process_creation": [
        proc(CMD, "cmd /c dir", r"C:\Windows\explorer.exe"),
        proc(r"C:\Windows\System32\whoami.exe", "whoami", CMD),
    ],
    "file_event": [{"Image": CMD, "TargetFilename": r"C:\Users\a\notes.txt"}],
    "image_load": [{"Image": CMD, "ImageLoaded": r"C:\Windows\System32\kernel32.dll"}],
    "windefend": [{"EventID": "1116", "ThreatName": "Virus:DOS/EICAR_Test_File"}],
    "security": [{"EventID": "4698", "TaskName": "\\Backup"}],
    "system": [{"EventID": "7045", "Provider_Name": "Service Control Manager",
                "ServiceName": "Spooler"}],
}

# ---------------------------------------------------------------- tiny Sigma evaluator
def match_value(actual, expected, mods):
    expected = str(expected)
    if "re" in mods:
        return re.search(expected, actual, re.I if "i" in mods else 0) is not None
    a, e = actual.lower(), expected.lower()
    if "contains" in mods:
        return e in a
    if "endswith" in mods:
        return a.endswith(e)
    if "startswith" in mods:
        return a.startswith(e)
    return a == e

def match_selection(sel, event):
    if isinstance(sel, list):
        return any(match_selection(s, event) for s in sel)
    if not isinstance(sel, dict):
        raise ValueError("keyword selections not supported")
    for key, expected in sel.items():
        field, *mods = key.split("|")
        if set(mods) - {"contains", "endswith", "startswith", "re", "i", "all"}:
            raise ValueError("unsupported modifier in " + key)
        values = expected if isinstance(expected, list) else [expected]
        combine = all if "all" in mods else any
        actual = event.get(field)
        if actual is None or not combine(match_value(actual, v, mods) for v in values):
            return False
    return True

def sigma_match(rule, event):
    det = dict(rule["detection"])
    condition = det.pop("condition")
    results = {name: match_selection(sel, event) for name, sel in det.items()}

    def group(m):
        pat = re.escape(m.group(2)).replace(r"\*", ".*")
        hits = [v for k, v in results.items() if re.fullmatch(pat, k)]
        return str(all(hits) if m.group(1) == "all" else any(hits))

    expr = re.sub(r"\b(all|1) of ([\w*]+)", group, condition)
    expr = re.sub(r"\b\w+\b", lambda m: m.group(0) if m.group(0) in
                  ("and", "or", "not", "True", "False") else str(results[m.group(0)]), expr)
    if not re.fullmatch(r"(?:True|False|and|or|not|[()\s])+", expr):
        raise ValueError("unsupported condition: " + condition)
    return eval(expr)  # only booleans and operators reach this line

def load_sigma(root):
    rules = []
    for repo, sub in SIGMA_DIRS.items():
        for path in sorted((root / repo / sub).rglob("*.yml")):
            try:
                docs = load_yaml_all(path.read_text(encoding="utf-8"))
            except (ValueError, IndexError) as exc:
                print(f"!! {repo}: could not read {path.name}: {exc}")
                continue
            for doc in docs:
                if not doc or not ("detection" in doc or "correlation" in doc):
                    continue
                source = doc.get("logsource", {})
                key = ("correlation" if "correlation" in doc
                       else source.get("category") or source.get("service"))
                rules.append((repo, doc["title"], key, doc))
    return rules

def correlate(rules, doc, events):
    """Two-rule temporal / temporal_ordered correlations."""
    corr = doc["correlation"]
    if corr["type"] not in ("temporal", "temporal_ordered") or len(corr["rules"]) != 2:
        raise ValueError("unsupported correlation")
    named = {d["name"]: d for _, _, _, d in rules if "name" in d}
    first, second = (named[n] for n in corr["rules"])
    window = timedelta(seconds=int(corr["timespan"].rstrip("s")))
    keys = [k for k in corr.get("group-by", []) if k != "ComputerName"]  # one host here
    ordered = sorted(events, key=lambda e: e.get("time", datetime.min))
    for i, a in enumerate(ordered):
        for j, b in enumerate(ordered):
            if i == j or (corr["type"] == "temporal_ordered" and j < i):
                continue
            gap = abs(b.get("time", datetime.min) - a.get("time", datetime.min))
            if (gap <= window and all(a.get(k) == b.get(k) for k in keys)
                    and sigma_match(first, a) and sigma_match(second, b)):
                return True
    return False

def run_sigma(rules, events_by_source):
    hits, errors = set(), []
    for repo, title, key, doc in rules:
        try:
            if key == "correlation":
                if correlate(rules, doc, events_by_source.get("process_creation", [])):
                    hits.add((repo, title))
            elif any(sigma_match(doc, e) for e in events_by_source.get(key, [])):
                hits.add((repo, title))
        except Exception as exc:
            errors.append(f"{repo}: {title}: {exc}")
    return hits, errors

def web_events(log_text):
    fields, events = [], []
    for line in log_text.split("\n"):      # not splitlines(): it would split on U+2028
        if line.startswith("#Fields:"):
            fields = line.split()[1:]
        elif line and not line.startswith("#"):
            events.append(dict(zip(fields, line.split(" "))))
    return events

# ---------------------------------------------------------------- offline test
def report(title, rules, hits, skipped=None):
    skipped = skipped or {}
    print(f"\n== {title}")
    for repo, name in sorted(rules):
        if (repo, name) in skipped:
            print(f"  [SKIP  ] {repo}: {name}  (not run: {skipped[(repo, name)]})")
        else:
            print(f"  [{'FIRED ' if (repo, name) in hits else 'silent'}] {repo}: {name}")

def offline(root, outdir):
    for name, text in {**FILES, **BENIGN_FILES}.items():
        (outdir / name).write_bytes(text if isinstance(text, bytes) else text.encode("utf-8"))

    problem = engine_selftest()
    if problem:
        print("!! The built-in YARA engine failed its own check (" + problem + ").\n"
              "   Treat every YARA result below as unreliable.")
    all_yara, yara_hits, false_pos, skipped = set(), set(), [], {}
    for repo, rel in YARA_FILES.items():
        path = root / repo / rel
        if not path.exists():
            print(f"!! missing {path} (download failed, or the repo layout changed)")
            continue
        names, unsupported = yara_rules(path)
        all_yara |= {(repo, name) for name in names}
        skipped.update({(repo, name): why for name, why in unsupported.items()})
        for name in [*FILES, *BENIGN_FILES]:
            try:
                matched = yara_match(path, outdir / name)
            except OSError as exc:
                print(f"!! YARA could not scan {name} with {repo}: {exc} (check your AV log)")
                continue
            for rule in matched:
                if name in BENIGN_FILES:
                    false_pos.append(f"{repo}: {rule} on {name}")
                else:
                    yara_hits.add((repo, rule))
    report("YARA rules against inert files", all_yara, yara_hits, skipped)

    rules = load_sigma(root)
    hits, errors = run_sigma(rules, {**EVENTS, "webserver": web_events(FILES["u_ex_test.log"])})
    report("Sigma rules against synthetic events", {(r, t) for r, t, _, _ in rules}, hits)
    benign = {**BENIGN, "webserver": web_events(BENIGN_FILES["u_ex_benign.log"])}
    false_pos += [f"{r}: {t}" for r, t in run_sigma(rules, benign)[0]]

    print(f"\nTOTAL  YARA {len(yara_hits)}/{len(all_yara) - len(skipped)}"
          + (f" (+{len(skipped)} rules this built-in engine cannot run)" if skipped else "")
          + f"   Sigma {len(hits)}/{len(rules)}")
    print("== Benign controls:", "no matches" if not false_pos else "FALSE POSITIVES")
    for item in false_pos + errors:
        print("  " + item)
    print("Not included: file-hash YARA rules (they need the real malware)."
          f"\nTest files (current timestamps, for SIEM ingestion): {outdir}")

# ---------------------------------------------------------------- live test
def read_events(channel, ids, seconds):
    """Return events as dicts, or None if the channel cannot be read."""
    wanted = " or ".join(f"EventID={i}" for i in ids)
    query = f"*[System[({wanted}) and TimeCreated[timediff(@SystemTime) <= {int(seconds * 1000)}]]]"
    res = subprocess.run(["wevtutil", "qe", channel, "/q:" + query, "/f:xml"],
                         capture_output=True, encoding="utf-8", errors="replace")
    if res.returncode != 0:
        return None
    ns = "{http://schemas.microsoft.com/win/2004/08/events/event}"
    events = []
    for ev in ET.fromstring(f"<r>{res.stdout}</r>").iter(ns + "Event"):
        data = {d.get("Name"): d.text or "" for d in ev.iter(ns + "Data")}
        data["EventID"] = ev.find(f"{ns}System/{ns}EventID").text
        data["Provider_Name"] = ev.find(f"{ns}System/{ns}Provider").get("Name")
        stamp = ev.find(f"{ns}System/{ns}TimeCreated").get("SystemTime")
        data["time"] = datetime.strptime(stamp[:19], "%Y-%m-%dT%H:%M:%S")
        events.append(data)
    return events

def run_case(results, label, expect, cmdline):
    when = datetime.now().isoformat(timespec="seconds")
    try:
        rc = subprocess.run(cmdline, capture_output=True, timeout=30).returncode
        status = f"ran (exit {rc})"
    except (OSError, subprocess.TimeoutExpired) as exc:
        status = f"BLOCKED/FAILED: {exc}"
    print(f"  {status}: {label}")
    results.append([when, label, expect, status, ""])
    time.sleep(2)

def local_web(results, port):
    """Loopback only. File names only: no traversal, breakout characters or code."""
    for path in ("/cache_y3rso1.aspx", "/aspnet_client/_vti_0a1b2c.aspx"):
        when = datetime.now().isoformat(timespec="seconds")
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            conn.request("GET", path, headers={"User-Agent": "INERT-DETECTION-TEST"})
            status = f"sent (HTTP {conn.getresponse().status})"
            conn.close()
        except (OSError, http.client.HTTPException) as exc:
            status = f"FAILED: {exc}"
        print(f"  {status}: GET {path}")
        results.append([when, f"GET {path}", "reported loader route (web log)", status, ""])

def load_inert_dll(results, work, windir, made):
    """Compile an empty class, then have a PowerShell copy named w3wp.exe load it."""
    real = windir / r"System32\WindowsPowerShell\v1.0\powershell.exe"
    folder = work / "Temporary ASP.NET Files" / "inert"
    dll, host = folder / "App_Web_bastest.dll", work / "ps" / "w3wp.exe"
    folder.mkdir(parents=True)
    host.parent.mkdir()
    # Two marker strings, no methods: loading it runs nothing
    source = ('public class App_Web_bastest { public static readonly string A = "winsxs"; '
              'public static readonly string B = "aspnet_webadmin"; }')
    quoted = str(dll).replace("'", "''")
    flags = ["-NoProfile", "-NonInteractive", "-Command"]
    subprocess.run([str(real), *flags, f"Add-Type -TypeDefinition '{source}' "
                    f"-OutputAssembly '{quoted}' -OutputType Library"],
                   capture_output=True, timeout=60)
    if not dll.exists():
        print("  FAILED: could not compile the inert DLL (PowerShell restricted or blocked)")
        results.append(["", "inert App_Web DLL load", "App_Web load by w3wp", "NOT RUN", ""])
        return None
    shutil.copy(real, host)
    made.extend([dll, host])
    run_case(results, "inert App_Web DLL loaded by w3wp", "App_Web load by w3wp; YARA on DLL",
             [str(host), *flags, f"[Reflection.Assembly]::LoadFile('{quoted}') | Out-Null"])
    return dll

def yara_on(root, path):
    hits = []
    for repo, rel in YARA_FILES.items():
        rules = root / repo / rel
        if rules.exists():
            try:
                hits += [f"{repo}: {name}" for name in sorted(yara_match(rules, path))]
            except OSError as exc:
                hits.append(f"{repo}: could not scan ({exc})")
    return hits

def live(root, assume_yes, system_changes, hold=0, web_port=None):
    if os.name != "nt":
        sys.exit("--live only runs on Windows.")
    print("Live mode WILL look like an intrusion to your EDR. It may alert your SOC or isolate\n"
          "the machine. Use a test VM, get written approval, and tell the SOC the time window.")
    if system_changes:
        print("It also adds a task 'SysSh2' and a service 'zc00000000000000', never\n"
              "started, both deleted afterwards.")
    if not assume_yes and input("Type RUN to continue: ") != "RUN":
        sys.exit("Cancelled.")

    work = Path(tempfile.mkdtemp(prefix="nemlive_"))
    fake = work / "w3wp.exe"
    windir = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    token = "".join(random.choices(string.ascii_lowercase + string.digits, k=6))
    out = windir / "Temp" / f"o_{token}.txt"
    tool = windir / "Temp" / "gp.exe"
    vbc = windir / r"Microsoft.NET\Framework64\v4.0.30319\vbc.exe"
    task, service = "SysSh2", "zc00000000000000"
    staging = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / (
        "DeviceHealth_" + "".join(random.choices("0123456789abcdef", k=10)))
    msbuild = vbc.parent / "MSBuild.exe"
    made, results, start = [], [], time.time()
    try:
        shutil.copy(windir / r"System32\cmd.exe", fake)
        made.append(fake)
        (work / "inert.txt").write_text("INERT TEST FILE\n")
        run = f'"{fake}" /d /c '
        if vbc.exists():   # one w3wp starts both; /? only prints help, nothing is compiled
            run_case(results, "vbc.exe then whoami from one w3wp", "VB.NET compiler; correlations",
                     run + f'"{vbc} /? "Temporary ASP.NET Files" & whoami"')
        run_case(results, "shell/recon child of w3wp", "w3wp spawns shell or recon", run + "whoami")
        run_case(results, "discovery chain (hostname, ipconfig, tasklist, netstat)",
                 "w3wp spawns shell or recon", run + '"hostname & ipconfig & tasklist & netstat -ano"')
        run_case(results, "execution canary", "execution canary",
                 run + '"cmd /d /c echo NEMESIIS-RCE:SAFETEST"')
        run_case(results, "arithmetic canary", "execution canary",
                 run + '"cmd /d /c set /a 12345678-1"')
        run_case(results, "machineKey search", "machine key or secret search",
                 run + f'findstr machineKey "{work / "inert.txt"}"')
        if not out.exists():
            made.append(out)
            run_case(results, "output file in Windows Temp", "run-and-read-back; staging files",
                     run + f'"echo SAFETEST> {out}"')
        run_case(results, "inert .aspx written by w3wp (temp folder, not served)",
                 "script file written by IIS worker", run + f'"echo INERT> {work / "inert.aspx"}"')
        if tool.exists():
            print(f"  !! {tool} already exists. Do not ignore this: investigate it.")
        else:   # a copy of whoami.exe under a name the rule watches
            shutil.copy(windir / r"System32\whoami.exe", tool)
            made.append(tool)
            run_case(results, "whoami copied as gp.exe", "post-exploitation tool path",
                     run + str(tool))
        # Inert files under reported names; existing files are never touched
        for name in ("cs.out", "px.txt"):
            target = windir / "Temp" / name
            if target.exists():
                print(f"  !! {target} already exists. Investigate it.")
            else:
                made.append(target)
                run_case(results, f"inert staging file {name}", "reported staging files",
                         run + f'"echo INERT> {target}"')
        keyed = work / "aspnet_client" / "_vti_0a1b2c.aspx"
        keyed.parent.mkdir()
        run_case(results, "inert keyed web-shell name (temp folder)", "web script / keyed name",
                 run + f'"echo INERT> {keyed}"')
        srv = work / "srv.exe"
        shutil.copy(windir / r"System32\cmd.exe", srv)
        made.append(srv)
        run_case(results, "inert sh.aspx written by srv.exe copy", "web script / keyed name",
                 f'"{srv}" /d /c "echo INERT> {work / "sh.aspx"}"')
        staging.mkdir()
        made.append(staging / "project.xml")
        run_case(results, "inert project.xml in ProgramData", "reported staging files",
                 run + f'"echo INERT> {staging / "project.xml"}"')
        if msbuild.exists():   # /version prints the version and builds nothing
            run_case(results, "MSBuild /version naming the staging path", "task or MSBuild staging",
                     f'"{msbuild}" /nologo /version {staging / "project.xml"}')
        pages = [f for d in (windir / "WinSxS").glob("*aspnet_webadmin*")
                 for f in d.rglob("default.aspx")]
        if pages:              # read only
            run_case(results, "w3wp reads WinSxS webadmin page",
                     "WinSxS read (needs audit SACL)", run + f'"type "{pages[0]}" >nul"')
        dll = load_inert_dll(results, work, windir, made)
        if dll:
            print("  YARA on the dropped DLL: " + (", ".join(yara_on(root, dll)) or "no match"))
        if web_port:
            local_web(results, web_port)
        if system_changes:
            exists = lambda cmd: subprocess.run(cmd, capture_output=True).returncode == 0
            if exists(["schtasks", "/query", "/tn", task]):
                print(f"  !! task {task} already exists. Investigate: possible real compromise.")
            else:
                try:
                    run_case(results, "scheduled task created, never run", "reported scheduled task",
                             f'schtasks /create /tn {task} /tr "cmd /c exit" /sc once /st 00:00')
                finally:
                    subprocess.run(["schtasks", "/delete", "/tn", task, "/f"], capture_output=True)
            if exists(["sc", "query", service]):
                print(f"  !! service {service} already exists. Investigate it.")
            else:
                try:
                    run_case(results, "service installed, never started", "zc service install",
                             f'sc create {service} binPath= "cmd /c exit" start= demand')
                finally:
                    subprocess.run(["sc", "delete", service], capture_output=True)
    except OSError as exc:
        print(f"Setup blocked: {exc}  <- likely your EDR/AV; check its console.")
    finally:
        if hold and work.exists():
            for name, data in FILES.items():
                (work / name).write_bytes(data if isinstance(data, bytes) else data.encode("utf-8"))
            print(f"Holding {hold}s for scans. Folder: {work}")
            try:
                time.sleep(hold)
            except KeyboardInterrupt:
                print("Cleaning up now.")
        time.sleep(5)
        for p in made:
            try:
                p.unlink()
            except FileNotFoundError:
                pass
            except OSError as exc:
                print(f"  remove manually: {p} ({exc})")
        for folder in (work, staging):
            shutil.rmtree(folder, ignore_errors=True)
        left = [str(p) for p in [*made, work, staging] if p.exists()]
        print("Cleanup: " + ("LEFT BEHIND: " + ", ".join(left) if left else "all test items removed"))

    sheet = HERE / "nemesiis_live_results.csv"
    with sheet.open("w", newline="", encoding="utf-8") as fh:
        csv.writer(fh).writerows(
            [["local_time", "test", "expected_rule", "status", "alert_seen_in_console"]] + results)
    print(f"\nTest window: {time.ctime(start)} to {time.ctime()}  host: "
          f"{os.environ.get('COMPUTERNAME')}\nFill in the alert column: {sheet}")

    age = time.time() - start + 10
    sysmon = read_events("Microsoft-Windows-Sysmon/Operational", [1, 7, 11], age)
    markers = (work.name.lower(), token, task.lower(), service, staging.name.lower(),
               r"temp\cs.out", r"temp\px.txt")
    mine = [e for e in sysmon or [] if any(m in " ".join(
        e.get(k, "") for k in ("Image", "ParentImage", "CommandLine", "TargetFilename", "ImageLoaded")).lower()
        for m in markers)]
    seen = {
        "process_creation": [e for e in mine if e["EventID"] == "1"],
        "file_event": [e for e in mine if e["EventID"] == "11"],
        "image_load": [e for e in mine if e["EventID"] == "7"],
        "security": [e for e in read_events("Security", [4698, 4663], age) or []
                     if task in e.get("TaskName", "")
                     or work.name.lower() in e.get("ProcessName", "").lower()],
        "system": [e for e in read_events("System", [7045], age) or []
                   if e.get("ServiceName") == service],
    }
    if not any(seen.values()):
        print("No matching events read (no Sysmon, not Administrator, or auditing is off).")
        return
    rules = load_sigma(root)
    hits, errors = run_sigma(rules, seen)
    report("Sigma rules against real events from this run", {
        (r, t) for r, t, k, _ in rules if k in seen or k == "correlation"}, hits)
    print("\n".join(errors))
    print("\nFIRED here means the telemetry exists and matches. Only your SIEM/EDR console "
          "shows whether an alert was raised.")

def download(url):
    req = urllib.request.Request(url, headers={"User-Agent": "nemesiis-detection-test"})
    with urllib.request.urlopen(req, timeout=60) as res:
        return res.read()

def fetch_rules(root):
    """Get the latest rules over HTTPS; fall back to the local copy if that fails."""
    versions = {}
    for name, repo in REPOS.items():
        try:
            if name in SIGMA_DIRS:     # whole repository as a zip
                archive = zipfile.ZipFile(io.BytesIO(
                    download(f"https://github.com/{repo}/archive/HEAD.zip")))
                wanted = (SIGMA_DIRS[name] + "/", YARA_FILES[name])
                files = {}
                for member in archive.namelist():
                    rel = member.partition("/")[2]
                    if (rel.startswith(wanted) and rel.endswith((".yml", ".yar"))
                            and ".." not in rel and "\\" not in rel and ":" not in rel):
                        files[rel] = archive.read(member)
                version = archive.comment.decode("ascii", "replace")[:7]
                shutil.rmtree(root / name / SIGMA_DIRS[name], ignore_errors=True)
            else:                      # a single rule file
                data = download(f"https://raw.githubusercontent.com/{repo}/HEAD/{YARA_FILES[name]}")
                files = {YARA_FILES[name]: data}
                version = "file " + hashlib.sha256(data).hexdigest()[:7]
            for rel, data in files.items():
                (root / name / rel).parent.mkdir(parents=True, exist_ok=True)
                (root / name / rel).write_bytes(data)
            versions[name] = version
        except (OSError, zipfile.BadZipFile) as exc:
            have = (root / name / YARA_FILES[name]).exists()
            print(f"!! could not download {name}: {exc}; "
                  + ("using the local copy" if have else "its rules are skipped"))
            versions[name] = "local copy" if have else "missing"
    if not any((root / name / rel).exists() for name, rel in YARA_FILES.items()):
        sys.exit("No rules available. Check internet or proxy access and run again.")
    return versions

def iis_port():
    """Return IIS_PORT only if an IIS server answers on this machine."""
    if not IIS_PORT:
        return None
    try:
        conn = http.client.HTTPConnection("127.0.0.1", IIS_PORT, timeout=5)
        conn.request("HEAD", "/")
        server = conn.getresponse().getheader("Server", "")
        conn.close()
    except (OSError, http.client.HTTPException):
        server = ""
    if "IIS" in server:
        return IIS_PORT
    print(f"No local IIS found on port {IIS_PORT}: web requests skipped.")
    return None

def main():
    root = HERE / "nemesiis_rules"
    versions = fetch_rules(root)
    print("Rule versions (review changes before trusting them):")
    for name, version in versions.items():
        print(f"  {name}: {version}")

    outdir = HERE / "nemesiis_test_files"
    outdir.mkdir(exist_ok=True)
    offline(root, outdir)

    if not RUN_LIVE_TEST:
        return
    if os.name != "nt":
        print("\nLive test skipped: it only runs on Windows.")
        return
    import ctypes
    admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
    if not admin:
        print("\nNot Administrator: task/service tests and event read-back will be skipped or limited.")
    print()
    live(root, False, SYSTEM_CHANGES and admin, HOLD_SECONDS, iis_port())

if __name__ == "__main__":
    main()
