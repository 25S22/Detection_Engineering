#!/usr/bin/env python3
"""
Detection test for NemesIIS (CVE-2026-142748, ASP.NET) and the related IIS flaws
CVE-2026-105519 and CVE-2026-145705 (IIS2Bleed) - inert, for authorised testing only.

No exploit and no payload.

Just run it:
  python nemesiis_detection_test.py

Fully self-contained: needs only Python 3.8+. No pip install, no download, no internet,
no yara program. The public YARA and Sigma rules are embedded in this file as a snapshot
(see SOURCES), and YARA rules are run by a small matcher built into this script. The only
network traffic is two optional requests to a local IIS on 127.0.0.1 (IIS_PORT = None
turns that off).

It runs the offline rule test and, on Windows after you type RUN, the live test: harmless
commands from a look-alike w3wp.exe, an empty DLL, inert files and, as Administrator, a
never-started task and service. Everything is removed again.
To test newer or edited rules, copy them (same paths as in the embedded snapshot, under
nemesiis_rules/<name>/...) next to this script: files found there win over the snapshot.
To change what it does, edit SETTINGS below.
"""
import base64, csv, http.client, json, operator, os, random, re, shutil, string, struct
import subprocess, sys, tempfile, time, zlib
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from pathlib import Path

# ---------------------------------------------------------------- SETTINGS
RUN_LIVE_TEST = True      # False = offline rule test only
HOLD_SECONDS = 300        # keep test files for scans (Ctrl+C skips the wait)
IIS_PORT = 80             # local IIS for two marker requests; None = never send
SYSTEM_CHANGES = True     # task and service test (only when run as Administrator)

HERE = Path(__file__).resolve().parent

# Where the embedded rule snapshot (taken 2026-12-16) came from. Rule files keep their
# own author fields and licences (DRL 1.1 / Apache-2.0 where the repository states one).
SOURCES = {
    "watchtowr": "https://github.com/watchtowrlabs/nemesiis-cve-2026-142748-iocs",
    "saiedatef": "https://github.com/saiedatef/CVE-2026-142748-NemesIIS-Detections",
    "benyoungnz": "https://github.com/benyoungnz/nemesiis-iis2bleed-detection",
    "nextron": "https://github.com/Neo23x0/signature-base",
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
            print(f"!! missing {path} (the embedded snapshot should have created it)")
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

def prepare_rules(root):
    """Unpack the embedded rule snapshot into root; files already there are kept."""
    try:
        embedded = json.loads(zlib.decompress(base64.b64decode("".join(EMBEDDED_RULES.split()))))
    except (ValueError, zlib.error) as exc:
        sys.exit(f"The embedded rules are damaged ({exc}). Re-copy the script.")
    versions = {name: "embedded snapshot" for name in SOURCES}
    for rel, text in embedded.items():
        target = root / rel
        if ".." in rel or ":" in rel or rel.startswith("/"):
            continue
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            if target.exists():
                if target.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n") != text:
                    versions[rel.split("/")[0]] = "your edited local files override the snapshot"
            else:
                target.write_text(text, encoding="utf-8", newline="\n")
        except OSError as exc:
            sys.exit(f"Cannot write {target}: {exc}. Run from a folder you can write to.")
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
    versions = prepare_rules(root)
    print("Rules used:")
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

# ---------------------------------------------------------------- embedded rules
# zlib + base64 of a JSON map {relative path: file text}. Do not edit by hand.
EMBEDDED_RULES = """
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
1j9XsdpZdzm+oxetlo24tjR4FdH97OP/BwmUfyw=
"""

if __name__ == "__main__":
    main()
