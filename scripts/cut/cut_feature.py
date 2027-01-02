#!/usr/bin/env python3
"""cut_feature: take cargo features out of a Rust tree as if they were off (or on) for ever.

    python3 scripts/cut/cut_feature.py --false postgres --false pyo3 [--true NAME] [--check]

Standard library only. It reads every `cfg(...)` of the Rust files under
`src`, `tests`, `benches`, `examples` and `build.rs`, sets the named features,
and for each expression:

  * false for ever   -> removes the attribute AND the thing it stands on
                        (item, field, variant, match arm, statement, block,
                        list element, parameter), with the doc comments and
                        outer attributes that belong to that thing;
  * true for ever    -> removes the attribute only;
  * still depends    -> writes the simplified expression.

The same is done for `cfg_attr(...)`, for `cfg!(...)` and for inner attributes
`#![cfg(...)]` (a file whose inner attribute is false for ever is deleted and
the `mod x;` that named it is removed; `--keep-gate FILE` keeps a named file
instead, reads its inner gate with the cut features on, and cuts the rest of
the file as usual). A removed `mod x;` takes its file or
folder with it unless another `mod` line that stays names the same path.

Outside Rust it edits `Cargo.toml` only: the feature, features that need it,
optional dependencies that only it turned on, `required-features`, and
`[[test]]`/`[[bench]]`/`[[example]]` tables that can no longer build (their
source file goes with them, else cargo would find it again).

It is idempotent. `--check` changes nothing and reports. A tree with
uncommitted changes is refused unless `--dirty`.
"""
import argparse
import collections
import os
import re
import subprocess
import sys

# ---------------------------------------------------------------- tokenizer

K_STR, K_CHR, K_LIFE, K_ID, K_NUM, K_P = "str", "chr", "life", "id", "num", "p"

_TOK = re.compile(
    r"""
    (?P<ws>\s+)
  | (?P<lc>//[^\n]*)
  | (?P<bc>/\*)
  | (?P<raw>(?:br|cr|r)(?P<h>\#*)".*?"(?P=h))
  | (?P<str>[bc]?"(?:[^"\\]|\\.)*")
  | (?P<chr>b?'(?:\\(?:u\{[0-9a-fA-F_]+\}|x[0-9a-fA-F]{2}|.)|[^\\'\n])')
  | (?P<life>'[A-Za-z_][A-Za-z0-9_]*)
  | (?P<rid>r\#[A-Za-z_][A-Za-z0-9_]*)
  | (?P<id>[A-Za-z_][A-Za-z0-9_]*)
  | (?P<num>[0-9][A-Za-z0-9_]*(?:\.[0-9][A-Za-z0-9_]*)?)
  | (?P<p>.)
    """,
    re.X | re.S,
)

OPEN = {"(": ")", "[": "]", "{": "}"}
CLOSE = {")", "]", "}"}


class CutError(Exception):
    pass


class Src:
    """One Rust file: significant tokens (no whitespace, no comments) with
    start/end offsets and matching delimiters."""

    def __init__(self, text, name="<text>"):
        self.text = text
        self.name = name
        st, ss, se, sk = [], [], [], []
        pos, n = 0, len(text)
        match = _TOK.match
        while pos < n:
            m = match(text, pos)
            g = m.lastgroup
            if g == "h":  # the raw-string hashes group is last in the match
                g = "raw"
            end = m.end()
            if g == "bc":
                depth, k = 1, pos + 2
                while depth and k < n:
                    if text.startswith("/*", k):
                        depth += 1
                        k += 2
                    elif text.startswith("*/", k):
                        depth -= 1
                        k += 2
                    else:
                        k += 1
                end = k
            elif g in ("ws", "lc"):
                pass
            else:
                t = text[pos:end]
                if g == "raw" or g == "str":
                    kind = K_STR
                elif g == "chr":
                    kind = K_CHR
                elif g == "life":
                    kind = K_LIFE
                elif g in ("id", "rid"):
                    kind = K_ID
                elif g == "num":
                    kind = K_NUM
                else:
                    kind = K_P
                st.append(t)
                ss.append(pos)
                se.append(end)
                sk.append(kind)
            pos = end
        self.st, self.ss, self.se, self.sk = st, ss, se, sk
        self.n = len(st)
        mt = [-1] * self.n
        par = [-1] * self.n
        stack = []
        for i, t in enumerate(st):
            if sk[i] == K_P and t in OPEN:
                par[i] = stack[-1] if stack else -1
                stack.append(i)
            elif sk[i] == K_P and t in CLOSE:
                if not stack or OPEN[st[stack[-1]]] != t:
                    raise CutError("%s: unbalanced %r at offset %d" % (name, t, ss[i]))
                o = stack.pop()
                mt[o] = i
                mt[i] = o
                par[i] = stack[-1] if stack else -1
            else:
                par[i] = stack[-1] if stack else -1
        if stack:
            raise CutError("%s: unclosed %r" % (name, st[stack[-1]]))
        self.match, self.par = mt, par

    # -- small helpers
    def is_p(self, i, ch):
        return 0 <= i < self.n and self.sk[i] == K_P and self.st[i] == ch

    def is_opener(self, i):
        return self.sk[i] == K_P and self.st[i] in OPEN

    def tok(self, i):
        return self.st[i] if 0 <= i < self.n else None

    def adjacent(self, i):
        """token i+1 follows token i with nothing between"""
        return i + 1 < self.n and self.se[i] == self.ss[i + 1]

    def line_start(self, off):
        return self.text.rfind("\n", 0, off) + 1

    def skip_to(self, j, bound, stops):
        """first index >= j, < bound, at depth 0, whose token is in stops
        (groups are skipped as one); bound if none"""
        while j < bound:
            if self.sk[j] == K_P and self.st[j] in stops:
                return j
            if self.is_opener(j):
                j = self.match[j] + 1
            else:
                j += 1
        return bound


# ------------------------------------------------------------ cfg predicates
# node: ("bool", v) | ("atom", name, value_token_text_or_None) |
#       ("all", [n]) | ("any", [n]) | ("not", n)


class PredError(Exception):
    pass


def parse_pred(src, i, end):
    """parse one predicate starting at sig token i (< end); returns (node, next)"""
    if i >= end or src.sk[i] != K_ID:
        raise PredError("not a predicate")
    name = src.st[i]
    if i + 1 < end and src.is_p(i + 1, "(") and name in ("all", "any", "not"):
        close = src.match[i + 1]
        j = i + 2
        kids = []
        while j < close:
            node, j = parse_pred(src, j, close)
            kids.append(node)
            if j < close:
                if not src.is_p(j, ","):
                    raise PredError("expected comma")
                j += 1
        if name == "not":
            if len(kids) != 1:
                raise PredError("not() takes one")
            return ("not", kids[0]), close + 1
        return (name, kids), close + 1
    if i + 2 < end + 0 and src.is_p(i + 1, "=") and src.sk[i + 2] == K_STR:
        return ("atom", name, src.st[i + 2]), i + 3
    if name in ("true", "false") and not (i + 1 < end and src.is_p(i + 1, "=")):
        return ("bool", name == "true"), i + 1
    if i + 1 < end and (src.is_p(i + 1, "(") or src.is_p(i + 1, "=")):
        raise PredError("unknown predicate shape")
    return ("atom", name, None), i + 1


def render(node):
    t = node[0]
    if t == "bool":
        return "true" if node[1] else "false"
    if t == "atom":
        return node[1] if node[2] is None else "%s = %s" % (node[1], node[2])
    if t == "not":
        return "not(%s)" % render(node[1])
    return "%s(%s)" % (t, ", ".join(render(k) for k in node[1]))


def feature_names(node, out):
    if node[0] == "atom" and node[1] == "feature" and node[2] is not None:
        out.add(node[2].strip('"'))
    elif node[0] == "not":
        feature_names(node[1], out)
    elif node[0] in ("all", "any"):
        for k in node[1]:
            feature_names(k, out)
    return out


def simplify(node, fv):
    """fv: {feature: bool}. returns a node ("bool", v) when decided."""
    t = node[0]
    if t == "atom":
        if node[1] == "feature" and node[2] is not None:
            f = node[2].strip('"')
            if f in fv:
                return ("bool", fv[f])
        return node
    if t == "bool":
        return node
    if t == "not":
        k = simplify(node[1], fv)
        if k[0] == "bool":
            return ("bool", not k[1])
        return ("not", k)
    kids = [simplify(k, fv) for k in node[1]]
    if t == "all":
        if any(k == ("bool", False) for k in kids):
            return ("bool", False)
        kids = [k for k in kids if k != ("bool", True)]
        if not kids:
            return ("bool", True)
    else:
        if any(k == ("bool", True) for k in kids):
            return ("bool", True)
        kids = [k for k in kids if k != ("bool", False)]
        if not kids:
            return ("bool", False)
    if len(kids) == 1:
        return kids[0]
    return (t, kids)


# ------------------------------------------------------------------- edits


class Edit:
    __slots__ = ("start", "end", "repl", "removes", "what", "form", "outcome", "line")

    def __init__(self, start, end, repl, removes, what, form, outcome, line):
        self.start, self.end, self.repl = start, end, repl
        self.removes = removes  # removes a whole element (may swallow inner edits)
        self.what, self.form, self.outcome, self.line = what, form, outcome, line


def apply_edits(text, edits, name="<text>"):
    edits = sorted(edits, key=lambda e: (e.start, -(e.end - e.start), not e.removes))
    out, pos, cur = [], 0, None
    for e in edits:
        if cur is not None and e.start < cur.end:
            if cur.removes and e.end <= cur.end:
                continue  # inside a removed thing
            if e.start == cur.start and e.end == cur.end and e.repl == cur.repl:
                continue  # the same edit twice
            raise CutError("%s: overlapping edits at offsets %d-%d and %d-%d"
                           % (name, cur.start, cur.end, e.start, e.end))
        out.append(text[pos:e.start])
        out.append(e.repl)
        pos = e.end
        cur = e
    out.append(text[pos:])
    return "".join(out)


# ------------------------------------------------------------ the analysis

ITEM_SEMI = {"use", "static", "type", "let"}
ITEM_BRACE = {"fn", "struct", "enum", "trait", "impl", "mod"}
BLOCKLIKE = {"if", "match", "loop", "while", "for"}


class FileCut:
    """All edits one Rust file needs, for a given feature assignment."""

    def __init__(self, text, fv, name="<text>", keep_gate=False):
        self.src = Src(text, name)
        self.text = text
        self.fv = fv
        self.keep_gate = keep_gate     # --keep-gate: judge the inner #![cfg] as if the cut features were on
        self.name = name
        self.edits = []
        self.delete_file = False       # inner #![cfg] false for ever
        self.mod_decls = []            # (removed?, name, path_attr, chain, mod_sig_index)
        self.warnings = []

    # ---- element extent
    def attr_span(self, i):
        """if sig token i starts an attribute return (hash, lbracket, rbracket, inner)"""
        s = self.src
        if not s.is_p(i, "#"):
            return None
        j = i + 1
        inner = False
        if s.is_p(j, "!"):
            inner = True
            j += 1
        if s.is_p(j, "[") and s.match[j] > 0:
            return (i, j, s.match[j], inner)
        return None

    def after_attrs(self, j):
        s = self.src
        while True:
            a = self.attr_span(j)
            if a is None or a[3]:
                return j
            j = a[2] + 1

    def blocklike_end(self, j, bound):
        """last sig index of a block-like expression starting at j, or None"""
        s = self.src
        t = s.st[j]
        if s.sk[j] == K_LIFE and s.is_p(j + 1, ":"):
            return self.blocklike_end(j + 2, bound)
        if s.is_p(j, "{"):
            return s.match[j]
        if t == "unsafe" and s.is_p(j + 1, "{"):
            return s.match[j + 1]
        if s.sk[j] == K_ID and t in BLOCKLIKE:
            k = s.skip_to(j + 1, bound, {"{"})
            if k >= bound:
                return None
            e = s.match[k]
            if t == "if":
                while s.tok(e + 1) == "else" and e + 1 < bound:
                    if s.tok(e + 2) == "if":
                        k = s.skip_to(e + 3, bound, {"{"})
                        if k >= bound:
                            return e
                        e = s.match[k]
                    elif s.is_p(e + 2, "{"):
                        e = s.match[e + 2]
                    else:
                        break
            return e
        return None

    def try_item(self, first, bound):
        s = self.src
        j = first
        if s.tok(j) == "pub":
            j += 1
            if s.is_p(j, "("):
                j = s.match[j] + 1
        while j < bound:
            t = s.st[j]
            n1 = s.tok(j + 1)
            if t == "const" and n1 in ("fn", "unsafe", "async", "extern"):
                j += 1
            elif t == "async" and n1 in ("fn", "unsafe", "extern"):
                j += 1
            elif t == "unsafe" and n1 in ("fn", "impl", "trait", "extern", "mod"):
                j += 1
            elif t == "extern" and s.sk[j + 1] == K_STR and s.tok(j + 2) in ("fn", "unsafe"):
                j += 2
            else:
                break
        if j >= bound or s.sk[j] != K_ID:
            return None
        t = s.st[j]
        n1 = s.tok(j + 1)
        if t == "extern":
            if n1 == "crate":
                k = s.skip_to(j, bound, {";"})
                return (k, "item:extern crate")
            off = j + 1 + (1 if s.sk[j + 1] == K_STR else 0)
            if s.is_p(off, "{"):
                return (s.match[off], "item:extern block")
            return None
        if t == "union" and not (s.sk[j + 1] == K_ID):
            return None
        if t in ITEM_BRACE or t == "union":
            k = s.skip_to(j + 1, bound, {";", "{"})
            if k >= bound:
                return None
            return (k if s.st[k] == ";" else s.match[k], "item:" + t)
        if t in ITEM_SEMI or (t == "const" and not s.is_p(j + 1, "{")):
            k = s.skip_to(j + 1, bound, {";"})
            if k >= bound:
                # the last statement of a block with no semicolon cannot be these
                return None
            return (k, "item:" + t if t != "let" else "stmt:let")
        if t == "macro_rules" and s.is_p(j + 1, "!"):
            k = j + 2
            if s.sk[k] == K_ID:
                k += 1
            if s.is_opener(k):
                e = s.match[k]
                if s.is_p(e + 1, ";") and e + 1 < bound:
                    e += 1
                return (e, "item:macro_rules")
            return None
        return None

    def try_macro_call(self, first, bound):
        s = self.src
        j = first
        if s.sk[j] != K_ID:
            return None
        while True:
            if s.sk[j] != K_ID:
                return None
            if s.is_p(j + 1, ":") and s.is_p(j + 2, ":") and s.adjacent(j + 1):
                j += 3
                continue
            break
        if not s.is_p(j + 1, "!") or not (j + 2 < bound and s.is_opener(j + 2)):
            return None
        e = s.match[j + 2]
        nx = e + 1
        if nx >= bound:
            return (e, "macro call")
        if s.is_p(nx, ";") or s.is_p(nx, ","):
            return (nx, "macro call")
        if s.st[j + 2] == "{":
            return (e, "macro call")
        return None  # `m!(..).x()`: an expression, scan it the general way

    def arm_body_end(self, b, bound):
        s = self.src
        if b >= bound:
            raise CutError("%s: match arm with no body" % self.name)
        e = self.blocklike_end(b, bound)
        if e is not None and (s.is_p(b, "{") or s.tok(b) in BLOCKLIKE or s.tok(b) == "unsafe"):
            if s.is_p(e + 1, ",") and e + 1 < bound:
                e += 1
            return e
        k, angle = b, 0
        while k < bound:
            if s.is_opener(k):
                k = s.match[k] + 1
                continue
            if s.is_p(k, "<") and s.is_p(k - 1, ":") and s.is_p(k - 2, ":"):
                angle += 1
            elif s.is_p(k, ">") and angle and not (s.is_p(k - 1, "-") or s.is_p(k - 1, "=")):
                angle -= 1
            elif s.is_p(k, ",") and angle == 0:
                return k
            k += 1
        return bound - 1

    def scan_element(self, first, bound):
        """last sig index (inclusive) of the element starting at first, and its kind"""
        s = self.src
        if first >= bound:
            raise CutError("%s: attribute with nothing after it (offset %d)"
                           % (self.name, s.ss[min(first, s.n - 1)]))
        r = self.try_item(first, bound)
        if r:
            return r
        r = self.try_macro_call(first, bound)
        if r:
            return r
        e = self.blocklike_end(first, bound)
        if e is not None:
            if e + 1 < bound and (s.is_p(e + 1, ";") or s.is_p(e + 1, ",")):
                e += 1
            return (e, "block")
        j, angle, type_mode = first, 0, False
        while j < bound:
            if s.is_opener(j):
                j = s.match[j] + 1
                continue
            t = s.st[j] if s.sk[j] == K_P else None
            if t == ";" and angle == 0:
                return (j, "stmt")
            if t == "," and angle == 0:
                return (j, "list element")
            if t == "=" and s.is_p(j + 1, ">") and s.adjacent(j) and angle == 0:
                return (self.arm_body_end(j + 2, bound), "match arm")
            if t == ":":
                if s.is_p(j + 1, ":") and s.adjacent(j):
                    j += 2
                    continue
                type_mode = True
            elif t == "<":
                if (s.is_p(j - 1, ":") and s.is_p(j - 2, ":")) or type_mode:
                    angle += 1
            elif t == ">" and angle and not (s.is_p(j - 1, "-") or s.is_p(j - 1, "=")):
                angle -= 1
            j += 1
        return (bound - 1, "list element")

    def bound_of(self, i):
        s = self.src
        p = s.par[i]
        return s.match[p] if p >= 0 else s.n

    # ---- extent in characters
    def extend_back(self, p):
        """char offset where the removal of an element whose first token
        (an attribute or item) is sig token p must begin: its doc comments and
        outer attributes above, on lines with no blank line between"""
        s, text = self.src, self.text
        begin = s.ss[p]
        i = p
        while True:
            gs = s.se[i - 1] if i > 0 else 0
            gap = text[gs:s.ss[i]]
            lines = gap.split("\n")
            if len(lines) < 2 or lines[-1].strip() != "":
                break
            pending = None
            stop = False
            committed = None
            for j in range(len(lines) - 2, 0, -1):
                ln = lines[j].strip()
                if ln == "":
                    stop = True
                    break
                if ln.startswith("///") and not ln.startswith("////"):
                    committed = gs + sum(len(x) + 1 for x in lines[:j])
                    pending = None
                elif ln.startswith("//") and not ln.startswith("///"):
                    if pending is None:
                        pending = gs + sum(len(x) + 1 for x in lines[:j])
                else:
                    stop = True
                    break
            if committed is not None:
                begin = min(begin, committed)
            if stop or i == 0:
                break
            head = lines[0].strip()
            if head != "" and not head.startswith("//"):
                break
            prev = i - 1
            if s.sk[prev] == K_P and s.st[prev] == "]" and s.match[prev] > 0:
                lb = s.match[prev]
                if lb > 0 and s.is_p(lb - 1, "#"):
                    i = lb - 1
                    begin = s.ss[i]
                    continue
            break
        return begin

    def line_range(self, start, end):
        """widen [start,end) to whole lines when nothing else is on them"""
        text = self.text
        ls = text.rfind("\n", 0, start) + 1
        if text[ls:start].strip() == "":
            le = text.find("\n", end)
            if le < 0:
                le = len(text)
            rest = text[end:le].strip()
            if rest == "" or (rest.startswith("//") and not rest.startswith("///")):
                e = min(le + 1, len(text))
                if (ls == 0 or text[:ls].endswith("\n\n")) and text[e:e + 1] == "\n":
                    e += 1  # a blank line on both sides: keep one
                return ls, e
            return start, end + (1 if text[end:end + 1] == " " else 0)
        # something before us on the line
        k = end
        while k < len(text) and text[k] in " \t":
            k += 1
        return start, k

    # ---- collecting
    def cfg_content(self, a, b):
        """for `cfg ( ... )` at sig tokens a='cfg'; returns (lpar, rpar) or None"""
        s = self.src
        if s.is_p(a + 1, "(") and s.match[a + 1] > 0:
            return a + 1, s.match[a + 1]
        return None

    def add(self, start, end, repl, removes, what, form, outcome):
        line = self.text.count("\n", 0, start) + 1
        self.edits.append(Edit(start, end, repl, removes, what, form, outcome, line))

    def run(self):
        s = self.src
        fv = self.fv
        i = 0
        n = s.n
        while i < n:
            t = s.st[i]
            if s.sk[i] == K_P and t == "#":
                a = self.attr_span(i)
                if a:
                    self.attribute(a)
                    i = a[1] + 1  # into the brackets? no: skip them, cfg_attr args are not cfgs of ours
                    i = a[2] + 1
                    continue
            elif s.sk[i] == K_ID and t == "cfg" and s.is_p(i + 1, "!") and s.is_p(i + 2, "(") \
                    and not s.is_p(i - 1, "."):
                self.cfg_macro(i)
            i += 1

    def parse_in(self, lpar, rpar):
        s = self.src
        node, nxt = parse_pred(s, lpar + 1, rpar)
        return node, nxt

    def decide(self, node):
        """-> (outcome, new_node) outcome in 'T','F','R',None"""
        feats = feature_names(node, set())
        if not (feats & set(self.fv)):
            return None, node
        sim = simplify(node, self.fv)
        if sim == ("bool", True):
            return "T", sim
        if sim == ("bool", False):
            return "F", sim
        if render(sim) == render(node):
            return None, node
        return "R", sim

    def attribute(self, a):
        s = self.src
        h, lb, rb, inner = a
        if lb + 1 >= rb or s.sk[lb + 1] != K_ID:
            return
        name = s.st[lb + 1]
        if name not in ("cfg", "cfg_attr"):
            return
        lp = lb + 2
        if not s.is_p(lp, "(") or s.match[lp] != rb - 1:
            return
        rp = rb - 1
        try:
            node, nxt = parse_pred(s, lp + 1, rp)
        except PredError as ex:
            self.warnings.append("%s:%d: cannot read cfg (%s)" % (
                self.name, self.text.count("\n", 0, s.ss[h]) + 1, ex))
            return
        if name == "cfg" and nxt != rp:
            return
        if name == "cfg_attr" and not (nxt < rp and s.is_p(nxt, ",")):
            return
        if inner and name == "cfg" and self.keep_gate:
            # the file stays: its inner gate is read with every cut feature on, the body is cut as usual
            saved, self.fv = self.fv, {k: True for k in self.fv}
            try:
                outcome, sim = self.decide(node)
            finally:
                self.fv = saved
        else:
            outcome, sim = self.decide(node)
        if outcome is None:
            return
        form = "%s(%s)" % (name, render(node))
        whole_a, whole_b = s.ss[h], s.se[rb]
        if outcome == "R":
            self.add(s.ss[lp + 1], s.se[nxt - 1], render(sim), False,
                     "attribute", form, "rewritten")
            return
        if name == "cfg_attr":
            if outcome == "F":
                st_, en_ = self.line_range(whole_a, whole_b)
                self.add(st_, en_, "", False, "attribute", form, "attribute removed")
                return
            # T: the listed attributes stand alone
            parts, cur, depth = [], [], 0
            j = nxt + 1
            while j < rp:
                if s.is_opener(j):
                    e = s.match[j]
                    cur.append((j, e))
                    j = e + 1
                    continue
                if s.is_p(j, ","):
                    parts.append(cur)
                    cur = []
                else:
                    cur.append((j, j))
                j += 1
            if cur:
                parts.append(cur)
            texts = []
            for p in parts:
                if p:
                    texts.append(self.text[s.ss[p[0][0]]:s.se[p[-1][1]]])
            ls = self.text.rfind("\n", 0, whole_a) + 1
            alone = self.text[ls:whole_a].strip() == ""
            sep = ("\n" + self.text[ls:whole_a]) if alone else " "
            bang = "!" if inner else ""
            repl = sep.join("#%s[%s]" % (bang, t) for t in texts)
            self.add(whole_a, whole_b, repl, False, "attribute", form, "cfg_attr applied")
            return
        # name == cfg
        if inner:
            if outcome == "T":
                st_, en_ = self.line_range(whole_a, whole_b)
                self.add(st_, en_, "", False, "attribute", form, "attribute removed")
            else:
                self.inner_false(h, form)
            return
        if outcome == "T":
            st_, en_ = self.line_range(whole_a, whole_b)
            self.add(st_, en_, "", False, "attribute", form, "attribute removed")
            return
        # F: the thing goes too
        first = self.after_attrs(h)
        bound = self.bound_of(h)
        last, kind = self.scan_element(first, bound)
        self.remove_element(h, first, last, kind, form)

    def remove_element(self, h, first, last, kind, form):
        s = self.src
        start = self.extend_back(h)
        end = s.se[last]
        st_, en_ = self.line_range(start, end)
        # the element begins at `start`; keep the line alone logic relative to it
        self.add(st_, en_, "", True, kind, form, "removed")
        if kind == "item:mod":
            self.mod_decl_removed(first, last)

    def mod_decl_removed(self, first, last):
        decl = self.find_mod_decl(first, last)
        if decl:
            self.mod_decls.append(decl)

    def find_mod_decl(self, first, last):
        """(name, path_attr, chain) of a `mod name;` between sig tokens first..last"""
        s = self.src
        j = first
        while j <= last and s.tok(j) != "mod":
            j += 1
        if j > last or not s.is_p(last, ";") or s.sk[j + 1] != K_ID:
            return None
        return (s.st[j + 1], self.path_attr_before(j), self.chain_of(j), s.ss[j])

    def path_attr_before(self, j):
        """the #[path = "..."] among the attributes right before sig token j"""
        s = self.src
        k = j - 1
        if s.tok(k) == ")" and s.match[k] > 0 and s.tok(s.match[k] - 1) == "pub":
            k = s.match[k] - 2
        elif s.tok(k) == "pub":
            k -= 1
        else:
            k = j - 1
        found = None
        while k >= 0 and s.tok(k) == "]":
            lb = s.match[k]
            if not s.is_p(lb - 1, "#"):
                break
            if s.tok(lb + 1) == "path" and s.is_p(lb + 2, "=") and s.sk[lb + 3] == K_STR:
                found = s.st[lb + 3][1:-1]
            k = lb - 2
        return found

    def chain_of(self, j):
        """names of the inline modules around sig token j, outermost first"""
        s = self.src
        names = []
        p = s.par[j]
        while p >= 0:
            if s.st[p] == "{" and s.tok(p - 2) == "mod" and s.sk[p - 1] == K_ID:
                names.append(s.st[p - 1])
            p = s.par[p]
        return list(reversed(names))

    def inner_false(self, h, form):
        s = self.src
        p = s.par[h]
        if p < 0:
            self.delete_file = True
            self.file_form = form
            return
        if s.st[p] == "{" and s.tok(p - 2) == "mod" and s.sk[p - 1] == K_ID:
            m = p - 2
            first = m
            if s.tok(m - 1) == ")" and s.tok(s.match[m - 1] - 1) == "pub":
                first = s.match[m - 1] - 1
            elif s.tok(m - 1) == "pub":
                first = m - 1
            if s.tok(first - 1) == "]":
                first = first  # attributes above are picked by extend_back
            start = self.extend_back(first)
            st_, en_ = self.line_range(start, s.se[s.match[p]])
            self.add(st_, en_, "", True, "item:mod", form, "removed")
            return
        self.warnings.append("%s:%d: inner cfg that is false for ever in a place the tool does not know"
                             % (self.name, self.text.count("\n", 0, s.ss[h]) + 1))

    def cfg_macro(self, i):
        s = self.src
        lp, rp = i + 2, s.match[i + 2]
        try:
            node, nxt = parse_pred(s, lp + 1, rp)
        except PredError:
            return
        if nxt != rp:
            return
        outcome, sim = self.decide(node)
        if outcome is None:
            return
        form = "cfg!(%s)" % render(node)
        if outcome == "R":
            self.add(s.ss[lp + 1], s.se[rp - 1], render(sim), False, "cfg! macro", form, "rewritten")
        else:
            self.add(s.ss[i], s.se[rp], "true" if outcome == "T" else "false", False,
                     "cfg! macro", form, "cfg! is " + ("true" if outcome == "T" else "false"))


# --------------------------------------------------------------- the files

RUST_ROOTS = ("src", "tests", "benches", "examples")


def rust_files(root):
    out = []
    for d in RUST_ROOTS:
        for dp, dn, fn in os.walk(os.path.join(root, d)):
            dn.sort()
            for f in sorted(fn):
                if f.endswith(".rs"):
                    out.append(os.path.relpath(os.path.join(dp, f), root))
    if os.path.exists(os.path.join(root, "build.rs")):
        out.append("build.rs")
    return sorted(out)


def is_crate_root(rel):
    parts = rel.split("/")
    if rel in ("build.rs", "src/lib.rs", "src/main.rs"):
        return True
    if parts[0] in ("tests", "benches", "examples") and len(parts) == 2:
        return True
    if parts[0] in ("tests", "benches", "examples") and len(parts) == 3 and parts[2] == "main.rs":
        return True
    if parts[0] == "src" and len(parts) == 3 and parts[1] == "bin":
        return True
    if parts[0] == "src" and len(parts) == 4 and parts[1] == "bin" and parts[3] == "main.rs":
        return True
    return False


def decl_targets(rel, name, path_attr, chain):
    """paths (files, folders) a `mod name;` of file rel names"""
    d = os.path.dirname(rel)
    base_name = os.path.basename(rel)
    if is_crate_root(rel) or base_name == "mod.rs":
        base = d
    else:
        base = os.path.join(d, base_name[:-3])
    for c in chain:
        base = os.path.join(base, c)
    if path_attr is not None:
        pd = d if not chain else base
        return [os.path.normpath(os.path.join(pd, path_attr))], []
    return ([os.path.join(base, name + ".rs"), os.path.join(base, name, "mod.rs")],
            [os.path.join(base, name)])


def git_dirty(root):
    r = subprocess.run(["git", "status", "--porcelain"], cwd=root, capture_output=True, text=True)
    return r.stdout.strip()


class Plan:
    def __init__(self):
        self.edits = {}          # rel -> [Edit]
        self.delete_files = {}   # rel -> why
        self.delete_dirs = []
        self.warnings = []
        self.forms = collections.Counter()
        self.kinds = collections.Counter()
        self.lines_removed = 0
        self.texts = {}


_MOD_RE = re.compile(
    r"^[ \t]*((?:#\[[^\n]*\][ \t]*\n[ \t]*)*)(?:pub(?:\([^)]*\))?[ \t]+)?(mod)[ \t]+(\w+)[ \t]*;",
    re.M)
_PATH_RE = re.compile(r'#\[path\s*=\s*"([^"]*)"\s*\]')


def decls_of_text(rel, text, fc=None):
    """[(name, path_attr, chain, offset of the `mod` keyword)] of the `mod x;` lines"""
    out = []
    if fc is not None:
        s = fc.src
        for i in range(s.n - 2):
            if s.sk[i] == K_ID and s.st[i] == "mod" and s.sk[i + 1] == K_ID and s.is_p(i + 2, ";"):
                out.append((s.st[i + 1], fc.path_attr_before(i), fc.chain_of(i), s.ss[i]))
        return out
    for m in _MOD_RE.finditer(text):
        pm = _PATH_RE.search(m.group(1))
        out.append((m.group(3), pm.group(1) if pm else None, [], m.start(2)))
    return out


def sig_index_at(src, off):
    lo, hi = 0, src.n
    while lo < hi:
        mid = (lo + hi) // 2
        if src.ss[mid] < off:
            lo = mid + 1
        else:
            hi = mid
    return lo


def make_plan(root, fv, keep_gate=()):
    plan = Plan()
    names = sorted(fv)
    files = rust_files(root)
    texts, cuts = {}, {}
    for rel in files:
        with open(os.path.join(root, rel), encoding="utf-8") as f:
            t = f.read()
        texts[rel] = t
        if any(('"%s"' % n) in t for n in names):
            fc = FileCut(t, fv, rel, keep_gate=rel in keep_gate)
            fc.run()
            cuts[rel] = fc
            plan.warnings.extend(fc.warnings)
    plan.texts = texts
    decls = {rel: decls_of_text(rel, t, cuts.get(rel)) for rel, t in texts.items() if "mod" in t}

    removed = collections.defaultdict(set)   # rel -> offsets of `mod` keywords whose line is removed
    for rel, fc in cuts.items():
        for (name, pa, chain, off) in fc.mod_decls:
            removed[rel].add(off)
    delete = {rel: "inner #![cfg] " + getattr(fc, "file_form", "") for rel, fc in cuts.items()
              if fc.delete_file}

    # every `mod x;` that names a file deleted by its own inner attribute goes too
    for target in sorted(delete):
        if is_crate_root(target):
            continue
        hits = []
        for rel, lst in decls.items():
            for (name, pa, chain, off) in lst:
                if target in decl_targets(rel, name, pa, chain)[0]:
                    hits.append((rel, off))
        if not hits:
            plan.warnings.append("%s: deleted by its inner cfg but no `mod` line names it" % target)
        for drel, off in hits:
            if off in removed[drel]:
                continue
            fc = cuts.get(drel)
            if fc is None:
                fc = FileCut(texts[drel], fv, drel)
                cuts[drel] = fc
            s = fc.src
            idx = sig_index_at(s, off)
            first = idx
            if s.tok(first - 1) == ")" and s.tok(s.match[first - 1] - 1) == "pub":
                first = s.match[first - 1] - 1
            elif s.tok(first - 1) == "pub":
                first -= 1
            start = fc.extend_back(first)
            st_, en_ = fc.line_range(start, s.se[idx + 2])
            fc.add(st_, en_, "", True, "item:mod", "(inner cfg of %s)" % target, "removed")
            removed[drel].add(off)

    # what a removed `mod x;` takes with it, unless a line that stays names it
    cand_files, cand_dirs = set(delete), set()
    for rel, offs in removed.items():
        for (name, pa, chain, off) in decls.get(rel, []):
            if off in offs:
                fl, dr = decl_targets(rel, name, pa, chain)
                cand_files.update(f for f in fl if f in texts)
                cand_dirs.update(d for d in dr if os.path.isdir(os.path.join(root, d)))
    gone_files, gone_dirs = set(delete), set()
    while True:
        staying = collections.Counter()
        for rel, lst in decls.items():
            if rel in gone_files or under(rel, gone_dirs):
                continue
            for (name, pa, chain, off) in lst:
                if off in removed.get(rel, ()):
                    continue
                fl, dr = decl_targets(rel, name, pa, chain)
                for x in fl + dr:
                    staying[x] += 1
        new_f = {f for f in cand_files if staying[f] == 0} - gone_files
        new_d = {d for d in cand_dirs if staying[d] == 0} - gone_dirs
        if not new_f and not new_d:
            break
        gone_files |= new_f
        gone_dirs |= new_d
    for g in sorted(gone_files):
        plan.delete_files[g] = delete.get(g, "its `mod` line is removed")
    plan.delete_dirs = sorted(gone_dirs)
    for rel in texts:
        if under(rel, gone_dirs):
            plan.delete_files.setdefault(rel, "in a folder whose `mod` is removed")

    for rel, fc in cuts.items():
        if rel in plan.delete_files or not fc.edits:
            continue
        plan.edits[rel] = fc.edits
        for e in fc.edits:
            plan.forms[(e.form, e.outcome)] += 1
            plan.kinds[e.what if e.removes else e.outcome] += 1
    for rel in plan.delete_files:
        plan.lines_removed += texts[rel].count("\n")
    return plan


def under(rel, dirs):
    return any(rel.startswith(d + "/") for d in dirs)


def apply_plan(root, plan):
    changed = []
    for rel, edits in plan.edits.items():
        t = plan.texts[rel]
        new = apply_edits(t, edits, rel)
        if new != t:
            plan.lines_removed += t.count("\n") - new.count("\n")
            with open(os.path.join(root, rel), "w", encoding="utf-8") as f:
                f.write(new)
            changed.append(rel)
    for rel in plan.delete_files:
        p = os.path.join(root, rel)
        if os.path.exists(p):
            os.remove(p)
    for d in plan.delete_dirs:
        p = os.path.join(root, d)
        if os.path.isdir(p):
            for dp, dn, fn in os.walk(p, topdown=False):
                for f in fn:
                    os.remove(os.path.join(dp, f))
                os.rmdir(dp)
    for rel in list(plan.delete_files):
        d = os.path.dirname(os.path.join(root, rel))
        while d != root and os.path.isdir(d) and not os.listdir(d):
            os.rmdir(d)
            d = os.path.dirname(d)
    return changed


# -------------------------------------------------------------- Cargo.toml

_HDR = re.compile(r"^\s*\[\[?\s*([^\]]+?)\s*\]\]?\s*(?:#.*)?$")
_KEY = re.compile(r'^\s*("?[A-Za-z0-9_\-\.]+"?)\s*=')


def _balance(line, bal):
    """running bracket balance of a TOML value line, strings and comments skipped"""
    i, n = 0, len(line)
    while i < n:
        c = line[i]
        if c == "#":
            break
        if c == '"':
            i += 1
            while i < n and line[i] != '"':
                i += 2 if line[i] == "\\" else 1
        elif c == "'":
            i += 1
            while i < n and line[i] != "'":
                i += 1
        elif c in "[{":
            bal += 1
        elif c in "]}":
            bal -= 1
        i += 1
    return bal


def toml_sections(lines):
    secs = []
    cur = {"name": "", "array": False, "hdr": -1, "start": 0, "end": None, "entries": []}
    i, n = 0, len(lines)
    while i < n:
        m = _HDR.match(lines[i])
        if m and not _KEY.match(lines[i]):
            cur["end"] = i
            secs.append(cur)
            cur = {"name": m.group(1).strip(), "array": lines[i].lstrip().startswith("[["),
                   "hdr": i, "start": i + 1, "end": None, "entries": []}
            i += 1
            continue
        k = _KEY.match(lines[i])
        if k:
            s0 = i
            bal = _balance(lines[i].split("=", 1)[1], 0)
            while bal > 0 and i + 1 < n:
                i += 1
                bal = _balance(lines[i], bal)
            cur["entries"].append((k.group(1).strip('"'), s0, i))
        i += 1
    cur["end"] = n
    secs.append(cur)
    return secs


def comment_block_above(lines, s0):
    """first line of the contiguous `#` comment lines right above line s0"""
    k = s0
    while k - 1 >= 0 and lines[k - 1].lstrip().startswith("#"):
        k -= 1
    return k


def strip_elements(entry_lines, drop_re):
    """remove from a feature array the quoted elements that drop_re matches; returns new lines"""
    text = "\n".join(entry_lines)
    multi = len(entry_lines) > 1
    if not multi:
        def rep(m):
            return ""
        body = entry_lines[0]
        head, arr = body.split("[", 1)
        inner, tail = arr.rsplit("]", 1)
        items = [x.strip() for x in re.split(r",(?=(?:[^\"]*\"[^\"]*\")*[^\"]*$)", inner) if x.strip()]
        items = [x for x in items if not drop_re(x.strip('"'))]
        return [head + "[" + ", ".join(items) + "]" + tail]
    out = []
    for ln in entry_lines:
        m = re.match(r'^\s*"([^"]*)"\s*,?\s*(#.*)?$', ln)
        if m and drop_re(m.group(1)):
            continue
        out.append(ln)
    return out


def cargo_plan(root, fv, deleted_rel, plan):
    path = os.path.join(root, "Cargo.toml")
    with open(path, encoding="utf-8") as f:
        text = f.read()
    lines = text.split("\n")
    acts = []
    false_f = {k for k, v in fv.items() if not v}
    true_f = {k for k, v in fv.items() if v}
    secs = toml_sections(lines)
    drop = set()        # line numbers to delete
    repl = {}           # first line of an entry -> replacement lines (entry replaced)
    feat = next((s for s in secs if s["name"] == "features"), None)
    removed_feats, dep_refs_removed = set(), set()
    opt_dep_names = set()
    for s in secs:
        if s["name"] in ("dependencies", "build-dependencies") or \
                (s["name"].startswith("target.") and s["name"].endswith("dependencies")):
            for (k, a, b) in s["entries"]:
                if "optional = true" in "\n".join(lines[a:b + 1]):
                    opt_dep_names.add(k)
        m = re.match(r"^(?:target\..*\.)?(?:build-)?dependencies\.(.+)$", s["name"])
        if m:
            body = "\n".join(lines[s["start"]:s["end"]])
            if re.search(r"^\s*optional\s*=\s*true", body, re.M):
                opt_dep_names.add(m.group(1))

    def elems_of(a, b):
        txt = "\n".join(lines[a:b + 1])
        return re.findall(r'"([^"]*)"', txt.split("=", 1)[1])

    if feat:
        # 1. the features that go
        for (k, a, b) in feat["entries"]:
            if k in false_f:
                removed_feats.add(k)
                for e in elems_of(a, b):
                    if e.startswith("dep:"):
                        dep_refs_removed.add(e[4:])
                    elif "/" in e:
                        dep_refs_removed.add(e.split("/")[0].rstrip("?"))
                top = comment_block_above(lines, a)
                for ln in range(top, b + 1):
                    drop.add(ln)
                acts.append("feature `%s` removed" % k)
        # 2. other features that named them
        for (k, a, b) in feat["entries"]:
            if k in false_f:
                continue
            es = elems_of(a, b)
            hit = [e for e in es if e in false_f or e in true_f]
            if hit:
                repl[a] = (b, strip_elements(lines[a:b + 1], lambda x: x in false_f or x in true_f))
                for e in hit:
                    acts.append("feature `%s` no longer lists `%s`" % (k, e))
                    if e in false_f:
                        plan.warnings.append("feature `%s` needed `%s` and stays without it" % (k, e))
    # 3. optional dependencies only the removed features turned on
    still = set()
    if feat:
        for (k, a, b) in feat["entries"]:
            if k in removed_feats:
                continue
            for e in (elems_of(a, b) if True else []):
                if e in false_f or e in true_f:
                    continue
                if e.startswith("dep:"):
                    still.add(e[4:])
                elif "/" in e:
                    still.add(e.split("/")[0].rstrip("?"))
                else:
                    still.add(e)
    dead_deps = {d for d in dep_refs_removed if d in opt_dep_names and d not in still}
    for s in secs:
        if s["name"] in ("dependencies", "build-dependencies") or \
                (s["name"].startswith("target.") and s["name"].endswith("dependencies")):
            for (k, a, b) in s["entries"]:
                if k in dead_deps:
                    top = comment_block_above(lines, a)
                    for ln in range(top, b + 1):
                        drop.add(ln)
                    acts.append("optional dependency `%s` removed (only a removed feature turned it on)" % k)
        m = re.match(r"^((?:target\..*\.)?(?:build-)?dependencies)\.(.+)$", s["name"])
        if m and m.group(2) in dead_deps:
            top = comment_block_above(lines, s["hdr"])
            for ln in range(top, s["end"]):
                drop.add(ln)
            acts.append("optional dependency `%s` removed" % m.group(2))
    # 4. tables that can no longer build
    extra_delete = []
    for s in secs:
        if not s["array"] or s["name"] not in ("test", "bench", "example", "bin"):
            continue
        body = "\n".join(lines[s["start"]:s["end"]])
        rf = re.search(r"^\s*required-features\s*=\s*\[([^\]]*)\]", body, re.M)
        nm = re.search(r'^\s*name\s*=\s*"([^"]+)"', body, re.M)
        pm = re.search(r'^\s*path\s*=\s*"([^"]+)"', body, re.M)
        feats = re.findall(r'"([^"]*)"', rf.group(1)) if rf else []
        src = pm.group(1) if pm else (
            {"test": "tests/%s.rs", "bench": "benches/%s.rs", "example": "examples/%s.rs",
             "bin": "src/bin/%s.rs"}[s["name"]] % (nm.group(1) if nm else "?"))
        dead = any(x in false_f for x in feats) or src in deleted_rel
        if dead:
            top = comment_block_above(lines, s["hdr"])
            for ln in range(top, s["end"]):
                drop.add(ln)
            # blank lines that separated it
            acts.append("[[%s]] `%s` removed (%s)" % (
                s["name"], nm.group(1) if nm else src,
                "needs a feature that is off" if any(x in false_f for x in feats) else "its source is gone"))
            extra_delete.append(src)
        elif any(x in true_f for x in feats):
            for k, a, b in s["entries"]:
                if k == "required-features":
                    repl[a] = (b, strip_elements(lines[a:b + 1], lambda x: x in true_f))
    out = []
    i = 0
    n = len(lines)
    while i < n:
        if i in drop:
            i += 1
            continue
        if i in repl:
            b, new = repl[i]
            out.extend(new)
            i = b + 1
            continue
        out.append(lines[i])
        i += 1
    new = "\n".join(out)
    new = re.sub(r"\n{3,}", "\n\n", new)
    return new, text, acts, extra_delete


# ------------------------------------------------------------------- main


def parse_args(argv):
    ap = argparse.ArgumentParser(
        description="Take cargo features out of a Rust tree as if they were off (or on) for ever.")
    ap.add_argument("--false", dest="falsef", action="append", default=[], metavar="NAME",
                    help="a feature that is never enabled (repeatable)")
    ap.add_argument("--true", dest="truef", action="append", default=[], metavar="NAME",
                    help="a feature that is always enabled (repeatable)")
    ap.add_argument("--keep-gate", dest="keep_gate", action="append", default=[], metavar="FILE",
                    help="a Rust file (path from the root) whose inner #![cfg] names a cut feature "
                         "beside another: the file stays, its gate loses that feature, and the rest "
                         "of the file is cut as usual (repeatable)")
    ap.add_argument("--check", action="store_true", help="change nothing, say what would be done")
    ap.add_argument("--dirty", action="store_true", help="run on a tree with uncommitted changes")
    ap.add_argument("--no-fmt", action="store_true", help="do not run rustfmt on the changed files")
    ap.add_argument("--root", default=None, help="the tree (default: the git top level of the cwd)")
    return ap.parse_args(argv)


def top_level():
    r = subprocess.run(["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True)
    return r.stdout.strip() or os.getcwd()


def main(argv=None):
    a = parse_args(argv)
    if not a.falsef and not a.truef:
        print("nothing to do: give --false NAME or --true NAME", file=sys.stderr)
        return 2
    if set(a.falsef) & set(a.truef):
        print("a feature cannot be both --false and --true", file=sys.stderr)
        return 2
    root = a.root or top_level()
    if not a.check and not a.dirty and git_dirty(root):
        print("refusing: the tree has uncommitted changes (use --dirty to override)", file=sys.stderr)
        return 2
    fv = {f: False for f in a.falsef}
    fv.update({f: True for f in a.truef})
    plan = make_plan(root, fv, set(a.keep_gate))
    plan.cut = set(fv)
    new_cargo, old_cargo, cargo_acts, cargo_delete = cargo_plan(root, fv, set(plan.delete_files), plan)
    for rel in cargo_delete:
        if rel in plan.texts and rel not in plan.delete_files:
            plan.delete_files[rel] = "its [[table]] in Cargo.toml is removed"
            plan.lines_removed += plan.texts[rel].count("\n")
    report(plan, cargo_acts, a.check)
    if a.check:
        return 0
    changed = apply_plan(root, plan)
    if new_cargo != old_cargo:
        with open(os.path.join(root, "Cargo.toml"), "w", encoding="utf-8") as f:
            f.write(new_cargo)
    if not a.no_fmt and changed:
        fmt(root, changed)
    print("done: %d files changed, %d deleted%s" % (
        len(changed), len(plan.delete_files) + sum(0 for _ in plan.delete_dirs),
        ", Cargo.toml changed" if new_cargo != old_cargo else ""))
    return 0


def fmt(root, files):
    for i in range(0, len(files), 40):
        chunk = files[i:i + 40]
        r = subprocess.run(["rustfmt", "--edition", "2021"] + chunk, cwd=root,
                           capture_output=True, text=True)
        if r.returncode != 0:
            print("rustfmt: " + r.stderr.strip()[:2000], file=sys.stderr)


def deleted_with_other_features(plan):
    """files deleted by their own inner #![cfg] whose gate names a feature that
    is not being cut (`all(sqlite, postgres)`: the sqlite half is lost too)"""
    out = {}
    cut = set(getattr(plan, "cut", ()))
    for rel, why in plan.delete_files.items():
        if not why.startswith("inner #![cfg]"):
            continue
        named = set(re.findall(r'feature\s*=\s*"([^"]+)"', why))
        other = named - cut
        if other:
            out[rel] = other
    return out


def report(plan, cargo_acts, check):
    print("== cut_feature %s" % ("--check (nothing is changed)" if check else "run"))
    print("Rust files with something to do: %d" % len(plan.edits))
    by_outcome = collections.Counter()
    for (form, outcome), n in plan.forms.items():
        by_outcome[outcome] += n
    print("edits by outcome:")
    for k, v in sorted(by_outcome.items(), key=lambda kv: -kv[1]):
        print("  %6d  %s" % (v, k))
    print("things removed, by kind:")
    for k, v in sorted(plan.kinds.items(), key=lambda kv: -kv[1]):
        print("  %6d  %s" % (v, k))
    print("gates by form (count, outcome, expression):")
    for (form, outcome), n in sorted(plan.forms.items(), key=lambda kv: -kv[1]):
        print("  %6d  %-18s %s" % (n, outcome, form))
    print("files deleted: %d (lines in them: %d)" % (len(plan.delete_files), plan.lines_removed))
    for rel, why in sorted(plan.delete_files.items()):
        print("  - %s   [%s]" % (rel, why))
    for rel, other in sorted(deleted_with_other_features(plan).items()):
        print("WARNING: %s is deleted although its gate names %s beside the feature "
              "being cut: its other half goes with it (use --keep-gate %s to keep it)"
              % (rel, ", ".join(sorted(other)), rel))
    for d in plan.delete_dirs:
        print("  - folder %s/" % d)
    print("Cargo.toml:")
    for c in cargo_acts:
        print("  - " + c)
    for w in plan.warnings:
        print("WARNING: " + w)


if __name__ == "__main__":
    sys.exit(main())
