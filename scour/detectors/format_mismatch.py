"""format/log arg-count mismatch detector (Go / Java / Python).

Count the placeholders in a format/log *string literal* and compare with the
number of arguments actually passed. A mismatch (too many or too few) is a
classic correctness bug (PMD InvalidLogMessageFormat; Go `go vet` printf; a
`String.format` with the wrong number of `%s`).

Supported call shapes (literal format string only -- anything built by
concatenation or a variable is skipped, for precision):

  Go    : fmt.Sprintf / fmt.Printf / fmt.Errorf / fmt.Fprintf  with `%` verbs
  Java  : String.format(...) with `%` verbs;  logger.X("... {} ...", args)
  Python: "...".format(args)  with `{}` placeholders

Placeholder counting is exact (positional reuse, width/precision-from-arg,
escapes and no-arg verbs are all handled) so that the already-correct call
shapes below never produce a finding:

  - Java positional reuse `%1$s %2$s %1$s` (MAX index = 2, not 3), `%<` reuse
  - Go explicit operand index `%[2]d`, width/precision `%*d` / `%.*f`
  - escapes / no-arg verbs: `%%` (literal), Java `%n` (newline), date/time `%tY`
  - SLF4J: a single trailing Throwable beyond the `{}` count is legal

Deliberately skipped (no finding) to stay high-precision:
  - varargs spread: Go `args...`, Python `*args` / `**kwargs`  -> count unknown
  - numbered/named brace placeholders (`{0}`, `{x}`)           -> mapping differs
  - a format string built by concatenation or held in a variable
  - call sites that live inside a comment
"""

from __future__ import annotations

import re

RULE = "bugminer:format-arg-mismatch"


def _finding(src, file, start, fmt, nplace, nargs, kind):
    """Build a scour-shaped finding dict (same shape as the native parsers)."""
    line = src.count("\n", 0, start) + 1
    extra = "too many args" if nargs > nplace else "too few args"
    return {
        "file": file,
        "line": line,
        "rule": RULE,
        "category": "correctness",
        "severity": 7,  # bugminer "medium"
        "message": (
            f'{kind}: "{fmt[:60]}" has {nplace} placeholder(s), '
            f"{nargs} value arg(s) ({extra}) -- this throws / logs wrong "
            f"output; align the placeholders and arguments."
        ),
    }


# ---- comment stripping -----------------------------------------------------
#
# The scanner works on raw source text, so a format call sitting inside a
# comment (commented-out code, an example in a doc comment) would otherwise be
# matched and mis-flagged. We blank out comment bytes *in place* -- replacing
# each with a space while preserving newlines -- so that line/offset math for
# findings is unchanged, and so that `//` or `#` inside a string literal (e.g.
# a URL `"http://%s"`) is never mistaken for a comment.

def _blank(s: str) -> str:
    """Replace every non-newline char of `s` with a space (preserve length)."""
    return "".join("\n" if c == "\n" else " " for c in s)


def _strip_comments_cstyle(src: str) -> str:
    """Blank `//` line and `/* */` block comments in Go/Java source."""
    out = []
    i, n = 0, len(src)
    quote = None  # active ' " or `
    while i < n:
        c = src[i]
        if quote:
            out.append(c)
            if c == "\\" and quote != "`":
                # keep the escaped char verbatim (can't end the string)
                if i + 1 < n:
                    out.append(src[i + 1])
                    i += 2
                    continue
            elif c == quote:
                quote = None
            i += 1
            continue
        if c in "\"'`":
            quote = c
            out.append(c)
            i += 1
            continue
        if c == "/" and i + 1 < n and src[i + 1] == "/":
            j = src.find("\n", i)
            j = n if j == -1 else j
            out.append(_blank(src[i:j]))
            i = j
            continue
        if c == "/" and i + 1 < n and src[i + 1] == "*":
            j = src.find("*/", i + 2)
            j = n if j == -1 else j + 2
            out.append(_blank(src[i:j]))
            i = j
            continue
        out.append(c)
        i += 1
    return "".join(out)


_PY_TRIPLE = ('"""', "'''")


def _strip_comments_py(src: str) -> str:
    """Blank `#` line comments in Python source (string/triple-string aware)."""
    out = []
    i, n = 0, len(src)
    quote = None   # active single-char quote ' or "
    triple = None  # active triple-quote delimiter
    while i < n:
        if triple:
            if src.startswith(triple, i):
                out.append(triple)
                i += 3
                triple = None
            else:
                out.append(src[i])
                i += 1
            continue
        if quote:
            c = src[i]
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(src[i + 1])
                i += 2
                continue
            if c == quote:
                quote = None
            i += 1
            continue
        if src.startswith(_PY_TRIPLE[0], i) or src.startswith(_PY_TRIPLE[1], i):
            triple = src[i:i + 3]
            out.append(triple)
            i += 3
            continue
        c = src[i]
        if c in "\"'":
            quote = c
            out.append(c)
            i += 1
            continue
        if c == "#":
            j = src.find("\n", i)
            j = n if j == -1 else j
            out.append(_blank(src[i:j]))
            i = j
            continue
        out.append(c)
        i += 1
    return "".join(out)


# ---- argument-list parsing -------------------------------------------------

def _split_args(src: str, open_idx: int):
    """Given src[open_idx] == '(', return (arg_strings, close_idx) or (None,-1).

    Splits on top-level commas, respecting (), [], {}, and string literals.
    """
    assert src[open_idx] == "("
    depth = 0
    i = open_idx
    n = len(src)
    args = []
    cur = []
    in_str = None
    escaped = False
    while i < n:
        c = src[i]
        if in_str:
            cur.append(c)
            if escaped:
                escaped = False
            elif c == "\\":
                escaped = True
            elif c == in_str:
                in_str = None
            i += 1
            continue
        if c in "\"'`":
            in_str = c
            cur.append(c)
        elif c in "([{":
            depth += 1
            if depth > 1:
                cur.append(c)
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                arg = "".join(cur).strip()
                if arg:
                    args.append(arg)
                return args, i
            cur.append(c)
        elif c == "," and depth == 1:
            args.append("".join(cur).strip())
            cur = []
        else:
            cur.append(c)
        i += 1
    return None, -1


_STR_LIT_RE = re.compile(r'^(?:"((?:[^"\\]|\\.)*)"|`([^`]*)`)$')


def _as_string_literal(arg: str):
    """If `arg` is a single string literal, return its (raw) contents."""
    m = _STR_LIT_RE.match(arg.strip())
    if not m:
        return None
    return m.group(1) if m.group(1) is not None else m.group(2)


# ---- placeholder counting --------------------------------------------------

_BRACE_RE = re.compile(r"\{\}")

_JAVA_FLAGS = set("-#+ 0,(")


def _count_java_printf(fmt: str):
    """Number of value args a Java format string needs (max referenced index)."""
    n = len(fmt)
    i = 0
    ordinary = 0
    max_index = 0
    while i < n:
        if fmt[i] != "%":
            i += 1
            continue
        i += 1
        if i >= n:
            break
        if fmt[i] in "%n":           # '%%' literal and '%n' newline: no arg
            i += 1
            continue
        reuse = False
        explicit = None
        if fmt[i] == "<":
            reuse = True
            i += 1
        else:
            j = i
            while j < n and fmt[j].isdigit():
                j += 1
            if j > i and j < n and fmt[j] == "$":
                explicit = int(fmt[i:j])
                i = j + 1
        while i < n and fmt[i] in _JAVA_FLAGS:
            i += 1
        while i < n and fmt[i].isdigit():
            i += 1
        if i < n and fmt[i] == ".":
            i += 1
            while i < n and fmt[i].isdigit():
                i += 1
        if i >= n:
            break
        conv = fmt[i]
        i += 1
        if conv in "tT" and i < n:    # date/time: one trailing letter
            i += 1
        if reuse:
            continue
        if explicit is not None:
            max_index = max(max_index, explicit)
        else:
            ordinary += 1
            max_index = max(max_index, ordinary)
    return max_index


def _count_go_printf(fmt: str):
    """Number of value args a Go format string needs (highest operand index)."""
    n = len(fmt)
    i = 0
    next_arg = 1
    max_arg = 0

    def consume():
        nonlocal next_arg, max_arg
        max_arg = max(max_arg, next_arg)
        next_arg += 1

    def try_index():
        nonlocal i, next_arg
        if i < n and fmt[i] == "[":
            k = i + 1
            while k < n and fmt[k].isdigit():
                k += 1
            if k > i + 1 and k < n and fmt[k] == "]":
                next_arg = int(fmt[i + 1:k])
                i = k + 1
                return True
        return False

    while i < n:
        if fmt[i] != "%":
            i += 1
            continue
        i += 1
        if i >= n:
            break
        if fmt[i] == "%":
            i += 1
            continue
        while i < n and fmt[i] in "-+# 0":
            i += 1
        try_index()
        if i < n and fmt[i] == "*":
            consume()
            i += 1
        else:
            while i < n and fmt[i].isdigit():
                i += 1
        if i < n and fmt[i] == ".":
            i += 1
            try_index()
            if i < n and fmt[i] == "*":
                consume()
                i += 1
            else:
                while i < n and fmt[i].isdigit():
                    i += 1
        try_index()
        if i >= n:
            break
        i += 1
        consume()
    return max_arg


def _count_braces(fmt: str, escape_doubles: bool = False):
    """Count `{}` placeholders; None if numbered/named (arg mapping differs).

    When ``escape_doubles`` is set (Python ``str.format``), ``{{`` and ``}}``
    are literal braces, not placeholders, so they are removed before counting.
    SLF4J has no such escaping, so it leaves them in place.
    """
    if escape_doubles:
        fmt = fmt.replace("{{", "").replace("}}", "")
    if re.search(r"\{\s*\d+\s*\}|\{\s*[A-Za-z_]\w*\s*\}", fmt):
        return None
    return len(_BRACE_RE.findall(fmt))


def _args_countable(args: list) -> bool:
    """False if any arg is a Go varargs spread (`xs...`) -- real count unknown."""
    return not any(a.endswith("...") for a in args)


def _has_py_splat(args: list) -> bool:
    """True if any arg is a Python splat (`*args` / `**kwargs`) -- count unknown."""
    return any(a.startswith("*") for a in args)


# ---- call site discovery ---------------------------------------------------

_GO_CALL_RE = re.compile(r"\bfmt\.(Sprintf|Printf|Errorf|Fprintf)\s*\(")
_JAVA_FMT_RE = re.compile(r"\bString\.format\s*\(")
_JAVA_LOG_RE = re.compile(
    r"\b(?:log|logger|LOG|LOGGER)\s*\.\s*(?:trace|debug|info|warn|error)\s*\(")
_PY_FMT_RE = re.compile(
    r'''(?P<lit>"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')\s*\.\s*format\s*\(''')


def scan(src: str, file: str):
    """Scan one source string. Returns a list of scour finding dicts."""
    findings = []
    ext = file.rsplit(".", 1)[-1].lower()

    if ext == "go":
        src = _strip_comments_cstyle(src)
        for m in _GO_CALL_RE.finditer(src):
            verb = m.group(1)
            args, _ = _split_args(src, m.end() - 1)
            if not args:
                continue
            fmt_pos = 1 if verb == "Fprintf" else 0
            if len(args) <= fmt_pos:
                continue
            fmt = _as_string_literal(args[fmt_pos])
            if fmt is None:
                continue
            value_args = args[fmt_pos + 1:]
            if not _args_countable(value_args):
                continue
            nplace = _count_go_printf(fmt)
            if nplace != len(value_args):
                findings.append(_finding(src, file, m.start(), fmt,
                                         nplace, len(value_args), f"fmt.{verb}"))

    elif ext == "java":
        src = _strip_comments_cstyle(src)
        for m in _JAVA_FMT_RE.finditer(src):
            args, _ = _split_args(src, m.end() - 1)
            if not args:
                continue
            fmt = _as_string_literal(args[0])
            if fmt is None:
                continue
            value_args = args[1:]
            if not _args_countable(value_args):
                continue
            nplace = _count_java_printf(fmt)
            if nplace != len(value_args):
                findings.append(_finding(src, file, m.start(), fmt,
                                         nplace, len(value_args), "String.format"))
        for m in _JAVA_LOG_RE.finditer(src):
            args, _ = _split_args(src, m.end() - 1)
            if not args:
                continue
            fmt = _as_string_literal(args[0])
            if fmt is None:
                continue
            value_args = args[1:]
            if not _args_countable(value_args):
                continue
            nplace = _count_braces(fmt)
            if nplace is None:
                continue
            nargs = len(value_args)
            # SLF4J: the last arg may be a Throwable with no `{}`, so
            # `nargs == nplace + 1` is always legal. Flag only a genuine
            # mismatch: too few (nargs < nplace) or more than one trailing extra.
            if nargs < nplace or nargs > nplace + 1:
                findings.append(_finding(src, file, m.start(), fmt,
                                         nplace, nargs, "logger"))

    elif ext == "py":
        src = _strip_comments_py(src)
        for m in _PY_FMT_RE.finditer(src):
            s = _as_string_literal(m.group("lit"))
            args, _ = _split_args(src, m.end() - 1)
            if s is None or args is None:
                continue
            if not _args_countable(args) or _has_py_splat(args):
                continue
            nplace = _count_braces(s, escape_doubles=True)
            if nplace is None:
                continue
            if nplace != len(args):
                findings.append(_finding(src, file, m.start(), s,
                                         nplace, len(args), "str.format"))
    return findings
