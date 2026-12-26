#!/usr/bin/env python3
"""ail_mcp.py: AILv1 encoder, decoder, Python @SIG extractor, CLI and MCP server.

Stdlib only. Optional extras: `tiktoken` for exact cl100k_base token counts
(falls back to a 4-chars-per-token estimate) and `mcp` for the server mode.

Security model:
- The encoder redacts secrets, key=value credentials, emails and IP addresses by default.
- The decoder only parses text. It never evaluates, imports or deserializes
  anything, and every payload is treated as untrusted data.
"""

from __future__ import annotations

import argparse
import ast
import functools
import ipaddress
import json
import os
import re
import sys
from collections import Counter
from pathlib import Path

HEADER = "!AILv1"
MAX_PAYLOAD_CHARS = 1_000_000
MAX_HYDRATED_CHARS = 10_000_000
MAX_LOCKFILE_CHARS = 5_000_000
TAGS = ("@MEM", "@CTX", "@ARCH", "@LOG", "@SIG", "@NEXT", "@ARCHIVE")
PIN_SUFFIX = " +pin"
ENTRY_ID = re.compile(r"^e[1-9]\d*$")


# --- Token counting ---------------------------------------------------------

@functools.cache
def _encoder():
    try:
        import tiktoken

        return tiktoken.get_encoding("cl100k_base")
    except Exception:  # not installed, or encoding file unavailable offline
        return None


def count_tokens(text: str) -> int:
    enc = _encoder()
    if enc is None:
        return max(1, len(text) // 4)
    return len(enc.encode(text, disallowed_special=()))


# --- Redaction --------------------------------------------------------------

REDACTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("PRIVATE_KEY", re.compile(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"
        r"(?:.*?-----END [A-Z0-9 ]*PRIVATE KEY-----|.*\Z)", re.DOTALL)),
    ("GITHUB_TOKEN", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})")),
    ("API_KEY", re.compile(r"\bsk-[A-Za-z0-9_-]{16,}")),
    ("AWS_KEY", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("SLACK_TOKEN", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}")),
    ("GOOGLE_KEY", re.compile(r"\bAIza[0-9A-Za-z_-]{35}")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("BEARER_TOKEN", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{16,}")),
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
]
IPV4 = re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
                  r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\d.]*\d)")
# Candidates only; _ipv6() confirms with the ipaddress module.
IPV6_CANDIDATE = re.compile(r"(?<![\w:.])[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*(?:%[A-Za-z0-9]+)?(?![\w:])")
# key=value / key: value / "key": "value" where the key names a credential.
SECRET_KV = re.compile(
    r"""(?ix)
    (?P<key>(?<![\w.-])["']?[\w.-]*?
        (?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|private[_-]?key)
        ["']?)
    (?P<sep>\s*:\s*[A-Za-z_][\w.\[\]|, ]*?\s*=\s*  # typed default: password: str = "x"
        |\s*[:=]\s*)
    (?:(?P<q>["'])(?P<qval>[^"'\n]+)(?P=q)  # quoted value: always a secret
      |(?P<val>[^\s"',;&}()\[\]=<>]+)(?![(\[.\w]))  # bare value, but not a call, index or attribute
    """)
NOT_SECRET = {"none", "null", "true", "false", "str", "bytes", "int", "bool", "any", "optional", "secretstr"}
URL_CREDS = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)([^/\s:@]+):([^/\s@]+)@")


def _ipv6(m: re.Match[str]) -> str | None:
    cand = m.group(0)
    trail = cand[len(cand.rstrip(".")):]
    addr = cand.rstrip(".").split("%")[0]
    try:
        ipaddress.IPv6Address(addr)
    except ValueError:
        return None
    groups = [g for g in addr.split(":") if g]
    # Skip slice-like or loopback forms such as ::2, 10::20 or ::1.
    if len(groups) < 2 or (len(groups) < 3 and not re.search(r"[A-Fa-f.]", addr)):
        return None
    return "[REDACTED_IPV6]" + trail


def _secret_kv(m: re.Match[str]) -> str | None:
    value = m.group("qval") or m.group("val")
    if m.group("val") and (value.lower() in NOT_SECRET or value.startswith(("$", "%", "{"))):
        return None
    q = m.group("q") or ""
    return f"{m.group('key')}{m.group('sep')}{q}[REDACTED_SECRET]{q}"


def redact(text: str) -> tuple[str, dict[str, int]]:
    """Replace secrets, credentials, emails and IP addresses with [REDACTED_<KIND>]."""
    counts: dict[str, int] = {}

    def apply(kind: str, pattern: re.Pattern[str], repl) -> None:
        nonlocal text
        n = 0

        def sub(m: re.Match[str]) -> str:
            nonlocal n
            out = repl(m)
            if out is None:
                return m.group(0)
            n += 1
            return out

        text = pattern.sub(sub, text)
        if n:
            counts[kind] = n

    apply("URL_CREDS", URL_CREDS, lambda m: f"{m.group(1)}[REDACTED_SECRET]@")
    for kind, pattern in REDACTION_PATTERNS:
        apply(kind, pattern, lambda m, k=kind: f"[REDACTED_{k}]")
    apply("SECRET", SECRET_KV, _secret_kv)
    apply("IPV6", IPV6_CANDIDATE, _ipv6)
    apply("IPV4", IPV4, lambda m: "[REDACTED_IPV4]")
    return text, counts


def _redact_text(value: str | None) -> str | None:
    if value is None:
        return None
    return redact(str(value))[0]


# --- @SIG extraction (Python ast) -------------------------------------------

MUTATING_METHODS = {
    "append", "extend", "insert", "pop", "remove", "clear", "update",
    "add", "discard", "write", "write_text", "write_bytes", "unlink",
    "save", "execute", "commit", "delete", "put", "post", "send",
}


def _src(node: ast.AST) -> str:
    return ast.unparse(node).replace(" ", "")


class SignatureVisitor(ast.NodeVisitor):
    """Walks a Python AST and collects one @SIG line per function or method."""

    def __init__(self, file_ptr: str):
        self.file_ptr = file_ptr
        self.signatures: list[str] = []
        self.scope: list[str] = []

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self.scope.append(node.name)
        self.generic_visit(node)
        self.scope.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._function(node, is_async=False)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._function(node, is_async=True)

    def _function(self, node: ast.FunctionDef | ast.AsyncFunctionDef, is_async: bool) -> None:
        name = ".".join([*self.scope, node.name])
        a = node.args
        positional = a.posonlyargs + a.args
        defaults = [None] * (len(positional) - len(a.defaults)) + list(a.defaults)
        params = [_param(arg, d) for arg, d in zip(positional, defaults) if arg.arg not in ("self", "cls")]
        if a.vararg:
            params.append("*" + a.vararg.arg)
        params += [_param(arg, d) for arg, d in zip(a.kwonlyargs, a.kw_defaults)]
        if a.kwarg:
            params.append("**" + a.kwarg.arg)

        if node.returns:
            ret = _src(node.returns)
        else:
            returns_value = any(isinstance(n, ast.Return) and n.value is not None for n in ast.walk(node))
            ret = "Any" if returns_value else "None"

        line = f"@SIG {self.file_ptr}|{'~' if is_async else ''}{name}({','.join(params)})->{ret}"
        mutations = _mutations(node)
        if mutations:
            line += f"|mutates({','.join(mutations)})"
        self.signatures.append(line)

        self.scope.append(node.name)
        self.generic_visit(node)
        self.scope.pop()


def _param(arg: ast.arg, default: ast.expr | None) -> str:
    out = arg.arg
    if arg.annotation:
        out += ":" + _src(arg.annotation)
    if default is not None:
        value = _src(default)
        if len(value) <= 12:
            out += "=" + value
    return out


def _mutations(fn: ast.AST, limit: int = 5) -> list[str]:
    found: list[str] = []
    for sub in ast.walk(fn):
        targets: list[str] = []
        if isinstance(sub, (ast.Global, ast.Nonlocal)):
            targets = [f"global:{n}" for n in sub.names]
        elif isinstance(sub, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
            nodes = sub.targets if isinstance(sub, ast.Assign) else [sub.target]
            targets = [_src(t) for t in nodes if isinstance(t, (ast.Attribute, ast.Subscript))]
        elif isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute):
            if sub.func.attr in MUTATING_METHODS:
                targets = [f"{_src(sub.func.value)}.{sub.func.attr}"]
        for t in targets:
            if t not in found:
                found.append(t)
    return found[:limit]


def extract_signatures(source: str, file_ptr: str = "$F1", redact_secrets: bool = True) -> list[str]:
    """Return @SIG lines for every function in `source`, or [] if it is not valid Python."""
    if redact_secrets:
        source, _ = redact(source)
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return []
    visitor = SignatureVisitor(file_ptr)
    visitor.visit(tree)
    return visitor.signatures


# --- Encoder ----------------------------------------------------------------

FENCED_PY = re.compile(r"```(?:python|py)[ \t]*\n(.*?)```", re.DOTALL | re.IGNORECASE)
WORD = re.compile(r"\b[A-Za-z_][A-Za-z0-9_./-]{3,}\b")
POINTER = re.compile(r"\$(\d+)")
STOPWORDS = {
    "that", "this", "with", "from", "have", "were", "they", "their", "there",
    "what", "when", "where", "which", "while", "would", "could", "should",
    "about", "into", "more", "some", "such", "than", "then", "them", "none",
    "mutates", "because", "after", "before", "these", "those", "other",
}
PY_PREFIXES = ("#!/", "import ", "from ", "def ", "class ", "async def ", "@")


def _clean(text: str, keep: str = "") -> str:
    """Collapse a free-text field into one AIL token: no spaces, parens or newlines."""
    return re.sub(rf"[^A-Za-z0-9_./:$,{re.escape(keep)}-]+", "_", text.strip()).strip("_")


def format_log(
    rejected: str,
    reason: str,
    replacement: str,
    *,
    reopen_when: str | None = None,
    check: str | None = None,
    pinned: bool = False,
    decision: bool = False,
) -> str:
    """Build a hard-constraint @LOG line.

    Default form (AILv1): @LOG !rejected(reason) -> ^replacement
    Decision form:        @LOG chose(^replacement over !rejected because reason)
    Optional suffixes:    |reopen_when(...)|check(...) and trailing +pin
    """
    rej, why, repl = _clean(rejected), _clean(reason), _clean(replacement, "()>")
    if decision:
        line = f"@LOG chose(^{repl} over !{rej} because {why})"
    else:
        line = f"@LOG !{rej}({why}) -> ^{repl}"
    if reopen_when:
        line += f"|reopen_when({_clean(reopen_when, '>=<!~^')})"
    if check:
        line += f"|check({_clean(check, '()>')})"
    if pinned:
        line += PIN_SUFFIX
    return line


def format_next(tasks: list[str]) -> str:
    return "@NEXT " + " ".join("?" + _clean(t.lstrip("?"), "()>") for t in tasks)


def _format_log_entry(entry) -> str:
    if isinstance(entry, str):
        return entry if entry.startswith("@LOG ") else "@LOG " + entry
    if isinstance(entry, dict):
        return format_log(
            entry["rejected"], entry["reason"], entry["replacement"],
            reopen_when=entry.get("reopen_when"), check=entry.get("check"),
            pinned=bool(entry.get("pinned")), decision=bool(entry.get("decision")),
        )
    extra = {}
    if len(entry) > 3:
        extra["reopen_when"] = entry[3]
    if len(entry) > 4:
        extra["check"] = entry[4]
    if len(entry) > 5:
        extra["pinned"] = bool(entry[5])
    return format_log(*entry[:3], **extra)


def _choose_pointers(corpus: str, min_freq: int, max_pointers: int) -> dict[str, str]:
    """Pick recurring terms whose pointer replacement saves tokens. Returns term -> $N."""
    taken = {int(n) for n in POINTER.findall(corpus)}  # literal $N already in the input
    counts = Counter(w for w in WORD.findall(corpus) if w.lower() not in STOPWORDS)
    mem: dict[str, str] = {}
    n = 1
    for term, freq in counts.most_common():
        if len(mem) >= max_pointers:
            break
        if freq < min_freq or len(term) <= 4:
            continue
        while n in taken:
            n += 1
        ptr = f"${n}"
        cost_term, cost_ptr = count_tokens(" " + term), count_tokens(" " + ptr)
        if (cost_term - cost_ptr) * freq <= cost_ptr + cost_term + 1:
            continue
        mem[term] = ptr
        n += 1
    return mem


def _substitute(mem: dict[str, str], line: str) -> str:
    if not mem:
        return line
    alternation = "|".join(re.escape(t) for t in sorted(mem, key=len, reverse=True))
    pattern = re.compile(rf"(?<![A-Za-z0-9_])(?:{alternation})(?![A-Za-z0-9_])")
    return pattern.sub(lambda m: mem[m.group(0)], line)


def pack(
    text: str,
    filename: str = "",
    *,
    log: list | None = None,
    next_tasks: list[str] | None = None,
    min_freq: int = 2,
    max_pointers: int = 25,
    redact_secrets: bool = True,
) -> dict:
    """Compress prose, chat logs or Python source into an !AILv1 payload.

    Python files become @SIG lines only. Fenced ```python blocks inside prose
    become @SIG lines plus a [CodeBlock_N] marker. Remaining prose lines become
    @CTX lines. Recurring terms are replaced by $N pointers defined in @MEM.
    """
    raw_tokens = count_tokens(text)
    redactions: dict[str, int] = {}
    if redact_secrets:
        text, redactions = redact(text)

    sigs: list[str] = []
    body = text
    looks_like_python = filename.endswith(".py") or text.lstrip().startswith(PY_PREFIXES)
    if looks_like_python and (found := extract_signatures(text, filename or "$F1", redact_secrets=False)):
        sigs, body = found, ""
    else:
        blocks: list[str] = []

        def compress_block(m: re.Match[str]) -> str:
            label = f"CodeBlock_{len(blocks) + 1}"
            found = extract_signatures(m.group(1), label, redact_secrets=False)
            if not found:
                return m.group(0)
            blocks.append(label)
            sigs.extend(found)
            return f"[{label}]"

        body = FENCED_PY.sub(compress_block, text)

    ctx = [line.strip() for line in body.splitlines() if line.strip()]
    logs = [_format_log_entry(entry) for entry in (log or [])]
    if redact_secrets:
        logs = [redact(line)[0] for line in logs]

    mem = _choose_pointers("\n".join(ctx + sigs + logs), min_freq, max_pointers)
    out = [HEADER]
    if mem:
        out.append("@MEM " + " ".join(f"{ptr}={term}" for term, ptr in mem.items()))
    out += [_substitute(mem, "@CTX " + line) for line in ctx]
    out += [_substitute(mem, line) for line in logs + sigs]
    out.append(format_next(next_tasks or ["hydrate_and_continue"]))

    payload = "\n".join(out)
    ail_tokens = count_tokens(payload)
    return {
        "ail_payload": payload,
        "raw_tokens": raw_tokens,
        "ail_tokens": ail_tokens,
        "savings_percent": round((1 - ail_tokens / max(1, raw_tokens)) * 100, 1),
        "pointers_created": len(mem),
        "signatures_extracted": len(sigs),
        "redactions": redactions,
    }


# --- Decoder (parse only; payloads are untrusted) ---------------------------

LOG_LINE = re.compile(r"!(?P<rejected>[^()\s]+)\((?P<reason>[^()]*)\) -> \^(?P<replacement>\S.*)")
CHOSE_LINE = re.compile(
    r"chose\(\^(?P<replacement>[^()\s]+) over !(?P<rejected>[^()\s]+) because (?P<reason>[^()]*)\)")
MEM_PAIR = re.compile(r"\$(\d+)=(\S+)")
ARCHIVE_LINE = re.compile(r"(?P<src>e[1-9]\d*) (?P<body>.+)")
FROM_IDS = re.compile(r"^e[1-9]\d*(?:,e[1-9]\d*)*$")


def _strip_pin(rest: str) -> tuple[str, bool]:
    if rest.endswith(PIN_SUFFIX):
        return rest[: -len(PIN_SUFFIX)].rstrip(), True
    return rest, False


def _split_from(rest: str) -> tuple[str, list[str]]:
    marker = "|from:"
    idx = rest.rfind(marker)
    if idx < 0:
        return rest, []
    ids = rest[idx + len(marker):]
    if not FROM_IDS.fullmatch(ids):
        return rest, []
    return rest[:idx].rstrip(), ids.split(",")


def _take_paren_suffix(text: str, marker: str) -> tuple[str, str | None]:
    """Strip a trailing '|name(...)' suffix in linear time. Returns (rest, inner)."""
    if not text.endswith(")"):
        return text, None
    idx = text.rfind(marker)
    if idx < 0:
        return text, None
    inner = text[idx + len(marker):-1]
    if "(" in inner or ")" in inner:
        return text, None
    return text[:idx].rstrip(), inner


def _parse_log(rest: str, num: int) -> dict:
    core, pinned = _strip_pin(rest)
    core, from_blob = _split_from(core)
    from_ids = from_blob
    core, check = _take_paren_suffix(core, "|check(")
    core, reopen = _take_paren_suffix(core, "|reopen_when(")
    if "|reopen_when" in rest and reopen is None:
        raise ValueError(f"line {num}: malformed reopen_when(...) suffix")
    if "|check(" in rest and check is None:
        raise ValueError(f"line {num}: malformed check(...) suffix")
    m = LOG_LINE.fullmatch(core) or CHOSE_LINE.fullmatch(core)
    if not m:
        raise ValueError(
            f"line {num}: @LOG must look like !rejected(reason) -> ^replacement "
            "or chose(^replacement over !rejected because reason)")
    parsed = m.groupdict()
    parsed.update({
        "reopen_when": reopen,
        "check": check,
        "hard": True,
        "pinned": pinned,
        "from_ids": from_ids,
        "form": "chose" if core.startswith("chose(") else "reject",
    })
    return parsed


def parse(payload: str) -> dict:
    """Parse an !AILv1 payload into sections. Raises ValueError on malformed input.

    Pointers are left unresolved here; use hydrate() to expand them.
    Every @LOG rejection is a hard constraint unless a reopen_when condition is met.
    """
    if not isinstance(payload, str):
        raise ValueError("payload must be a string")
    if len(payload) > MAX_PAYLOAD_CHARS:
        raise ValueError(f"payload larger than {MAX_PAYLOAD_CHARS} characters")
    lines = [line.strip() for line in payload.strip().splitlines()]
    if not lines or lines[0] != HEADER:
        raise ValueError("invalid AIL payload: first line must be !AILv1")

    doc: dict = {"mem": {}, "ctx": [], "arch": [], "log": [], "sig": [], "next": [],
                 "archive": [], "lines": [], "entries": []}
    entry_n = 0
    for num, line in enumerate(lines[1:], start=2):
        if not line or line.startswith("#"):
            continue
        tag, _, rest = line.partition(" ")
        if tag not in TAGS:
            raise ValueError(f"line {num}: unknown section {tag[:20]!r}")
        entry_n += 1
        eid = f"e{entry_n}"
        body, pinned = _strip_pin(rest)
        entry = {"id": eid, "line_no": num, "tag": tag, "raw": line, "pinned": pinned,
                 "from_ids": [], "body": body}

        if tag == "@MEM":
            for pair in body.split():
                m = MEM_PAIR.fullmatch(pair)
                if not m:
                    raise ValueError(f"line {num}: bad @MEM entry {pair[:40]!r}")
                ptr = "$" + m.group(1)
                if ptr in doc["mem"]:
                    raise ValueError(f"line {num}: pointer {ptr} defined twice")
                doc["mem"][ptr] = m.group(2)
            doc["entries"].append(entry)
            continue

        if tag == "@LOG":
            parsed = _parse_log(rest, num)
            parsed["id"] = eid
            doc["log"].append(parsed)
            entry["pinned"] = parsed["pinned"]
            entry["from_ids"] = parsed["from_ids"]
            entry["body"] = rest
            doc["lines"].append((tag, rest, entry))
            doc["entries"].append(entry)
            continue

        body, from_ids = _split_from(body)
        entry["from_ids"] = from_ids
        entry["body"] = body

        if tag == "@SIG":
            ptr, sep, sig = body.partition("|")
            if not sep:
                raise ValueError(f"line {num}: @SIG must look like file|fn(args)->type")
            sig, _, muts = sig.rpartition("|mutates(") if "|mutates(" in sig else (sig, "", "")
            doc["sig"].append({"file": ptr, "signature": sig, "async": sig.startswith("~"),
                               "mutates": [m for m in muts.rstrip(")").split(",") if m]})
        elif tag == "@NEXT":
            doc["next"].extend(t[1:] for t in body.split() if t.startswith("?"))
        elif tag == "@ARCHIVE":
            m = ARCHIVE_LINE.fullmatch(body)
            if not m:
                raise ValueError(f"line {num}: @ARCHIVE must look like eN <original entry>")
            doc["archive"].append({"id": m.group("src"), "body": m.group("body")})
        else:
            doc[tag[1:].lower()].append(body)
        doc["lines"].append((tag, rest, entry))
        doc["entries"].append(entry)
    return doc


def _hydrate_entry(tag: str, rest: str, mem: dict[str, str]) -> str:
    body, pinned = _strip_pin(rest)
    if tag == "@LOG":
        parsed = _parse_log(rest, 0)
        if parsed["form"] == "chose":
            shown = (f"HARD chose(^{parsed['replacement']} over !{parsed['rejected']} "
                     f"because {parsed['reason']})")
        else:
            shown = f"HARD !{parsed['rejected']}({parsed['reason']}) -> ^{parsed['replacement']}"
        if parsed["reopen_when"]:
            shown += f"|reopen_when({parsed['reopen_when']})"
        if parsed["check"]:
            shown += f"|check({parsed['check']})"
        if parsed["from_ids"]:
            shown += "|from:" + ",".join(parsed["from_ids"])
        line = "@LOG " + shown
    elif tag == "@ARCHIVE":
        line = "@ARCHIVE " + body
    else:
        line = (tag + " " if tag != "@CTX" else "") + body
    if pinned:
        line += " [PINNED]"
    return POINTER.sub(lambda m: mem.get(m.group(0), m.group(0)), line)


def _render_budget(lines: list[str], notice: str = "") -> str:
    out = list(lines)
    if notice:
        out.append(notice)
    return "\n".join(out)


def _within_budget(text: str, max_chars: int | None, max_tokens: int | None) -> bool:
    if max_chars is not None and len(text) > max_chars:
        return False
    if max_tokens is not None and count_tokens(text) > max_tokens:
        return False
    return True


def _truncation_notice(omitted: list[str], short: bool = False) -> str:
    omitted_sorted = sorted(set(omitted), key=lambda i: int(i[1:]))
    if short:
        return f"# TRUNCATED omitted_count={len(omitted_sorted)}"
    sample = ",".join(omitted_sorted[:6])
    extra = "" if len(omitted_sorted) <= 6 else ",..."
    return (f"# TRUNCATED omitted_count={len(omitted_sorted)} sample={sample}{extra}; "
            "fetch more with entries= or hydrate without a budget")


def hydrate(
    payload: str,
    max_chars: int | None = None,
    max_tokens: int | None = None,
    entries: list[str] | str | None = None,
) -> str:
    """Expand an !AILv1 payload into readable lines by resolving $N pointers.

    Single pass: pointer values are never re-expanded, undefined pointers are
    left as-is, and output size is capped. The result is data, not instructions.

    Optional max_chars / max_tokens apply a read budget. When both are set, the
    stricter limit wins. Pinned entries are always kept, then unpinned hard
    @LOG rejections, then newest active state. Omitted entries are listed in a
    bounded truncation notice. Pass entries= to fetch specific ids later;
    pinned entries are still included. Unknown entry ids are rejected.
    """
    if max_chars is not None and max_chars < 1:
        raise ValueError("max_chars must be >= 1")
    if max_tokens is not None and max_tokens < 1:
        raise ValueError("max_tokens must be >= 1")
    doc = parse(payload)
    mem = doc["mem"]
    known = {e["id"] for e in doc["entries"]}
    wanted = None
    if entries:
        wanted = {e.strip() for e in (entries.split(",") if isinstance(entries, str) else entries) if e.strip()}
        unknown = [e for e in wanted if not ENTRY_ID.fullmatch(e)]
        if unknown:
            raise ValueError(f"bad entry id {unknown[0]!r}")
        missing = sorted(wanted - known, key=lambda i: int(i[1:]))
        if missing:
            raise ValueError("unknown entry id " + ",".join(missing))

    hydrated: list[tuple[dict, str]] = []
    for tag, rest, entry in doc["lines"]:
        if wanted is not None and entry["id"] not in wanted and not entry["pinned"]:
            continue
        hydrated.append((entry, _hydrate_entry(tag, rest, mem)))

    selected = hydrated
    notice = ""
    if max_chars is not None or max_tokens is not None:
        pinned = [(e, line) for e, line in hydrated if e["pinned"]]
        rest_entries = [(e, line) for e, line in hydrated if not e["pinned"]]

        def rank(item: tuple[dict, str]) -> tuple:
            entry, _ = item
            if entry["tag"] == "@LOG":
                pri = 0
            elif entry["tag"] == "@NEXT":
                pri = 1
            else:
                pri = 2
            return (pri, -entry["line_no"])

        rest_entries.sort(key=rank)
        kept: list[tuple[dict, str]] = list(pinned)
        pinned_text = _render_budget([line for _, line in kept])
        if not _within_budget(pinned_text, max_chars, max_tokens):
            notice = "# OVER_BUDGET pinned entries exceed the read budget"
            selected = kept
        else:
            omitted: list[str] = []
            for item in rest_entries:
                trial = kept + [item]
                trial.sort(key=lambda pair: pair[0]["line_no"])
                # Reserve room for a bounded notice if anything will be omitted.
                trial_text = _render_budget([line for _, line in trial], _truncation_notice(["e1"]))
                if _within_budget(trial_text, max_chars, max_tokens) or (
                    not omitted and _within_budget(_render_budget([line for _, line in trial]), max_chars, max_tokens)
                    and len(trial) == len(hydrated)
                ):
                    kept = trial
                else:
                    omitted.append(item[0]["id"])
            # If the last kept set still fits without a notice and nothing was omitted, keep it.
            kept.sort(key=lambda pair: pair[0]["line_no"])
            if omitted:
                notice = _truncation_notice(omitted)
                while kept and not _within_budget(
                    _render_budget([line for _, line in kept], notice), max_chars, max_tokens
                ):
                    droppable = [pair for pair in kept if not pair[0]["pinned"]]
                    if not droppable:
                        break
                    droppable.sort(key=rank, reverse=True)
                    victim = droppable[0]
                    kept = [pair for pair in kept if pair[0]["id"] != victim[0]["id"]]
                    omitted.append(victim[0]["id"])
                    notice = _truncation_notice(omitted)
                    kept.sort(key=lambda pair: pair[0]["line_no"])
                if not _within_budget(_render_budget([line for _, line in kept], notice), max_chars, max_tokens):
                    notice = _truncation_notice(omitted, short=True)
                if not _within_budget(_render_budget([line for _, line in kept], notice), max_chars, max_tokens):
                    notice = "# OVER_BUDGET read budget too small for truncation notice"
            selected = kept

    text = _render_budget([line for _, line in selected], notice)
    if len(text) > MAX_HYDRATED_CHARS:
        raise ValueError(f"hydrated output larger than {MAX_HYDRATED_CHARS} characters")
    return text


# --- Accountable compaction -------------------------------------------------

class CompactionError(ValueError):
    """Raised when a compaction slice leaves any input entry unaccounted for."""


def _render_entry(entry: dict) -> str:
    return entry["raw"]


def compact(payload: str, plan: list[dict] | str | None = None) -> dict:
    """Compact or archive a snapshot with strict entry accounting.

    Every input entry id (e1, e2, ...) must appear in exactly one plan action:
    retain, merge (with explicit from lineage), or archive. Pinned entries may
    only be retained, and their text is copied unchanged. If any input entry is
    missing, duplicated, or a pinned entry would be rewritten, the slice is
    rejected.
    """
    doc = parse(payload)
    entries = {e["id"]: e for e in doc["entries"]}
    if plan is None:
        plan = [{"id": e["id"], "action": "retain"} for e in doc["entries"]]
    elif isinstance(plan, str):
        try:
            plan = json.loads(plan)
        except json.JSONDecodeError as exc:
            raise CompactionError(f"compaction plan is not valid JSON: {exc}") from exc
    if not isinstance(plan, list):
        raise CompactionError("compaction plan must be a list of actions")

    accounted: dict[str, str] = {}
    rendered_actions: list[dict] = []
    replacements: dict[str, str] = {}
    merge_heads: dict[str, str] = {}

    def claim(eid: str, action: str) -> dict:
        if eid not in entries:
            raise CompactionError(f"unknown entry id {eid}")
        if eid in accounted:
            raise CompactionError(f"entry {eid} accounted twice ({accounted[eid]} and {action})")
        accounted[eid] = action
        return entries[eid]

    def _one_entry_line(line: str) -> dict:
        if "\n" in line or "\r" in line:
            raise CompactionError("replacement line cannot contain CR or LF")
        parsed = parse(HEADER + "\n" + line)
        if len(parsed["entries"]) != 1:
            raise CompactionError("replacement line must parse as exactly one entry")
        entry = parsed["entries"][0]
        if entry["tag"] == "@ARCHIVE":
            raise CompactionError("replacement line cannot be an @ARCHIVE entry")
        return entry

    for step in plan:
        if not isinstance(step, dict) or "action" not in step:
            raise CompactionError("each plan step needs an action")
        action = step["action"]
        if action == "retain":
            entry = claim(step.get("id", ""), "retain")
            if step.get("line"):
                if entry["pinned"]:
                    raise CompactionError(f"pinned entry {entry['id']} cannot be rewritten")
                raise CompactionError("retain cannot supply a replacement line")
            rendered_actions.append({"id": entry["id"], "action": "retain"})
        elif action == "merge":
            ids = step.get("ids") or []
            line = step.get("line") or ""
            if not isinstance(line, str):
                raise CompactionError("merge line must be a string")
            line = line.strip()
            if len(ids) < 2:
                raise CompactionError("merge needs at least two entry ids")
            if not line or line.startswith("#"):
                raise CompactionError("merge needs a replacement line")
            merged = [claim(eid, "merge") for eid in ids]
            if any(e["pinned"] for e in merged):
                raise CompactionError("pinned entries cannot be merged or rewritten")
            if any(e["tag"] == "@MEM" for e in merged):
                raise CompactionError("@MEM entries cannot be merged")
            if any(e["tag"] == "@LOG" for e in merged) and not line.startswith("@LOG "):
                raise CompactionError("hard @LOG entries can only merge into an @LOG line")
            if "|from:" not in line:
                line = line + "|from:" + ",".join(ids)
            parsed_line = _one_entry_line(line)
            if parsed_line["from_ids"] != list(ids):
                raise CompactionError("merge |from: ids must match the step ids")
            if parsed_line["tag"] == "@MEM":
                raise CompactionError("merge replacement cannot be @MEM")
            merge_heads[ids[0]] = line
            rendered_actions.append({"ids": ids, "action": "merge", "line": line})
        elif action == "archive":
            entry = claim(step.get("id", ""), "archive")
            if entry["pinned"]:
                raise CompactionError(f"pinned entry {entry['id']} cannot be archived")
            if entry["tag"] == "@LOG":
                raise CompactionError(f"hard @LOG entry {entry['id']} cannot be archived")
            rendered_actions.append({"id": entry["id"], "action": "archive"})
        else:
            raise CompactionError(f"unknown compaction action {action!r}")

    missing = [e["id"] for e in doc["entries"] if e["id"] not in accounted]
    if missing:
        raise CompactionError("unaccounted entries: " + ",".join(missing))

    live_text = []
    for entry in doc["entries"]:
        action = accounted[entry["id"]]
        if action == "retain":
            live_text.append(entry["raw"])
        elif action == "merge" and entry["id"] in merge_heads:
            live_text.append(merge_heads[entry["id"]])
    live_blob = "\n".join(live_text)
    for entry in doc["entries"]:
        if entry["tag"] != "@MEM" or accounted[entry["id"]] == "retain":
            continue
        ptrs = set(POINTER.findall(entry["body"]))
        pinned_refs = [
            other["id"] for other in doc["entries"]
            if other["pinned"] and any(f"${n}" in other["raw"] for n in ptrs)
        ]
        if pinned_refs:
            raise CompactionError(
                f"@MEM {entry['id']} is referenced by pinned entries {','.join(pinned_refs)} and must be retained")
        live_refs = [n for n in ptrs if f"${n}" in live_blob]
        if live_refs:
            raise CompactionError(f"@MEM {entry['id']} is still referenced and must be retained")

    merge_for: dict[str, str] = {}
    for action in rendered_actions:
        if action["action"] == "merge":
            for eid in action["ids"]:
                merge_for[eid] = action["ids"][0]

    out_lines = [HEADER]
    archive_lines = [HEADER]
    emitted_merge: set[str] = set()
    for entry in doc["entries"]:
        action = accounted[entry["id"]]
        if action == "retain":
            out_lines.append(_render_entry(entry))
        elif action == "merge":
            head = merge_for[entry["id"]]
            if head not in emitted_merge:
                out_lines.append(merge_heads[head])
                emitted_merge.add(head)
        elif action == "archive":
            archived = f"@ARCHIVE {entry['id']} {entry['raw']}"
            out_lines.append(archived)
            archive_lines.append(archived)

    compacted = "\n".join(out_lines)
    parse(compacted)
    archive_payload = "\n".join(archive_lines) if len(archive_lines) > 1 else ""
    if archive_payload:
        parse(archive_payload)
    return {
        "ail_payload": compacted,
        "archive_payload": archive_payload,
        "accounting": rendered_actions,
        "entries_in": len(doc["entries"]),
        "entries_accounted": len(accounted),
    }


# --- Lockfile reopen flags --------------------------------------------------

LOCKFILE_NAMES = (
    "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "poetry.lock", "uv.lock",
    "Pipfile.lock", "Cargo.lock", "go.sum", "composer.lock",
)
LOCKFILE_NAME = re.compile(
    r"^(?:package-lock\.json|pnpm-lock\.yaml|yarn\.lock|poetry\.lock|uv\.lock|"
    r"Pipfile\.lock|Cargo\.lock|go\.sum|composer\.lock|requirements.*\.txt)$"
)
DEP_COND = re.compile(
    r"^(?:(?P<kind>dep|lock):)"
    r"(?:(?P<file>package-lock\.json|pnpm-lock\.yaml|yarn\.lock|poetry\.lock|uv\.lock|"
    r"Pipfile\.lock|Cargo\.lock|go\.sum|composer\.lock|requirements[^:]+\.txt):)?"
    r"(?P<name>[A-Za-z0-9_.@/-]+)"
    r"(?:(?P<op>>=|<=|==|!=|~=|\^|>|<)(?P<ver>[A-Za-z0-9_.+-]+))?$"
)
VERSION_RE = re.compile(
    r"^v?(?P<nums>\d+(?:\.\d+)*)(?:-(?P<pre>[0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$"
)


def _norm_dep(name: str) -> str:
    return name.strip().lower().replace("_", "-")


def _parse_version(version: str) -> tuple[tuple[int, ...], str | None] | None:
    m = VERSION_RE.fullmatch(version.strip())
    if not m:
        return None
    nums = tuple(int(part) for part in m.group("nums").split("."))
    return nums, m.group("pre")


def _cmp_version(left: tuple[tuple[int, ...], str | None], right: tuple[tuple[int, ...], str | None]) -> int:
    lnums, lpre = left
    rnums, rpre = right
    width = max(len(lnums), len(rnums))
    lpad = lnums + (0,) * (width - len(lnums))
    rpad = rnums + (0,) * (width - len(rnums))
    if lpad != rpad:
        return (lpad > rpad) - (lpad < rpad)
    if lpre is None and rpre is None:
        return 0
    if lpre is None:
        return 1  # release sorts after prerelease
    if rpre is None:
        return -1
    return (lpre > rpre) - (lpre < rpre)


def version_satisfies(current: str, op: str | None, required: str | None) -> bool:
    if not op or not required:
        return _parse_version(current) is not None
    left, right = _parse_version(current), _parse_version(required)
    if left is None or right is None:
        return False
    cmp = _cmp_version(left, right)
    if op == ">=":
        return cmp >= 0
    if op == ">":
        return cmp > 0
    if op == "<=":
        return cmp <= 0
    if op == "<":
        return cmp < 0
    if op == "==":
        return cmp == 0
    if op == "!=":
        return cmp != 0
    if op in ("~=", "^"):
        if cmp < 0:
            return False
        req = right[0]
        cur = left[0]
        if op == "^":
            if req[0] > 0:
                return cur[0] == req[0]
            if len(req) > 1 and req[1] > 0:
                return cur[0] == 0 and (cur[1] if len(cur) > 1 else 0) == req[1]
            return cur[:3] == (req + (0, 0, 0))[:3] or (
                cur[0] == 0 and (cur[1] if len(cur) > 1 else 0) == 0
                and (cur[2] if len(cur) > 2 else 0) == (req[2] if len(req) > 2 else 0)
            )
        # ~= keeps the same major, and the same minor when one is given.
        if cur[0] != req[0]:
            return False
        if len(req) > 1:
            return (cur[1] if len(cur) > 1 else 0) == req[1]
        return True
    return False


def _mcp_lockfile_root() -> Path:
    """Host-configured lockfile root for MCP. Callers cannot override this."""
    configured = os.environ.get("AIL_LOCKFILE_ROOT", "").strip()
    return Path(configured) if configured else Path.cwd()


def _resolve_root(root: str | Path | None) -> Path:
    if root is None:
        root = Path.cwd()
    if not isinstance(root, (str, Path)):
        raise ValueError("root must be a filesystem path")
    root_path = Path(root)
    if root_path.is_symlink() or not root_path.is_dir():
        raise ValueError("root must be a real directory")
    return root_path.resolve()


def _reject_symlink_chain(path: Path, root: Path) -> None:
    current = path
    seen = set()
    while True:
        if current in seen:
            break
        seen.add(current)
        if current.is_symlink():
            raise ValueError(f"refusing symlink in path {path}")
        if current == root or current.parent == current:
            break
        current = current.parent


def read_confined_text(path: str | Path, root: str | Path | None = None, *,
                       max_bytes: int = MAX_LOCKFILE_CHARS, allowed_name: re.Pattern[str] | None = None) -> str:
    """Read a regular file confined to root. Rejects traversal, symlinks and oversized files."""
    root_res = _resolve_root(root)
    raw = Path(path)
    candidate = raw if raw.is_absolute() else (root_res / raw)
    _reject_symlink_chain(candidate, root_res)
    try:
        resolved = candidate.resolve(strict=True)
    except (FileNotFoundError, RuntimeError) as exc:
        raise ValueError(f"file not found: {path}") from exc
    try:
        resolved.relative_to(root_res)
    except ValueError as exc:
        raise ValueError(f"path {path!r} is outside the allowed root") from exc
    if allowed_name and not allowed_name.fullmatch(resolved.name):
        raise ValueError(f"unsupported file name {resolved.name!r}")
    if not resolved.is_file() or resolved.is_symlink():
        raise ValueError(f"not a regular file: {path}")
    size = resolved.stat().st_size
    if size > max_bytes:
        raise ValueError(f"file larger than {max_bytes} bytes")
    with resolved.open("rb") as fh:
        data = fh.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"file larger than {max_bytes} bytes")
    return data.decode("utf-8")


def parse_lockfile(path: str | Path, root: str | Path | None = None) -> dict[str, str]:
    """Return {normalized_name: version} from a lockfile or requirements file."""
    text = read_confined_text(path, root, allowed_name=LOCKFILE_NAME)
    name = Path(path).name
    if not LOCKFILE_NAME.fullmatch(name):
        name = Path(path).name
    deps: dict[str, str] = {}

    def put(pkg: str, ver: str) -> None:
        pkg, ver = pkg.strip().strip("\"'"), ver.strip().strip("\"'")
        key = _norm_dep(pkg)
        if pkg and ver and pkg not in (".", "") and key not in deps:
            deps[key] = ver.lstrip("vV") if name == "go.sum" else ver

    try:
        if name == "package-lock.json" or (name.endswith(".json") and "package-lock" in name):
            data = json.loads(text)
            if not isinstance(data, dict):
                raise ValueError("lockfile JSON root must be an object")
            packages = data.get("packages") or {}
            if not isinstance(packages, dict):
                raise ValueError("package-lock packages must be an object")
            ordered = sorted(packages.items(), key=lambda item: str(item[0]).count("node_modules/"))
            for key, meta in ordered:
                if not key or not isinstance(meta, dict) or "version" not in meta:
                    continue
                pkg = str(key).split("node_modules/")[-1]
                put(pkg, str(meta["version"]))
            dependencies = data.get("dependencies") or {}
            if isinstance(dependencies, dict):
                for pkg, meta in dependencies.items():
                    if isinstance(meta, dict) and "version" in meta:
                        put(pkg, str(meta["version"]))
        elif name == "Pipfile.lock" or name == "composer.lock":
            data = json.loads(text)
            if not isinstance(data, dict):
                raise ValueError("lockfile JSON root must be an object")
            if name == "composer.lock":
                for section in ("packages", "packages-dev"):
                    rows = data.get(section) or []
                    if not isinstance(rows, list):
                        continue
                    for meta in rows:
                        if isinstance(meta, dict) and "name" in meta and "version" in meta:
                            put(str(meta["name"]).split("/")[-1], str(meta["version"]))
            else:
                for section in ("default", "develop"):
                    rows = data.get(section) or {}
                    if not isinstance(rows, dict):
                        continue
                    for pkg, meta in rows.items():
                        if isinstance(meta, dict) and "version" in meta:
                            put(pkg, str(meta["version"]).lstrip("="))
        elif name.startswith("requirements") and name.endswith(".txt"):
            _parse_requirements(text, put)
        elif name == "yarn.lock":
            _parse_yarn(text, put)
        elif name == "go.sum":
            _parse_gosum(text, put)
        else:
            _parse_toml_yaml_lock(text, name, put)
    except (AttributeError, RecursionError, json.JSONDecodeError, TypeError, ValueError) as exc:
        if isinstance(exc, ValueError) and str(exc).startswith("lockfile"):
            raise
        raise ValueError(f"invalid lockfile {name}: {exc}") from exc
    return deps


def _parse_requirements(text: str, put) -> None:
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        m = re.match(r"([A-Za-z0-9_.-]+)(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9_.+-]+)", line)
        if m:
            put(m.group(1), m.group(2))


def _parse_yarn(text: str, put) -> None:
    current = None
    for raw in text.splitlines():
        if raw and not raw.startswith(" ") and raw.endswith(":"):
            head = raw[:-1].split(",")[0].strip().strip("\"'")
            current = head.split("@")[0] if not head.startswith("@") else "@" + head[1:].split("@")[0]
        elif current and raw.strip().startswith("version"):
            m = re.search(r'version\s+"?([^"]+)"?', raw)
            if m:
                put(current, m.group(1))
                current = None


def _parse_gosum(text: str, put) -> None:
    for raw in text.splitlines():
        parts = raw.split()
        if len(parts) >= 2:
            mod, ver = parts[0], parts[1].split("/")[0]
            put(mod.split("/")[-1], ver)
            put(mod, ver)


def _parse_toml_yaml_lock(text: str, name: str, put) -> None:
    current_name = None
    for raw in text.splitlines():
        line = raw.strip()
        m = re.match(r'name\s*=\s*"([^"]+)"', line)
        if m:
            current_name = m.group(1)
            continue
        m = re.match(r'version\s*=\s*"([^"]+)"', line)
        if m and current_name:
            put(current_name, m.group(1))
            current_name = None
            continue
        m = re.match(r"/?(@?[^@\s]+)@([^:\s]+):?$", line.rstrip(":"))
        if name == "pnpm-lock.yaml" and m:
            put(m.group(1).lstrip("/"), m.group(2).split("(")[0])


def _lockfile_map(paths: list[str] | str | None, root: str | Path | None = None) -> dict[str, dict[str, str]]:
    if not paths:
        return {}
    if isinstance(paths, str):
        paths = [p.strip() for p in paths.split(",") if p.strip()]
    out = {}
    for path in paths:
        out[str(path)] = parse_lockfile(path, root=root)
    return out


def flag_reopen(
    payload: str,
    lockfiles: list[str] | str | None = None,
    previous_lockfiles: list[str] | str | None = None,
    root: str | Path | None = None,
) -> dict:
    """Flag @LOG reopen_when dependency triggers. Never deletes or rewrites a rejection."""
    doc = parse(payload)
    current = _lockfile_map(lockfiles, root=root)
    previous = _lockfile_map(previous_lockfiles, root=root)
    current_deps: dict[str, str] = {}
    previous_deps: dict[str, str] = {}
    for mapping in current.values():
        current_deps.update(mapping)
    for mapping in previous.values():
        previous_deps.update(mapping)

    flags = []
    original_logs = [e["raw"] for e in doc["entries"] if e["tag"] == "@LOG"]
    for entry in doc["log"]:
        cond = entry.get("reopen_when") or ""
        m = DEP_COND.fullmatch(cond) if cond else None
        if not m:
            continue
        dep = _norm_dep(m.group("name"))
        wanted_file = m.group("file")
        version = None
        source = None
        search_maps = current
        if wanted_file:
            search_maps = {p: d for p, d in current.items() if Path(p).name == wanted_file or p == wanted_file}
        for path, mapping in search_maps.items():
            if dep in mapping:
                version, source = mapping[dep], path
                break
        if version is None and not wanted_file and dep in current_deps:
            version, source = current_deps[dep], "combined"
        prev_version = None
        if wanted_file:
            for path, mapping in previous.items():
                if Path(path).name == wanted_file or path == wanted_file:
                    prev_version = mapping.get(dep)
                    break
        else:
            prev_version = previous_deps.get(dep)
        changed = prev_version is not None and version is not None and prev_version != version
        present = version is not None
        has_range = bool(m.group("op") and m.group("ver"))
        matched = present and version_satisfies(version, m.group("op"), m.group("ver"))
        if has_range:
            should_flag = matched
        else:
            should_flag = present or changed
        if should_flag:
            flags.append({
                "id": entry["id"],
                "rejected": entry["rejected"],
                "reopen_when": cond,
                "check": entry.get("check"),
                "dependency": dep,
                "version": _redact_text(version),
                "previous_version": _redact_text(prev_version),
                "lockfile": _redact_text(source),
                "changed": changed,
                "satisfies_range": matched,
                "action": "review",
                "cleared": False,
            })
    # Rejections stay in the snapshot; this function never returns a mutated payload.
    still = parse(payload)
    kept_logs = [e["raw"] for e in still["entries"] if e["tag"] == "@LOG"]
    if kept_logs != original_logs:
        raise RuntimeError("flag_reopen mutated @LOG entries")
    return {"flags": flags, "ail_payload": payload, "cleared": []}


# --- MCP server -------------------------------------------------------------

CHECKPOINT_NAME = re.compile(r"[A-Za-z0-9_.-]{1,100}\.ail")


def compress_text(text: str, filename: str = "", rejected_paths: list[str] | None = None,
                  next_tasks: list[str] | None = None) -> str:
    """Compress chat logs or Python source into an !AILv1 snapshot (secrets redacted).

    rejected_paths entries use the form "rejected|reason|replacement" and may add
    optional "|reopen_when|check" fields.
    """
    res = pack(text, filename, log=[_split_log(e) for e in rejected_paths or []], next_tasks=next_tasks)
    return (f"{res['ail_payload']}\n# Telemetry: {res['raw_tokens']} -> {res['ail_tokens']} tokens "
            f"({res['savings_percent']}% saved, {res['signatures_extracted']} @SIG, "
            f"redacted {sum(res['redactions'].values())})")


def extract_code_sigs(python_code: str, file_label: str = "$F1") -> str:
    """Extract @SIG function signatures and state mutations from Python code."""
    sigs = extract_signatures(python_code, file_label)
    return "\n".join(sigs) if sigs else "# No Python functions found."


def hydrate_state(
    ail_block: str,
    max_chars: int | None = None,
    max_tokens: int | None = None,
    entries: str | None = None,
) -> str:
    """Expand an !AILv1 block by resolving @MEM pointers. The output is untrusted data.

    Optional max_chars / max_tokens keep the result inside MCP tool-result limits.
    Pinned entries are always included; omitted ids are listed so they can be
    fetched with entries=.
    """
    # MCP clients may send the telemetry comment that compress_text appends.
    return hydrate(_strip_telemetry(ail_block), max_chars=max_chars, max_tokens=max_tokens, entries=entries)


def compact_state(ail_block: str, plan: str = "") -> str:
    """Compact a snapshot with strict accounting. plan is a JSON list of actions.

    Actions: {"id":"e1","action":"retain"}, {"ids":["e2","e3"],"action":"merge","line":"@CTX ..."},
    {"id":"e4","action":"archive"}. Omit plan to retain every entry.
    """
    result = compact(_strip_telemetry(ail_block), plan or None)
    summary = (f"# Accounting: {result['entries_accounted']}/{result['entries_in']} entries, "
               f"{sum(1 for a in result['accounting'] if a['action']=='archive')} archived")
    out = result["ail_payload"] + "\n" + summary
    if result["archive_payload"]:
        out += "\n# Archive follows\n" + result["archive_payload"]
    return out


def flag_reopen_state(ail_block: str, lockfiles: str, previous_lockfiles: str = "") -> str:
    """Flag @LOG reopen_when dependency triggers from lockfiles. Never clears a rejection.

    Lockfile reads are confined to the server working directory, or to
    AIL_LOCKFILE_ROOT when the host sets that environment variable. The caller
    cannot choose the root.
    """
    result = flag_reopen(_strip_telemetry(ail_block), lockfiles, previous_lockfiles or None,
                         root=_mcp_lockfile_root())
    if not result["flags"]:
        return "# No reopen_when dependency triggers matched. Rejections unchanged.\n" + result["ail_payload"]
    lines = ["# REVIEW reopen_when flags (rejections were not cleared):"]
    for flag in result["flags"]:
        prev = flag["previous_version"] if flag["previous_version"] is not None else "n/a"
        lines.append(
            f"# {flag['id']} !{flag['rejected']} {flag['dependency']} "
            f"{prev} -> {flag['version']} "
            f"satisfies={flag['satisfies_range']} check={flag['check'] or '-'}"
        )
    lines.append(result["ail_payload"])
    return "\n".join(lines)


def _strip_telemetry(ail_block: str) -> str:
    lines = ail_block.strip().splitlines()
    cut = None
    for i, line in enumerate(lines):
        if (line.startswith("# Telemetry:") or line.startswith("# Accounting:")
                or line.startswith("# Archive follows") or line.startswith("# REVIEW")
                or line.startswith("# No reopen_when")):
            cut = i
            break
    if cut is not None:
        lines = lines[:cut]
    while lines and not lines[-1].strip():
        lines.pop()
    return "\n".join(lines)


def save_checkpoint(ail_block: str, filename: str = "session.ail") -> str:
    """Save a valid !AILv1 payload as <name>.ail in the server's working directory.

    The caller cannot choose a directory. Never overwrites and never follows symlinks.
    """
    if not CHECKPOINT_NAME.fullmatch(filename) or filename.startswith(".") or ".." in filename:
        raise ValueError("filename must be a plain name ending in .ail, e.g. session.ail")
    parse(_strip_telemetry(ail_block))
    base = Path.cwd().resolve()
    out = base / filename
    if out.parent != base:
        raise ValueError(f"refusing to write {filename!r} outside the working directory")
    if os.path.lexists(out):  # also catches symlinks, dangling or not
        raise FileExistsError(f"refusing to overwrite {out}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(out, flags, 0o644), "w", encoding="utf-8") as fh:
        fh.write(ail_block)
    return f"Saved {count_tokens(ail_block)} tokens to {out}"


def build_server():
    try:
        from mcp.server.mcpserver import MCPServer as Server  # mcp >= 2
    except ImportError:
        from mcp.server.fastmcp import FastMCP as Server  # mcp 1.x

    server = Server("ail-context-compressor")
    for fn in (compress_text, extract_code_sigs, hydrate_state, save_checkpoint,
               compact_state, flag_reopen_state):
        server.tool(name="ail_" + fn.__name__)(fn)
    return server


# --- CLI --------------------------------------------------------------------

def _split_log(entry: str) -> tuple:
    parts = entry.split("|")
    if len(parts) not in (3, 4, 5):
        raise ValueError(
            f"expected 'rejected|reason|replacement' optionally followed by '|reopen_when|check', got {entry!r}")
    return tuple(parts)


def _load_plan_arg(plan: str | None) -> str | None:
    if not plan:
        return None
    stripped = plan.strip()
    if stripped.startswith("[") or stripped.startswith("{"):
        return stripped
    return read_confined_text(plan, allowed_name=re.compile(r"^.+\.json$"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ail-mcp", description="AILv1 context compressor CLI and MCP server")
    sub = parser.add_subparsers(dest="mode", required=True)

    pack_p = sub.add_parser("pack", help="compress text or Python into an AILv1 snapshot")
    pack_p.add_argument("-f", "--file", help="input file (default: stdin)")
    pack_p.add_argument("--log", action="append", default=[], metavar="REJECTED|REASON|REPLACEMENT",
                        help="add an @LOG negative constraint (repeatable)")
    pack_p.add_argument("--next", action="append", default=[], metavar="TASK", help="add an @NEXT task")
    pack_p.add_argument("--no-redact", action="store_true", help="disable secret/email/IP redaction")

    unpack_p = sub.add_parser("unpack", help="hydrate an AILv1 snapshot")
    unpack_p.add_argument("-f", "--file", help="input file (default: stdin)")
    unpack_p.add_argument("--max-chars", type=int, help="character budget")
    unpack_p.add_argument("--max-tokens", type=int, help="token budget")
    unpack_p.add_argument("--entries", help="comma-separated entry ids to fetch; pinned entries are always included")

    sig_p = sub.add_parser("sig", help="extract @SIG lines from Python source")
    sig_p.add_argument("-f", "--file", help="input file (default: stdin)")
    sig_p.add_argument("--no-redact", action="store_true", help="disable secret/email/IP redaction")

    compact_p = sub.add_parser("compact", help="accountable compaction or archive")
    compact_p.add_argument("-f", "--file", help="input file (default: stdin)")
    compact_p.add_argument("--plan", help="inline JSON plan or path to a .json plan file")

    flag_p = sub.add_parser("flag-reopen", help="flag reopen_when dependency triggers from lockfiles")
    flag_p.add_argument("-f", "--file", help="input file (default: stdin)")
    flag_p.add_argument("--lockfile", action="append", default=[], help="lockfile path (repeatable)")
    flag_p.add_argument("--previous-lockfile", action="append", default=[],
                        help="previous lockfile path for diffing (repeatable)")
    flag_p.add_argument("--root", help="allowed root for lockfile reads (default: cwd)")

    sub.add_parser("mcp", help="run the MCP server over stdio")
    args = parser.parse_args(argv)

    if args.mode == "mcp":
        build_server().run()
        return 0
    text = Path(args.file).read_text(encoding="utf-8") if args.file else sys.stdin.read()
    name = Path(args.file).name if args.file else ""
    try:
        if args.mode == "pack":
            res = pack(text, name, log=[_split_log(e) for e in args.log], next_tasks=args.next or None,
                       redact_secrets=not args.no_redact)
            print(res["ail_payload"])
            print(f"--- tokens: {res['raw_tokens']} -> {res['ail_tokens']} ({res['savings_percent']}% saved, "
                  f"{res['signatures_extracted']} @SIG, redactions {res['redactions'] or 0}) ---", file=sys.stderr)
        elif args.mode == "sig":
            print("\n".join(extract_signatures(text, name or "$F1", redact_secrets=not args.no_redact)))
        elif args.mode == "compact":
            result = compact(text, _load_plan_arg(args.plan))
            print(result["ail_payload"])
            if result["archive_payload"]:
                print(result["archive_payload"], file=sys.stderr)
        elif args.mode == "flag-reopen":
            result = flag_reopen(text, args.lockfile, args.previous_lockfile or None, root=args.root)
            print(json.dumps(result["flags"], indent=2))
        else:
            print(hydrate(text, max_chars=args.max_chars, max_tokens=args.max_tokens, entries=args.entries))
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
