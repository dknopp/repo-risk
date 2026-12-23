"""Strict UTF-8 and JSON decoding, and flags for characters that can hide what text says."""

from __future__ import annotations

import functools
import json
import re
import sys
import unicodedata
from typing import Any

from repo_risk.resources.constants import ERROR_TEXT_LIMIT, MAX_FLAGS, FlagKind

BIDI_CLASSES = frozenset({"LRE", "RLE", "LRO", "RLO", "PDF", "LRI", "RLI", "FSI", "PDI"})
BIDI_MARKS = frozenset("\u200e\u200f\u061c")
ALLOWED_CONTROLS = frozenset("\t\n\r")
# Default_Ignorable_Code_Point members outside category Cf that render as nothing (UCD
# DerivedCoreProperties.txt, which unicodedata does not expose): CGJ, Hangul fillers, Khmer inherent
# vowels and Mongolian free variation selectors.
IGNORABLE_NON_FORMAT = frozenset("\u034f\u115f\u1160\u17b4\u17b5\u180b\u180c\u180d\u180f\u3164\uffa0")
SUPPLEMENT_SELECTORS = range(0xE0100, 0xE01F0)
MAX_TRUNCATED_BYTES = 3  # a UTF-8 sequence cut at a byte cap leaves at most this many


def ascii_safe(text: str) -> str:
    """Text escaped to printable ASCII and cut short: safe to store and show."""
    return text.encode("unicode_escape").decode("ascii")[:ERROR_TEXT_LIMIT]


def decode_strict(raw: bytes, *, allow_truncated_tail: bool = False) -> tuple[str | None, str | None, bool]:
    """(text, error, tail_truncated); allow_truncated_tail drops a sequence cut at the very end."""
    try:
        return raw.decode("utf-8"), None, False
    except UnicodeDecodeError as error:
        cut_tail = error.reason == "unexpected end of data" and error.start >= len(raw) - MAX_TRUNCATED_BYTES
        if allow_truncated_tail and cut_tail:
            return raw[: error.start].decode("utf-8"), None, True
        return None, f"not valid UTF-8 at byte {error.start}", False


def flag_kind(char: str) -> FlagKind | None:
    """Why a character is flagged, or None."""
    category = unicodedata.category(char)
    kind = None
    if unicodedata.bidirectional(char) in BIDI_CLASSES or char in BIDI_MARKS:
        kind = FlagKind.BIDI_CONTROL
    elif category == "Cf" or char in IGNORABLE_NON_FORMAT:
        kind = FlagKind.INVISIBLE_FORMAT
    elif category == "Cc" and char not in ALLOWED_CONTROLS:
        kind = FlagKind.CONTROL
    elif category in ("Zl", "Zp"):
        kind = FlagKind.LINE_SEPARATOR
    elif ord(char) in SUPPLEMENT_SELECTORS:
        kind = FlagKind.VARIATION_SELECTOR
    elif char == "\ufffd":
        kind = FlagKind.REPLACEMENT_CHARACTER
    return kind


@functools.cache
def flagged_pattern() -> re.Pattern[str]:
    """One character class of every code point flag_kind flags, generated from the Unicode database."""
    ranges: list[list[int]] = []
    for code in range(sys.maxunicode + 1):
        if flag_kind(chr(code)) is None:
            continue
        if ranges and ranges[-1][1] == code - 1:
            ranges[-1][1] = code
        else:
            ranges.append([code, code])
    parts = (f"{re.escape(chr(first))}-{re.escape(chr(last))}" for first, last in ranges)
    return re.compile(f"[{''.join(parts)}]")


def _flag(char: str) -> dict[str, str]:
    return {"codepoint": f"U+{ord(char):04X}", "kind": str(flag_kind(char))}


def text_flags(text: str) -> tuple[list[dict], int]:
    """The first MAX_FLAGS flagged characters with line and column, and how many there are.

    Lines are split on "\\n" only, as the agents' Read tool numbers them; columns count code points from 1.
    """
    flags: list[dict] = []
    total = 0
    pattern = flagged_pattern()
    for number, line in enumerate(text.split("\n"), start=1):
        for match in pattern.finditer(line):
            total += 1
            if len(flags) < MAX_FLAGS:
                flags.append({"line": number, "column": match.start() + 1, **_flag(match.group())})
    return flags, total


def _reject_constant(_name: str) -> None:
    raise ValueError("non-finite number")


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate key")
    return result


def strict_json_loads(text: str) -> Any:
    """json.loads that refuses NaN, Infinity and duplicate keys."""
    return json.loads(text, parse_constant=_reject_constant, object_pairs_hook=_unique_keys)


def _pointer(node: tuple | None) -> str:
    """The RFC 6901 pointer of a (parent, segment) chain."""
    segments = []
    while node:
        node, segment = node
        segments.append(str(segment).replace("~", "~0").replace("/", "~1"))
    return ascii_safe("".join(f"/{segment}" for segment in reversed(segments)))


def json_string_flags(value: Any) -> tuple[list[dict], int]:
    """text_flags for every key and string value of a parsed document, located by JSON pointer."""
    flags: list[dict] = []
    total = 0
    pattern = flagged_pattern()
    stack: list[tuple[Any, tuple | None]] = [(value, None)]

    def scan(text: str, node: tuple | None, *, key: bool) -> None:
        nonlocal total
        for match in pattern.finditer(text):
            total += 1
            if len(flags) < MAX_FLAGS:
                location = {"pointer": _pointer(node), "key": key, "offset": match.start()}
                flags.append({**location, **_flag(match.group())})

    while stack:
        item, node = stack.pop()
        if isinstance(item, str):
            scan(item, node, key=False)
        elif isinstance(item, dict):
            children = []
            for name, child in item.items():
                scan(name, (node, name), key=True)
                children.append((child, (node, name)))
            stack.extend(reversed(children))
        elif isinstance(item, list):
            stack.extend(reversed([(child, (node, index)) for index, child in enumerate(item)]))
    return flags, total
