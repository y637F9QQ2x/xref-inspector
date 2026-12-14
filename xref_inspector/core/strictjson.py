"""A strict, bounded JSON reader for untrusted documents.

Before :func:`json.loads` sees the text, the input size, the nesting depth and
the number of structural tokens (``[ ] { } , :`` outside strings) are checked,
so hostile input cannot exhaust memory or the stack.  The decoder itself rejects
duplicate object keys, ``NaN``/``Infinity``, floating-point numbers and integers
with more than :data:`MAX_INTEGER_DIGITS` digits.  Every failure raises
:class:`~xref_inspector.core.errors.ParseError` (or its subclass
:class:`~xref_inspector.core.errors.LimitExceeded`).
"""

from __future__ import annotations

import json
import re
from typing import Any

from .errors import LimitExceeded, ParseError

__all__ = ("MAX_INTEGER_DIGITS", "check_line_lengths", "decode_text", "load_json")

MAX_INTEGER_DIGITS = 24

_SPECIAL = re.compile(r'[\[\]{}",:\\]')
_UTF8_BOM = b"\xef\xbb\xbf"


def decode_text(data: object, max_bytes: int) -> str:
    """Text of ``data`` (``str`` or UTF-8 ``bytes``, optional BOM), at most ``max_bytes`` long."""
    if isinstance(data, (bytes, bytearray, memoryview)):
        raw = bytes(data)
        if len(raw) > max_bytes:
            raise LimitExceeded(f"input is larger than {max_bytes} bytes")
        if raw.startswith(_UTF8_BOM):
            raw = raw[len(_UTF8_BOM) :]
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            raise ParseError("input is not valid UTF-8") from None
    if isinstance(data, str):
        if len(data) > max_bytes:
            raise LimitExceeded(f"input is larger than {max_bytes} characters")
        return data[1:] if data.startswith("\ufeff") else data
    raise TypeError("input must be str or bytes")


def check_line_lengths(text: str, window: int) -> None:
    """Raise :class:`LimitExceeded` when ``text`` has a line much longer than ``window``.

    ``text`` is cut into consecutive slices of ``window`` characters; a slice with
    no CR or LF in it lies inside a line of at least ``window`` characters.  Shorter
    lines always pass and lines of ``2 * window - 1`` or more always fail.  Line-based readers
    (``csv``) call it first so that one hostile line cannot build a huge row.
    """
    if not isinstance(window, int) or isinstance(window, bool) or window < 1:
        raise ValueError("window must be a positive integer")
    for start in range(0, len(text) - window + 1, window):
        end = start + window
        if text.find("\n", start, end) < 0 and text.find("\r", start, end) < 0:
            raise LimitExceeded(f"a line is longer than {window} characters")


def _prescan(text: str, max_depth: int, max_tokens: int) -> None:
    depth = 0
    tokens = 0
    in_string = False
    escaped_at = -1
    for match in _SPECIAL.finditer(text):
        position = match.start()
        if position == escaped_at:
            continue
        char = match.group()
        if in_string:
            if char == "\\":
                escaped_at = position + 1
            elif char == '"':
                in_string = False
            continue
        if char == '"':
            in_string = True
            continue
        if char == "\\":
            continue  # invalid outside a string; the decoder rejects it
        tokens += 1
        if tokens > max_tokens:
            raise LimitExceeded("the JSON document has too many elements")
        if char in "[{":
            depth += 1
            if depth > max_depth:
                raise LimitExceeded("the JSON document is nested too deeply")
        elif char in "]}":
            depth -= 1


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ParseError(f"duplicate key {key[:40]!r}")
        result[key] = value
    return result


def _reject_constant(name: str) -> Any:
    raise ParseError(f"{name} is not allowed")


def _reject_float(text: str) -> Any:
    raise ParseError("floating-point numbers are not allowed")


def _bounded_int(text: str) -> int:
    if len(text.lstrip("-")) > MAX_INTEGER_DIGITS:
        raise LimitExceeded("integer has too many digits")
    return int(text)


def load_json(data: object, *, max_bytes: int, max_depth: int, max_tokens: int) -> Any:
    """Decode one JSON document under the given limits."""
    text = decode_text(data, max_bytes)
    _prescan(text, max_depth, max_tokens)
    try:
        return json.loads(
            text,
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
            parse_float=_reject_float,
            parse_int=_bounded_int,
        )
    except ParseError:
        raise
    except RecursionError:  # pragma: no cover - the prescan bounds the depth first
        raise LimitExceeded("the JSON document is nested too deeply") from None
    except (ValueError, TypeError) as exc:
        raise ParseError(f"invalid JSON: {str(exc)[:120]}") from None
