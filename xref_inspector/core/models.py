"""Data model shared by the core modules: access kinds, xref results and text rules."""

from __future__ import annotations

import enum
from dataclasses import dataclass
from types import MappingProxyType

from .errors import ParseError

__all__ = (
    "ACCESS_KINDS",
    "IL_LEVELS",
    "MAX_ACCESS_SIZE",
    "MAX_ADDRESS",
    "MAX_EXPR_TEXT",
    "MAX_NAME_TEXT",
    "NO_FUNCTION",
    "AccessKind",
    "XrefResult",
    "clean_text",
    "fit_unsigned",
    "format_address",
    "is_clean_text",
)

MAX_ADDRESS = (1 << 64) - 1
"""Largest address the model accepts (addresses are unsigned 64-bit values)."""

NO_FUNCTION = -1
"""``XrefResult.func_addr`` of a reference that is not inside a function (a pointer in data)."""

MAX_EXPR_TEXT = 1024
"""Maximum length of ``XrefResult.il_expr_text`` in characters."""

MAX_NAME_TEXT = 1024
"""Maximum length of a function, symbol or enumeration name kept by the core."""


class AccessKind(enum.Enum):
    """How the code at a reference site uses the referenced address.

    ``READ``
        Memory at the address is loaded.
    ``WRITE``
        Memory at the address is stored to.
    ``ADDR_TAKEN``
        The address itself is used as a value (assigned, passed as an argument,
        compared, stored somewhere, or a pointer to it is kept in data).
    ``CALL``
        The address is the destination of a call, tail call or jump.
    ``UNKNOWN``
        The reference was found but how it uses the address could not be
        determined (unknown operations or intrinsics, unimplemented memory
        accesses, or no IL expression matched the address).  This is the
        conservative default.  ``DEREF`` (the pre-release name) is an alias of
        this member.
    """

    READ = "READ"
    WRITE = "WRITE"
    ADDR_TAKEN = "ADDR_TAKEN"
    CALL = "CALL"
    UNKNOWN = "UNKNOWN"
    DEREF = "UNKNOWN"  # the DEREF alias (pre-release name), kept for old settings and callers

    @property
    def label(self) -> str:
        """Short human readable description."""
        return _LABELS[self.value]

    @property
    def order(self) -> int:
        """Position in declaration order; used for stable sorting."""
        return _ORDER[self.value]

    @classmethod
    def parse(cls, value: object) -> AccessKind:
        """Return the kind named by ``value``.

        Accepts an :class:`AccessKind`, a member name (``"ADDR_TAKEN"``) or a label
        (``"address taken"``), case-insensitively; spaces and hyphens may replace
        underscores.  Anything else raises :class:`~xref_inspector.core.errors.ParseError`.
        """
        if isinstance(value, AccessKind):
            return value
        if not isinstance(value, str) or len(value) > 64:
            raise ParseError(f"not an access kind: {_preview(value)}")
        key = value.strip().upper().replace("-", "_").replace(" ", "_")
        name = _ALIASES.get(key)
        if name is None:
            raise ParseError(f"not an access kind: {_preview(value)}")
        return cls(name)


ACCESS_KINDS: tuple[AccessKind, ...] = tuple(AccessKind)
"""Every access kind in declaration order."""

_LABELS = MappingProxyType(
    {
        "READ": "read",
        "WRITE": "write",
        "ADDR_TAKEN": "address taken",
        "CALL": "call",
        "UNKNOWN": "not classified",
    }
)
_ORDER = MappingProxyType({kind.value: index for index, kind in enumerate(AccessKind)})
_ALIASES = MappingProxyType(
    {
        "READ": "READ",
        "WRITE": "WRITE",
        "ADDR_TAKEN": "ADDR_TAKEN",
        "ADDRESS_TAKEN": "ADDR_TAKEN",
        "CALL": "CALL",
        "UNKNOWN": "UNKNOWN",
        "NOT_CLASSIFIED": "UNKNOWN",
        "UNDETERMINED": "UNKNOWN",
        "DEREF": "UNKNOWN",
        "DEREFERENCE": "UNKNOWN",
        "DEREFERENCE_(UNDETERMINED)": "UNKNOWN",
    }
)

IL_LEVELS: tuple[str, ...] = (
    "",
    "MLIL",
    "LLIL",
    "HLIL",
    "MLIL data flow",
    "LLIL data flow",
    "disassembly",
    "data",
)
"""Where a result's classification came from (``XrefResult.il_level``).

``"MLIL"``/``"LLIL"``/``"HLIL"``: a constant (or a struct field) in that IL;
``"... data flow"``: an IL expression whose value Binary Ninja's data flow
resolved into the target; ``"disassembly"``: nothing in the IL matched (the row
is ``UNKNOWN`` and shows the disassembly); ``"data"``: a pointer stored in data;
``""``: unknown (results read from a version 1 export).
"""

MAX_ACCESS_SIZE = 1 << 16
"""Largest access width (bytes) a result may record."""


def _preview(value: object) -> str:
    text = repr(value)
    return text if len(text) <= 40 else text[:37] + "..."


# ----------------------------------------------------------------- text rules

# Characters that must never reach a report, an export or a stored record:
# C0/C1 controls, invisible or direction-changing format characters (which can be
# used to disguise names), line/paragraph separators and lone surrogates.  The
# list is spelled out instead of using unicodedata categories so the result does
# not depend on the Unicode version of the running Python.
_BAD_RANGES: tuple[tuple[int, int], ...] = (
    (0x0000, 0x001F),
    (0x007F, 0x009F),
    (0x00AD, 0x00AD),
    (0x061C, 0x061C),
    (0x180E, 0x180E),
    (0x200B, 0x200F),
    (0x2028, 0x202E),
    (0x2060, 0x206F),
    (0xD800, 0xDFFF),
    (0xFEFF, 0xFEFF),
    (0xFFF9, 0xFFFB),
    (0xE0000, 0xE007F),
)
_ELLIPSIS = "\u2026"


def _is_bad_char(char: str) -> bool:
    code = ord(char)
    if 0x20 <= code < 0x7F:
        return False
    for low, high in _BAD_RANGES:
        if code < low:
            return False
        if code <= high:
            return True
    return False


def is_clean_text(text: object) -> bool:
    """True when ``text`` is a ``str`` without controls, invisible format characters or surrogates."""
    if not isinstance(text, str):
        return False
    if text.isascii():
        return text.isprintable()
    return not any(_is_bad_char(char) for char in text)


def clean_text(value: object, limit: int = MAX_EXPR_TEXT) -> str:
    """Turn ``value`` into single-line, clean text of at most ``limit`` characters.

    ``bytes`` are decoded as UTF-8 (invalid sequences become U+FFFD).  Whitespace
    controls become spaces, runs of whitespace collapse to one space, other
    disallowed characters become U+FFFD and over-long text is cut with an ellipsis.
    The result always satisfies :func:`is_clean_text`.
    """
    if not isinstance(limit, int) or isinstance(limit, bool) or limit < 1:
        raise ValueError("limit must be a positive integer")
    if value is None:
        return ""
    if isinstance(value, (bytes, bytearray)):
        text = bytes(value[: limit * 4 + 4]).decode("utf-8", errors="replace")
    elif isinstance(value, str):
        text = value
    else:
        try:
            text = str(value)
        except Exception:
            return ""
        if not isinstance(text, str):
            return ""
    text = text[: limit * 4 + 4]
    parts = []
    for char in text:
        if char in "\t\n\r\x0b\x0c\x1c\x1d\x1e\x1f\x85\u2028\u2029":
            parts.append(" ")
        elif _is_bad_char(char):
            parts.append("\ufffd")
        else:
            parts.append(char)
    result = " ".join(piece for piece in "".join(parts).split(" ") if piece)
    if len(result) > limit:
        result = result[: limit - 1].rstrip() + _ELLIPSIS
    return result


def fit_unsigned(value: object, bits: int = 64) -> int | None:
    """Interpret ``value`` as an unsigned ``bits``-wide integer.

    Accepts values already in ``[0, 2**bits)``, negative values that fit the signed
    range (two's complement) and, for ``bits < 64``, 64-bit sign extensions of a
    negative ``bits``-wide value.  Returns ``None`` for anything else (including
    ``bool`` and non-integers).
    """
    if not isinstance(bits, int) or isinstance(bits, bool) or not 1 <= bits <= 64:
        raise ValueError("bits must be between 1 and 64")
    if not isinstance(value, int) or isinstance(value, bool):
        return None
    size = 1 << bits
    if 0 <= value < size:
        return value
    if -(size >> 1) <= value < 0:
        return value + size
    if bits < 64 and (1 << 64) - (size >> 1) <= value < (1 << 64):
        return value - (1 << 64) + size
    return None


def format_address(value: int) -> str:
    """``0x``-prefixed lowercase hexadecimal, as used in reports and exports."""
    if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= MAX_ADDRESS:
        raise ValueError("not an address")
    return f"0x{value:x}"


# --------------------------------------------------------------------- results


def _check_address(field_name: str, value: object) -> None:
    if not isinstance(value, int) or isinstance(value, bool):
        raise TypeError(f"{field_name} must be an int")
    if not 0 <= value <= MAX_ADDRESS:
        raise ValueError(f"{field_name} is outside the 64-bit address space")


@dataclass(frozen=True)
class XrefResult:
    """One classified reference.

    ``addr`` is the address of the referencing instruction (or of the pointer in
    data), ``func_addr`` the start of the containing function or
    :data:`NO_FUNCTION`, ``access`` the classification and ``il_expr_text`` the IL
    (or disassembly) text of the referencing expression.

    ``offset`` is the accessed address minus the start of the target (``None``
    when unknown), ``size`` the width in bytes of the load or store (``None``
    when the access is not a sized memory access), ``field`` the name of the
    accessed field or array element of the data variable (``""`` when the target
    has no structure) and ``il_level`` where the classification came from (one of
    :data:`IL_LEVELS`).
    """

    addr: int
    func_addr: int
    access: AccessKind
    il_expr_text: str
    offset: int | None = None
    size: int | None = None
    field: str = ""
    il_level: str = ""

    def __post_init__(self) -> None:
        _check_address("addr", self.addr)
        if not isinstance(self.func_addr, int) or isinstance(self.func_addr, bool):
            raise TypeError("func_addr must be an int")
        if self.func_addr != NO_FUNCTION and not 0 <= self.func_addr <= MAX_ADDRESS:
            raise ValueError("func_addr must be NO_FUNCTION or a 64-bit address")
        if not isinstance(self.access, AccessKind):
            raise TypeError("access must be an AccessKind")
        if not isinstance(self.il_expr_text, str):
            raise TypeError("il_expr_text must be a str")
        if len(self.il_expr_text) > MAX_EXPR_TEXT:
            raise ValueError(f"il_expr_text is longer than {MAX_EXPR_TEXT} characters")
        if not is_clean_text(self.il_expr_text):
            raise ValueError("il_expr_text contains control, format or surrogate characters")
        if self.offset is not None:
            _check_address("offset", self.offset)
        if self.size is not None:
            if not isinstance(self.size, int) or isinstance(self.size, bool):
                raise TypeError("size must be an int or None")
            if not 1 <= self.size <= MAX_ACCESS_SIZE:
                raise ValueError(f"size must be between 1 and {MAX_ACCESS_SIZE}")
        if not isinstance(self.field, str):
            raise TypeError("field must be a str")
        if len(self.field) > MAX_NAME_TEXT or not is_clean_text(self.field):
            raise ValueError("field is too long or contains control characters")
        if not isinstance(self.il_level, str):
            raise TypeError("il_level must be a str")
        if self.il_level not in IL_LEVELS:
            raise ValueError(f"il_level must be one of {', '.join(repr(level) for level in IL_LEVELS)}")

    @property
    def in_function(self) -> bool:
        return self.func_addr != NO_FUNCTION

    @property
    def resolved(self) -> bool:
        """False for a code reference whose IL held nothing that matched (shown with its disassembly)."""
        return self.il_level != "disassembly"

    @property
    def key(self) -> tuple[int, int, AccessKind, int | None]:
        """Identity used for de-duplication: same site, same function, same access, same offset."""
        return (self.addr, self.func_addr, self.access, self.offset)
