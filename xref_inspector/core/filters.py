"""Filtering, sorting and summarising classified references."""

from __future__ import annotations

import re
from dataclasses import dataclass
from types import MappingProxyType
from typing import Callable, Iterable, Mapping

from .errors import LimitExceeded, ParseError
from .models import ACCESS_KINDS, MAX_ADDRESS, NO_FUNCTION, AccessKind, XrefResult, format_address, is_clean_text

__all__ = (
    "ACCESS_PRIORITY",
    "MAX_FILTER_ITEMS",
    "MAX_FILTER_TEXT",
    "SORT_KEYS",
    "FunctionFilter",
    "OffsetFilter",
    "XrefFilter",
    "dedupe_xrefs",
    "field_counts",
    "filter_xrefs",
    "function_counts",
    "normalize_sort_key",
    "parse_function_filter",
    "parse_kind_names",
    "parse_offset_filter",
    "site_kinds",
    "sort_xrefs",
    "strongest_kind",
    "summarize",
)

SORT_KEYS = ("address", "function", "access", "text")
"""Canonical sort keys accepted by :func:`sort_xrefs`."""

_SORT_ALIASES = MappingProxyType(
    {
        "address": "address",
        "addr": "address",
        "function": "function",
        "func": "function",
        "func_addr": "function",
        "access": "access",
        "kind": "access",
        "text": "text",
        "il": "text",
        "expression": "text",
        "il_expr_text": "text",
    }
)

ACCESS_PRIORITY: tuple[AccessKind, ...] = (
    AccessKind.WRITE,
    AccessKind.READ,
    AccessKind.CALL,
    AccessKind.ADDR_TAKEN,
    AccessKind.UNKNOWN,
)
"""Most significant first: used when one site has several access kinds."""

MAX_FILTER_TEXT = 4096
MAX_FILTER_ITEMS = 256
_MAX_FILTER_NESTING = 32
_HEX_ADDRESS = re.compile(r"0[xX][0-9a-fA-F]{1,16}")


def _kind_set(access_kinds: object) -> frozenset[AccessKind]:
    if access_kinds is None:
        return frozenset(ACCESS_KINDS)
    if isinstance(access_kinds, (AccessKind, str)):
        return frozenset({AccessKind.parse(access_kinds)})
    try:
        items = list(access_kinds)  # type: ignore[call-overload]
    except TypeError:
        raise TypeError("access_kinds must be None or an iterable of AccessKind values or names") from None
    return frozenset(AccessKind.parse(item) for item in items)


def _function_set(func_filter: object) -> frozenset[int] | None:
    if func_filter is None:
        return None
    if isinstance(func_filter, (str, bytes, bytearray)):
        raise TypeError("func_filter must be None or an iterable of function addresses")
    try:
        items = list(func_filter)  # type: ignore[call-overload]
    except TypeError:
        raise TypeError("func_filter must be None or an iterable of function addresses") from None
    for item in items:
        if not isinstance(item, int) or isinstance(item, bool):
            raise TypeError("func_filter entries must be ints")
    return frozenset(items)


def filter_xrefs(
    xrefs: Iterable[XrefResult],
    access_kinds: object,
    func_filter: object = None,
    *,
    offsets: OffsetFilter | None = None,
    text: str = "",
    unresolved_only: bool = False,
) -> list[XrefResult]:
    """The references whose access is in ``access_kinds`` and whose function is in ``func_filter``.

    ``access_kinds`` is a collection of :class:`AccessKind` values or names (a
    single kind is accepted too); ``None`` means every kind and an empty
    collection selects nothing.  ``func_filter`` is ``None`` (every function) or a
    collection of function start addresses; references outside functions
    (``NO_FUNCTION``) only pass when ``NO_FUNCTION`` is in it.  ``offsets``
    keeps the references whose offset or field it selects, ``text`` (case
    insensitive) those whose expression contains it, and ``unresolved_only`` the
    code references whose IL had nothing that matched.  Order is preserved.
    """
    kinds = _kind_set(access_kinds)
    functions = _function_set(func_filter)
    if offsets is not None and not isinstance(offsets, OffsetFilter):
        raise TypeError("offsets must be an OffsetFilter or None")
    if not isinstance(text, str):
        raise TypeError("text must be a str")
    if not isinstance(unresolved_only, bool):
        raise TypeError("unresolved_only must be a bool")
    needle = text.casefold()
    result = []
    for xref in xrefs:
        if not isinstance(xref, XrefResult):
            raise TypeError("xrefs must contain XrefResult objects")
        if xref.access not in kinds or (functions is not None and xref.func_addr not in functions):
            continue
        if offsets is not None and not offsets.matches(xref):
            continue
        if needle and needle not in xref.il_expr_text.casefold():
            continue
        if unresolved_only and xref.resolved:
            continue
        result.append(xref)
    return result


def normalize_sort_key(key: object) -> str:
    """Canonical sort key (one of :data:`SORT_KEYS`); raises ``ValueError`` for anything else."""
    if isinstance(key, str) and len(key) <= 32:
        canonical = _SORT_ALIASES.get(key.strip().lower())
        if canonical is not None:
            return canonical
    raise ValueError(f"unknown sort key; expected one of {', '.join(SORT_KEYS)}")


def _offset_key(x: XrefResult) -> int:
    return -1 if x.offset is None else x.offset


def _key_function(canonical: str, names: Mapping[int, str]) -> Callable[[XrefResult], tuple]:
    if canonical == "address":
        return lambda x: (x.addr, x.func_addr, x.access.order, _offset_key(x), x.il_expr_text)
    if canonical == "function":
        return lambda x: (
            x.func_addr == NO_FUNCTION,
            names.get(x.func_addr, "").casefold(),
            x.func_addr,
            x.addr,
            x.access.order,
            _offset_key(x),
            x.il_expr_text,
        )
    if canonical == "access":
        return lambda x: (x.access.order, x.addr, x.func_addr, _offset_key(x), x.il_expr_text)
    return lambda x: (x.il_expr_text, x.addr, x.func_addr, x.access.order, _offset_key(x))


def sort_xrefs(
    xrefs: Iterable[XrefResult],
    key: str = "address",
    *,
    reverse: bool = False,
    names: Mapping[int, str] | None = None,
) -> list[XrefResult]:
    """References sorted by ``key``; every key is a total order, so the result is deterministic.

    ``"address"``: address, then function, access, offset, text.  ``"function"``:
    function name (case insensitive, from ``names``; functions without a known
    name sort first, references outside functions last), then function address
    and address.  ``"access"``: access kind in declaration order (READ, WRITE,
    ADDR_TAKEN, CALL, UNKNOWN), then address.  ``"text"``: IL text, then address.
    Aliases: ``addr``, ``func``, ``func_addr``, ``kind``, ``il``, ``expression``,
    ``il_expr_text``.
    """
    canonical = normalize_sort_key(key)
    if not isinstance(reverse, bool):
        raise TypeError("reverse must be a bool")
    if names is not None and not isinstance(names, Mapping):
        raise TypeError("names must be a mapping or None")
    lookup = {addr: name for addr, name in (names or {}).items() if isinstance(name, str)}
    items = list(xrefs)
    for item in items:
        if not isinstance(item, XrefResult):
            raise TypeError("xrefs must contain XrefResult objects")
    return sorted(items, key=_key_function(canonical, lookup), reverse=reverse)


def dedupe_xrefs(xrefs: Iterable[XrefResult]) -> list[XrefResult]:
    """Drop references whose ``key`` (address, function, access, offset) was already seen."""
    seen: set[tuple[int, int, AccessKind, int | None]] = set()
    result = []
    for xref in xrefs:
        if not isinstance(xref, XrefResult):
            raise TypeError("xrefs must contain XrefResult objects")
        if xref.key not in seen:
            seen.add(xref.key)
            result.append(xref)
    return result


def summarize(xrefs: Iterable[XrefResult]) -> dict[AccessKind, int]:
    """Number of references per access kind; every kind is present, in declaration order."""
    counts = {kind: 0 for kind in ACCESS_KINDS}
    for xref in xrefs:
        if not isinstance(xref, XrefResult):
            raise TypeError("xrefs must contain XrefResult objects")
        counts[xref.access] += 1
    return counts


def function_counts(xrefs: Iterable[XrefResult]) -> dict[int, dict[AccessKind, int]]:
    """``function start -> {kind: rows}`` (every kind present); ``NO_FUNCTION`` collects pointers in data."""
    counts: dict[int, dict[AccessKind, int]] = {}
    for xref in xrefs:
        if not isinstance(xref, XrefResult):
            raise TypeError("xrefs must contain XrefResult objects")
        counts.setdefault(xref.func_addr, {kind: 0 for kind in ACCESS_KINDS})[xref.access] += 1
    return counts


def field_counts(xrefs: Iterable[XrefResult]) -> dict[str, dict[AccessKind, int]]:
    """``field -> {kind: rows}`` (every kind present) for the references that name a field."""
    counts: dict[str, dict[AccessKind, int]] = {}
    for xref in xrefs:
        if not isinstance(xref, XrefResult):
            raise TypeError("xrefs must contain XrefResult objects")
        if xref.field:
            counts.setdefault(xref.field, {kind: 0 for kind in ACCESS_KINDS})[xref.access] += 1
    return counts


def strongest_kind(kinds: Iterable[AccessKind]) -> AccessKind | None:
    """The most significant kind according to :data:`ACCESS_PRIORITY`, or ``None`` if empty."""
    present = set(kinds)
    for kind in ACCESS_PRIORITY:
        if kind in present:
            return kind
    return None


def site_kinds(xrefs: Iterable[XrefResult]) -> dict[tuple[int, int], AccessKind]:
    """``(function, address) -> strongest access`` for references inside functions, sorted by key."""
    grouped: dict[tuple[int, int], set[AccessKind]] = {}
    for xref in xrefs:
        if not isinstance(xref, XrefResult):
            raise TypeError("xrefs must contain XrefResult objects")
        if xref.in_function:
            grouped.setdefault((xref.func_addr, xref.addr), set()).add(xref.access)
    result = {}
    for site in sorted(grouped):
        kind = strongest_kind(grouped[site])
        assert kind is not None
        result[site] = kind
    return result


def parse_kind_names(names: Iterable[object]) -> tuple[frozenset[AccessKind], tuple[str, ...]]:
    """Parse access kind names (for example from a setting); returns the kinds and the rejected names."""
    kinds: set[AccessKind] = set()
    rejected: list[str] = []
    for count, name in enumerate(names):
        if count >= 64:
            break
        try:
            kinds.add(AccessKind.parse(name))
        except ParseError:
            text = name if isinstance(name, str) else repr(name)
            rejected.append(text[:40])
    return frozenset(kinds), tuple(rejected)


@dataclass(frozen=True)
class FunctionFilter:
    """Functions named by the user: start addresses and names, in the order typed."""

    addresses: tuple[int, ...] = ()
    names: tuple[str, ...] = ()

    @property
    def empty(self) -> bool:
        return not self.addresses and not self.names


def parse_function_filter(text: object) -> FunctionFilter:
    """Parse a comma separated list of function names and ``0x`` addresses.

    Commas inside parentheses do not separate (``foo(int, char*)`` is one name).
    Blank items are ignored and duplicates dropped.  Raises
    :class:`~xref_inspector.core.errors.ParseError` for control characters,
    unbalanced parentheses, an invalid or over-long ``0x`` address, or more than
    :data:`MAX_FILTER_TEXT` characters / :data:`MAX_FILTER_ITEMS` items.
    """
    if not isinstance(text, str):
        raise TypeError("text must be a str")
    if len(text) > MAX_FILTER_TEXT:
        raise LimitExceeded(f"the function list is longer than {MAX_FILTER_TEXT} characters")
    if not is_clean_text(text):
        raise ParseError("the function list contains control characters")
    items: list[str] = []
    current: list[str] = []
    depth = 0
    for char in text:
        if char == "(":
            depth += 1
            if depth > _MAX_FILTER_NESTING:
                raise LimitExceeded("parentheses are nested too deeply")
        elif char == ")":
            depth -= 1
            if depth < 0:
                raise ParseError("unbalanced ')' in the function list")
        elif char == "," and depth == 0:
            items.append("".join(current))
            current = []
            continue
        current.append(char)
    if depth:
        raise ParseError("unbalanced '(' in the function list")
    items.append("".join(current))
    addresses: list[int] = []
    names: list[str] = []
    count = 0
    for raw in items:
        item = raw.strip()
        if not item:
            continue
        count += 1
        if count > MAX_FILTER_ITEMS:
            raise LimitExceeded(f"the function list has more than {MAX_FILTER_ITEMS} items")
        if item[:2] in ("0x", "0X"):
            if not _HEX_ADDRESS.fullmatch(item):
                raise ParseError(f"invalid address {item[:40]!r}")
            address = int(item, 16)
            if address not in addresses:
                addresses.append(address)
        elif item not in names:
            names.append(item)
    return FunctionFilter(tuple(addresses), tuple(names))


# ----------------------------------------------------------------- offsets


_NUMBER = re.compile(r"0[xX][0-9a-fA-F]{1,16}|[0-9]{1,20}")
_FIELD_NAME = re.compile(r"[^\s,]{1,256}")


def _parse_number(text: str) -> int:
    if not _NUMBER.fullmatch(text):
        raise ParseError(f"invalid offset {text[:40]!r}")
    value = int(text, 16) if text[:2] in ("0x", "0X") else int(text)
    if value > MAX_ADDRESS:
        raise ParseError(f"offset {text[:40]!r} is too large")
    return value


@dataclass(frozen=True)
class OffsetFilter:
    """Offsets (inclusive ``(low, high)`` ranges) and field names chosen by the user."""

    ranges: tuple[tuple[int, int], ...] = ()
    names: tuple[str, ...] = ()

    @property
    def empty(self) -> bool:
        return not self.ranges and not self.names

    def matches(self, xref: XrefResult) -> bool:
        """True when the reference's offset is in a range or its field is, or is inside, a named one."""
        if self.empty:
            return True
        if xref.offset is not None:
            for low, high in self.ranges:
                if low <= xref.offset <= high:
                    return True
        if xref.field:
            for name in self.names:
                if xref.field == name or xref.field.startswith((name + ".", name + "[", name + "+")):
                    return True
        return False

    def describe(self) -> str:
        parts = [
            format_address(low) if low == high else f"{format_address(low)}-{format_address(high)}"
            for low, high in self.ranges
        ]
        return ", ".join(parts + list(self.names))


def parse_offset_filter(text: object) -> OffsetFilter:
    """Parse a comma separated list of offsets, ``low-high`` ranges (both ends included) and field names.

    Offsets are ``0x`` hexadecimal or decimal; an item that does not start with
    a digit is a field name (``timeout``, ``inner.x``, ``items[3]``), which also
    selects the fields inside it.  Raises
    :class:`~xref_inspector.core.errors.ParseError` for control characters, a
    malformed number, a reversed range, a number that does not fit in 64 bits, or
    more than :data:`MAX_FILTER_TEXT` characters / :data:`MAX_FILTER_ITEMS` items.
    """
    if not isinstance(text, str):
        raise TypeError("text must be a str")
    if len(text) > MAX_FILTER_TEXT:
        raise LimitExceeded(f"the offset list is longer than {MAX_FILTER_TEXT} characters")
    if not is_clean_text(text):
        raise ParseError("the offset list contains control characters")
    ranges: list[tuple[int, int]] = []
    names: list[str] = []
    count = 0
    for raw in text.split(","):
        item = raw.strip()
        if not item:
            continue
        count += 1
        if count > MAX_FILTER_ITEMS:
            raise LimitExceeded(f"the offset list has more than {MAX_FILTER_ITEMS} items")
        if item[0] in "0123456789":
            low_text, separator, high_text = item.partition("-")
            low = _parse_number(low_text.strip())
            high = _parse_number(high_text.strip()) if separator else low
            if high < low:
                raise ParseError(f"the range {item[:40]!r} ends before it starts")
            if (low, high) not in ranges:
                ranges.append((low, high))
        else:
            if not _FIELD_NAME.fullmatch(item):
                raise ParseError(f"invalid field name {item[:40]!r}")
            if item not in names:
                names.append(item)
    return OffsetFilter(tuple(ranges), tuple(names))


@dataclass(frozen=True)
class XrefFilter:
    """Everything the filter dialog can select, with a description for reports and exports."""

    kinds: frozenset[AccessKind] = frozenset(ACCESS_KINDS)
    functions: frozenset[int] | None = None
    function_labels: tuple[str, ...] = ()
    offsets: OffsetFilter = OffsetFilter()
    text: str = ""
    unresolved_only: bool = False

    @property
    def active(self) -> bool:
        return bool(self.describe())

    def apply(self, xrefs: Iterable[XrefResult]) -> list[XrefResult]:
        return filter_xrefs(
            xrefs, self.kinds, self.functions, offsets=self.offsets, text=self.text, unresolved_only=self.unresolved_only
        )

    def describe(self) -> list[str]:
        """One line per active criterion, for reports and exports."""
        lines = []
        if set(self.kinds) != set(ACCESS_KINDS):
            chosen = [kind.value for kind in ACCESS_KINDS if kind in self.kinds]
            lines.append("Access kinds shown: " + (", ".join(chosen) if chosen else "none"))
        if self.functions is not None:
            labels = self.function_labels or tuple(
                "(no function)" if start == NO_FUNCTION else format_address(start) for start in sorted(self.functions)
            )
            lines.append("Functions: " + ", ".join(labels))
        if not self.offsets.empty:
            lines.append("Offsets and fields: " + self.offsets.describe())
        if self.text:
            lines.append(f"Expression contains: {self.text}")
        if self.unresolved_only:
            lines.append("Only references the IL could not resolve")
        return lines
