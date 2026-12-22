"""The record of instruction highlights applied by Xref Inspector.

The adapter stores it as a JSON string in the view's metadata so that
*Clear All Highlights* can later remove exactly the highlights the plugin set
(and only while they still have the color it set).  Format::

    {"format": "xref-inspector-highlights", "version": 2,
     "entries": [["0x401000", "0x401234", "RedHighlightColor", "thumb2"], ...]}

Each entry is ``[function start, instruction address, standard color name,
architecture name]`` (the architecture is ``""`` when unknown; it records the
architecture the highlight was set with, for example ARM or Thumb, so that it
can be cleared through the same one).  Version 1 records (entries without the
architecture) are still read.  Entries are kept sorted and unique per
``(function, address)``; the architecture is not part of that key.  Known
limitation: two functions of different platforms that start at the same address
share their sites, so only one entry (the later one) is kept for each such site.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from types import MappingProxyType
from typing import Iterable

from .errors import LimitExceeded, NewerVersionError, ParseError
from .models import MAX_ADDRESS, AccessKind, format_address
from .strictjson import load_json

__all__ = (
    "COLOR_BY_KIND",
    "COLOR_NAMES",
    "HIGHLIGHT_COLORS",
    "LEDGER_FORMAT",
    "LEDGER_VERSION",
    "MAX_LEDGER_ENTRIES",
    "HighlightEntry",
    "HighlightLedger",
)

LEDGER_FORMAT = "xref-inspector-highlights"
LEDGER_VERSION = 2
MAX_LEDGER_ENTRIES = 100_000
MAX_ARCH_NAME = 64
_MAX_BYTES = 16 * 1024 * 1024

HIGHLIGHT_COLORS = frozenset(
    {
        "BlueHighlightColor",
        "GreenHighlightColor",
        "CyanHighlightColor",
        "RedHighlightColor",
        "MagentaHighlightColor",
        "YellowHighlightColor",
        "OrangeHighlightColor",
        "WhiteHighlightColor",
        "BlackHighlightColor",
    }
)
"""Binary Ninja ``HighlightStandardColor`` names an entry may record (``NoHighlightColor`` excluded)."""

COLOR_BY_KIND = MappingProxyType(
    {
        AccessKind.WRITE: "RedHighlightColor",
        AccessKind.READ: "GreenHighlightColor",
        AccessKind.CALL: "BlueHighlightColor",
        AccessKind.ADDR_TAKEN: "YellowHighlightColor",
        AccessKind.UNKNOWN: "MagentaHighlightColor",
    }
)
"""Highlight color used for each access kind."""

COLOR_NAMES = MappingProxyType({kind: COLOR_BY_KIND[kind][: -len("HighlightColor")].lower() for kind in COLOR_BY_KIND})
"""Plain color name of each access kind (``"red"``), for messages."""


def _parse_hex(value: object, where: str) -> int:
    if isinstance(value, str) and 3 <= len(value) <= 18 and value[:2] in ("0x", "0X"):
        digits = value[2:]
        if all(char in "0123456789abcdefABCDEF" for char in digits):
            return int(digits, 16)
    raise ParseError(f"{where}: expected a 0x-prefixed hexadecimal address")


@dataclass(frozen=True, order=True)
class HighlightEntry:
    func_addr: int
    addr: int
    color: str
    arch: str = ""
    """Name of the architecture of the instruction (``""`` when unknown)."""

    def __post_init__(self) -> None:
        for name in ("func_addr", "addr"):
            value = getattr(self, name)
            if not isinstance(value, int) or isinstance(value, bool):
                raise TypeError(f"{name} must be an int")
            if not 0 <= value <= MAX_ADDRESS:
                raise ValueError(f"{name} is outside the 64-bit address space")
        if not isinstance(self.color, str):
            raise TypeError("color must be a str")
        if self.color not in HIGHLIGHT_COLORS:
            raise ValueError(f"unknown highlight color {self.color[:40]!r}")
        if not isinstance(self.arch, str):
            raise TypeError("arch must be a str")
        if len(self.arch) > MAX_ARCH_NAME or not (self.arch.isascii() and (self.arch.isprintable())):
            raise ValueError("arch must be printable ASCII of at most 64 characters")

    @property
    def site(self) -> tuple[int, int]:
        return (self.func_addr, self.addr)


@dataclass(frozen=True)
class HighlightLedger:
    """An immutable, sorted set of :class:`HighlightEntry` (one per site)."""

    entries: tuple[HighlightEntry, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.entries, tuple):
            raise TypeError("entries must be a tuple")
        previous = None
        for entry in self.entries:
            if not isinstance(entry, HighlightEntry):
                raise TypeError("entries must be HighlightEntry objects")
            if previous is not None and entry.site <= previous:
                raise ValueError("entries must be sorted and unique per site; use HighlightLedger.of()")
            previous = entry.site
        if len(self.entries) > MAX_LEDGER_ENTRIES:
            raise LimitExceeded(f"a ledger holds at most {MAX_LEDGER_ENTRIES} entries")

    @classmethod
    def of(cls, entries: Iterable[HighlightEntry]) -> HighlightLedger:
        """Build a ledger; a later entry for the same site replaces an earlier one."""
        by_site: dict[tuple[int, int], HighlightEntry] = {}
        for entry in entries:
            if not isinstance(entry, HighlightEntry):
                raise TypeError("entries must be HighlightEntry objects")
            by_site[entry.site] = entry
            if len(by_site) > MAX_LEDGER_ENTRIES:
                raise LimitExceeded(f"a ledger holds at most {MAX_LEDGER_ENTRIES} entries")
        return cls(tuple(by_site[site] for site in sorted(by_site)))

    def __len__(self) -> int:
        return len(self.entries)

    def get(self, func_addr: int, addr: int) -> HighlightEntry | None:
        for entry in self.entries:
            if entry.func_addr == func_addr and entry.addr == addr:
                return entry
        return None

    def lookup(self) -> dict[tuple[int, int], HighlightEntry]:
        """``(function, address) -> entry`` for fast membership tests."""
        return {entry.site: entry for entry in self.entries}

    def merged(self, entries: Iterable[HighlightEntry]) -> HighlightLedger:
        """A ledger with ``entries`` added (replacing entries for the same site)."""
        return HighlightLedger.of(list(self.entries) + list(entries))

    def without(self, sites: Iterable[tuple[int, int]]) -> HighlightLedger:
        """A ledger without the given ``(function, address)`` sites."""
        removed = set(sites)
        return HighlightLedger(tuple(entry for entry in self.entries if entry.site not in removed))

    def to_json(self) -> str:
        document = {
            "format": LEDGER_FORMAT,
            "version": LEDGER_VERSION,
            "entries": [
                [format_address(entry.func_addr), format_address(entry.addr), entry.color, entry.arch]
                for entry in self.entries
            ],
        }
        return json.dumps(document, separators=(",", ":"))

    @classmethod
    def from_json(cls, data: str | bytes) -> HighlightLedger:
        """Strict reader for :meth:`to_json`; raises :class:`ParseError` for any defect.

        A record of a newer format version raises :class:`NewerVersionError` (a
        :class:`ParseError`), so that callers can keep it instead of replacing it.
        """
        # A v2 entry costs six structural tokens ("[", three ",", "]" and the
        # separating ","); a v1 entry costs five. Size the cap for the larger.
        document = load_json(data, max_bytes=_MAX_BYTES, max_depth=4, max_tokens=MAX_LEDGER_ENTRIES * 6 + 32)
        if not isinstance(document, dict) or set(document) != {"format", "version", "entries"}:
            raise ParseError("not a highlight ledger")
        if document["format"] != LEDGER_FORMAT:
            raise ParseError("not a highlight ledger")
        version = document["version"]
        if isinstance(version, int) and not isinstance(version, bool) and version > LEDGER_VERSION:
            raise NewerVersionError("the highlight record was written by a newer Xref Inspector")
        if not isinstance(version, int) or isinstance(version, bool) or version not in (1, LEDGER_VERSION):
            raise ParseError("unsupported highlight ledger version")
        width = 3 if version == 1 else 4
        raw_entries = document["entries"]
        if not isinstance(raw_entries, list):
            raise ParseError("entries must be a list")
        if len(raw_entries) > MAX_LEDGER_ENTRIES:
            raise LimitExceeded(f"a ledger holds at most {MAX_LEDGER_ENTRIES} entries")
        entries = []
        for index, raw in enumerate(raw_entries):
            where = f"entries[{index}]"
            if not isinstance(raw, list) or len(raw) != width:
                raise ParseError(f"{where}: expected [function, address, color" + (", architecture]" if width == 4 else "]"))
            func_addr = _parse_hex(raw[0], where)
            addr = _parse_hex(raw[1], where)
            color = raw[2]
            if not isinstance(color, str) or color not in HIGHLIGHT_COLORS:
                raise ParseError(f"{where}: unknown highlight color")
            arch = raw[3] if width == 4 else ""
            if not isinstance(arch, str) or len(arch) > MAX_ARCH_NAME or not (arch.isascii() and arch.isprintable()):
                raise ParseError(f"{where}: invalid architecture name")
            entries.append(HighlightEntry(func_addr, addr, color, arch))
        ledger = cls.of(entries)
        if len(ledger) != len(entries):
            raise ParseError("the ledger lists a site twice")
        return ledger
