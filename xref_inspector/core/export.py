"""JSON and CSV export of classified references, with strict readers for both formats.

JSON (``"format": "xref-inspector"``, ``"version": 2``)::

    {
      "format": "xref-inspector",
      "version": 2,
      "generator": {"name": "Xref Inspector", "version": "1.1.5"},
      "binary": {"file": "sample.exe", "sha256": "9f86...", "view_type": "PE",
                 "arch": "x86_64", "platform": "windows-x86_64"},
      "target": {"kind": "address", "start": "0x404000", "length": 8, "name": "data_404000"},
      "search": {"complete": true, "truncated": false, "cancelled": false,
                 "rows_truncated": false, "errors": 0, "unresolved": 0, "pruned": 0,
                 "code_sites": 1, "data_sites": 0, "include_data": true,
                 "data_flow": true, "max_references": 10000,
                 "counts": {"READ": 0, "WRITE": 1, "ADDR_TAKEN": 0, "CALL": 0, "UNKNOWN": 0},
                 "filter": []},
      "results": [
        {
          "address": "0x401234",
          "function": "0x401200",
          "function_name": "main",
          "access": "WRITE",
          "offset": "0x0",
          "size": 4,
          "field": "",
          "il_level": "MLIL",
          "expression": "[data_404000].d = 1"
        }
      ]
    }

``generator``, ``binary``, ``target`` and ``search`` may be ``null``.
``function`` is ``null`` for a pointer in data, ``function_name`` when the name
is unknown, ``offset`` and ``size`` when they do not apply.  ``search.complete``
is false when the search stopped at a limit, was cancelled, could not read some
references or the file holds fewer rows than the search selected (only the
first :data:`MAX_RESULTS` rows are written; ``search.rows_truncated``).  An
export of filtered rows lists the filter in ``search.filter`` and still counts
every row found in ``search.counts``; holding only the selected rows does not
make it incomplete.  ``search.unresolved`` and ``search.pruned`` (references whose
IL was too large to search completely: they are listed, but may lack an access
kind) describe the classification and do not affect ``complete``.  A ``target`` of kind
``"type-field"`` describes a structure member: ``start`` is the member's offset
in the type and ``name`` is ``Type.member``.

Version 1 files (no ``generator``/``binary``/``search``, rows without
``offset``/``size``/``field``/``il_level``, ``DEREF`` instead of ``UNKNOWN``) are
still read.

CSV (RFC 4180: comma separated, ``"`` quoting, CRLF line ends, UTF-8) starts with
the header ``address,function,function_name,access,offset,size,field,il_level,expression``
(version 1 files have ``address,function,function_name,access,expression``).
Cells that do not apply are empty.  A text cell that begins with ``=``, ``+``,
``-``, ``@`` or ``'`` is written with an extra leading ``'`` so that spreadsheet
programs do not evaluate it as a formula; the reader removes it.  The search
and binary information of a CSV export goes to a small JSON sidecar document
(:func:`dumps_csv_metadata`, ``"format": "xref-inspector-csv-metadata"``).

All readers accept ``str`` or ``bytes`` (UTF-8, optional BOM), enforce the
limits below and raise :class:`~xref_inspector.core.errors.ParseError` for any
malformed input.
"""

from __future__ import annotations

import csv
import io
import json
import re
from dataclasses import dataclass, field, replace
from types import MappingProxyType
from typing import Iterable, Mapping

from .errors import LimitExceeded, ParseError
from .models import (
    ACCESS_KINDS,
    IL_LEVELS,
    MAX_ACCESS_SIZE,
    MAX_ADDRESS,
    MAX_NAME_TEXT,
    NO_FUNCTION,
    AccessKind,
    XrefResult,
    clean_text,
    format_address,
    is_clean_text,
)
from .strictjson import check_line_lengths, decode_text, load_json

__all__ = (
    "CSV_HEADER",
    "CSV_HEADER_V1",
    "FORMAT_ID",
    "FORMAT_VERSION",
    "MAX_INPUT_BYTES",
    "MAX_RESULTS",
    "METADATA_FORMAT_ID",
    "SUPPORTED_VERSIONS",
    "TARGET_KINDS",
    "BinaryInfo",
    "CsvMetadata",
    "ExportDocument",
    "SearchInfo",
    "Target",
    "dumps_csv",
    "dumps_csv_metadata",
    "dumps_json",
    "loads_csv",
    "loads_csv_metadata",
    "loads_json",
)

FORMAT_ID = "xref-inspector"
METADATA_FORMAT_ID = "xref-inspector-csv-metadata"
FORMAT_VERSION = 2
SUPPORTED_VERSIONS = (1, 2)
MAX_INPUT_BYTES = 256 * 1024 * 1024
MAX_RESULTS = 500_000
"""Rows per file: enough for 100000 reference sites with every access kind."""
CSV_LINE_WINDOW = 64 * 1024
"""Line length (characters) that the CSV readers accept for certain; written rows are far shorter.

Cleaned cells never contain CR or LF, so a row is one line, and a much longer
line is rejected before ``csv`` builds it (:func:`~.strictjson.check_line_lengths`)."""
CSV_HEADER_V1 = ("address", "function", "function_name", "access", "expression")
CSV_HEADER = ("address", "function", "function_name", "access", "offset", "size", "field", "il_level", "expression")
TARGET_KINDS = ("address", "type-field")

_MAX_JSON_DEPTH = 8
_MAX_JSON_TOKENS = MAX_RESULTS * 24 + 256
_MAX_FILTER_LINES = 32
_MAX_COUNT = 1 << 53
_HEX = re.compile(r"0[xX][0-9a-fA-F]{1,16}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_FORMULA_PREFIXES = ("=", "+", "-", "@", "'")
_DOCUMENT_KEYS_V1 = frozenset({"format", "version", "target", "results"})
_DOCUMENT_KEYS = frozenset({"format", "version", "generator", "binary", "target", "search", "results"})
_METADATA_KEYS = frozenset({"format", "version", "generator", "binary", "target", "search", "rows"})
_TARGET_KEYS_V1 = frozenset({"start", "length", "name"})
_TARGET_KEYS = frozenset({"kind", "start", "length", "name"})
_RESULT_KEYS_V1 = frozenset({"address", "function", "function_name", "access", "expression"})
_RESULT_KEYS = frozenset(
    {"address", "function", "function_name", "access", "offset", "size", "field", "il_level", "expression"}
)
_GENERATOR_KEYS = frozenset({"name", "version"})
_BINARY_KEYS = frozenset({"file", "sha256", "view_type", "arch", "platform"})
_SEARCH_KEYS = frozenset(
    {
        "complete",
        "truncated",
        "cancelled",
        "rows_truncated",
        "errors",
        "unresolved",
        "pruned",
        "code_sites",
        "data_sites",
        "include_data",
        "data_flow",
        "max_references",
        "counts",
        "filter",
    }
)
_ACCESS_NAMES_V1 = MappingProxyType(
    {"READ": AccessKind.READ, "WRITE": AccessKind.WRITE, "ADDR_TAKEN": AccessKind.ADDR_TAKEN, "CALL": AccessKind.CALL, "DEREF": AccessKind.UNKNOWN}
)
_ACCESS_NAMES = MappingProxyType({kind.value: kind for kind in ACCESS_KINDS})


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _short_text(value: object, where: str, limit: int = MAX_NAME_TEXT) -> str:
    if not isinstance(value, str) or len(value) > limit or not is_clean_text(value):
        raise ValueError(f"{where} must be clean text of at most {limit} characters")
    return value


@dataclass(frozen=True)
class Target:
    """The inspected range ``[start, end)`` and its display name.

    ``kind`` is ``"address"`` for an address range, or ``"type-field"`` for a
    structure member, where ``start`` is the member's offset inside the type.
    """

    start: int
    end: int
    name: str = ""
    kind: str = "address"

    def __post_init__(self) -> None:
        if not _is_int(self.start) or not _is_int(self.end):
            raise TypeError("start and end must be ints")
        if not 0 <= self.start < self.end <= MAX_ADDRESS + 1:
            raise ValueError("expected 0 <= start < end <= 2**64")
        if not isinstance(self.name, str):
            raise TypeError("name must be a str")
        if len(self.name) > MAX_NAME_TEXT or not is_clean_text(self.name):
            raise ValueError("name is too long or contains control characters")
        if self.kind not in TARGET_KINDS:
            raise ValueError(f"kind must be one of {', '.join(TARGET_KINDS)}")

    @property
    def length(self) -> int:
        return self.end - self.start

    @property
    def is_type_field(self) -> bool:
        return self.kind == "type-field"


@dataclass(frozen=True)
class SearchInfo:
    """How complete a search was, and the settings it ran with."""

    truncated: bool = False
    """A limit (``maxReferences``) stopped the search."""
    cancelled: bool = False
    rows_truncated: bool = False
    """The file holds only the first :data:`MAX_RESULTS` rows."""
    errors: int = 0
    """References that could not be read."""
    unresolved: int = 0
    """Code references whose IL held nothing that matched (``UNKNOWN`` rows)."""
    pruned: int = 0
    """References whose IL was too large to be searched completely."""
    code_sites: int = 0
    data_sites: int = 0
    include_data: bool = True
    data_flow: bool = True
    max_references: int | None = None
    counts: tuple[tuple[AccessKind, int], ...] = ()
    """Rows found per access kind (before any filter)."""
    filter: tuple[str, ...] = ()
    """Descriptions of the filter applied to the rows (empty: every row found)."""

    def __post_init__(self) -> None:
        for name in ("truncated", "cancelled", "rows_truncated", "include_data", "data_flow"):
            if not isinstance(getattr(self, name), bool):
                raise TypeError(f"{name} must be a bool")
        for name in ("errors", "unresolved", "pruned", "code_sites", "data_sites"):
            value = getattr(self, name)
            if not _is_int(value) or not 0 <= value <= _MAX_COUNT:
                raise ValueError(f"{name} must be a non-negative int")
        if self.max_references is not None and (not _is_int(self.max_references) or not 1 <= self.max_references <= _MAX_COUNT):
            raise ValueError("max_references must be a positive int or None")
        if not isinstance(self.counts, tuple):
            raise TypeError("counts must be a tuple of (AccessKind, int) pairs")
        for entry in self.counts:
            if not (isinstance(entry, tuple) and len(entry) == 2 and isinstance(entry[0], AccessKind) and _is_int(entry[1]) and 0 <= entry[1] <= _MAX_COUNT):
                raise ValueError("counts must be (AccessKind, non-negative int) pairs")
        if not isinstance(self.filter, tuple) or len(self.filter) > _MAX_FILTER_LINES:
            raise ValueError(f"filter must be a tuple of at most {_MAX_FILTER_LINES} lines")
        for line in self.filter:
            _short_text(line, "filter lines")

    @property
    def complete(self) -> bool:
        """True when every reference was found and read, and every row the search selected was written.

        A filter (``filter``) selecting fewer rows than were found does not make
        a search incomplete; neither do ``unresolved`` and ``pruned``, which
        describe how well the references found could be classified.
        """
        return not (self.truncated or self.cancelled or self.rows_truncated or self.errors)

    @property
    def count_map(self) -> dict[AccessKind, int]:
        return dict(self.counts)


@dataclass(frozen=True)
class BinaryInfo:
    """Where the results came from; empty strings when unknown."""

    file: str = ""
    sha256: str = ""
    view_type: str = ""
    arch: str = ""
    platform: str = ""

    def __post_init__(self) -> None:
        for name in ("file", "view_type", "arch", "platform"):
            _short_text(getattr(self, name), name)
        if not isinstance(self.sha256, str) or (self.sha256 and not _SHA256.fullmatch(self.sha256)):
            raise ValueError("sha256 must be 64 lowercase hexadecimal digits or empty")


@dataclass(frozen=True)
class ExportDocument:
    """What a reader returns: the results, the target (JSON only) and the function names."""

    results: tuple[XrefResult, ...]
    target: Target | None = None
    names: tuple[tuple[int, str], ...] = ()
    """``(function address, name)`` pairs sorted by address."""
    search: SearchInfo | None = None
    binary: BinaryInfo | None = None
    generator: tuple[str, str] | None = None
    """``(name, version)`` of the program that wrote the file."""
    version: int = field(default=FORMAT_VERSION, compare=False)
    """Format version of the file that was read."""

    @property
    def name_map(self) -> dict[int, str]:
        return dict(self.names)


@dataclass(frozen=True)
class CsvMetadata:
    """The sidecar document of a CSV export (:func:`dumps_csv_metadata`)."""

    rows: int
    target: Target | None = None
    search: SearchInfo | None = None
    binary: BinaryInfo | None = None
    generator: tuple[str, str] | None = None


# ----------------------------------------------------------------------- writing


def _result_list(results: Iterable[XrefResult]) -> tuple[list[XrefResult], bool]:
    """The results to write and whether there were more than :data:`MAX_RESULTS`."""
    items = []
    for item in results:
        if not isinstance(item, XrefResult):
            raise TypeError("results must contain XrefResult objects")
        if len(items) >= MAX_RESULTS:
            return items, True
        items.append(item)
    return items, False


def _used_names(items: list[XrefResult], names: Mapping[int, str] | None) -> dict[int, str]:
    if names is None:
        return {}
    if not isinstance(names, Mapping):
        raise TypeError("names must be a mapping of function addresses to names")
    result: dict[int, str] = {}
    for item in items:
        if item.in_function and item.func_addr not in result:
            name = names.get(item.func_addr)
            if isinstance(name, str):
                cleaned = clean_text(name, MAX_NAME_TEXT)
                if cleaned:
                    result[item.func_addr] = cleaned
    return result


def _check_header_args(
    target: object, search: object, binary: object, generator: object
) -> tuple[str, str] | None:
    if target is not None and not isinstance(target, Target):
        raise TypeError("target must be a Target or None")
    if search is not None and not isinstance(search, SearchInfo):
        raise TypeError("search must be a SearchInfo or None")
    if binary is not None and not isinstance(binary, BinaryInfo):
        raise TypeError("binary must be a BinaryInfo or None")
    if generator is None:
        return None
    if not (isinstance(generator, tuple) and len(generator) == 2):
        raise TypeError("generator must be a (name, version) tuple or None")
    return (_short_text(generator[0], "generator name", 128), _short_text(generator[1], "generator version", 64))


def _with_rows_truncated(search: SearchInfo | None, cut: bool) -> SearchInfo | None:
    if not cut:
        return search
    return replace(search if search is not None else SearchInfo(), rows_truncated=True)


def _target_json(target: Target | None) -> dict | None:
    if target is None:
        return None
    return {"kind": target.kind, "start": format_address(target.start), "length": target.length, "name": target.name}


def _search_json(search: SearchInfo | None) -> dict | None:
    if search is None:
        return None
    counts = search.count_map
    return {
        "complete": search.complete,
        "truncated": search.truncated,
        "cancelled": search.cancelled,
        "rows_truncated": search.rows_truncated,
        "errors": search.errors,
        "unresolved": search.unresolved,
        "pruned": search.pruned,
        "code_sites": search.code_sites,
        "data_sites": search.data_sites,
        "include_data": search.include_data,
        "data_flow": search.data_flow,
        "max_references": search.max_references,
        "counts": {kind.value: counts.get(kind, 0) for kind in ACCESS_KINDS},
        "filter": list(search.filter),
    }


def _binary_json(binary: BinaryInfo | None) -> dict | None:
    if binary is None:
        return None
    return {
        "file": binary.file,
        "sha256": binary.sha256,
        "view_type": binary.view_type,
        "arch": binary.arch,
        "platform": binary.platform,
    }


def _generator_json(generator: tuple[str, str] | None) -> dict | None:
    return None if generator is None else {"name": generator[0], "version": generator[1]}


def dumps_json(
    results: Iterable[XrefResult],
    *,
    target: Target | None = None,
    names: Mapping[int, str] | None = None,
    search: SearchInfo | None = None,
    binary: BinaryInfo | None = None,
    generator: tuple[str, str] | None = None,
) -> str:
    """Serialize ``results`` (in the given order) as an Xref Inspector JSON document (version 2).

    At most :data:`MAX_RESULTS` rows are written; when there are more, the
    document says so (``search.rows_truncated``).
    """
    checked_generator = _check_header_args(target, search, binary, generator)
    items, cut = _result_list(results)
    used = _used_names(items, names)
    document = {
        "format": FORMAT_ID,
        "version": FORMAT_VERSION,
        "generator": _generator_json(checked_generator),
        "binary": _binary_json(binary),
        "target": _target_json(target),
        "search": _search_json(_with_rows_truncated(search, cut)),
        "results": [
            {
                "address": format_address(item.addr),
                "function": format_address(item.func_addr) if item.in_function else None,
                "function_name": used.get(item.func_addr),
                "access": item.access.value,
                "offset": None if item.offset is None else format_address(item.offset),
                "size": item.size,
                "field": item.field,
                "il_level": item.il_level,
                "expression": item.il_expr_text,
            }
            for item in items
        ],
    }
    return json.dumps(document, ensure_ascii=False, indent=2) + "\n"


def _protect(cell: str) -> str:
    return "'" + cell if cell.startswith(_FORMULA_PREFIXES) else cell


def _unprotect(cell: str) -> str:
    return cell[1:] if cell.startswith("'") else cell


def dumps_csv(results: Iterable[XrefResult], *, names: Mapping[int, str] | None = None) -> str:
    """Serialize ``results`` (in the given order) as CSV with a header row.

    At most :data:`MAX_RESULTS` rows are written; :func:`dumps_csv_metadata`
    records whether rows were cut.
    """
    items, _ = _result_list(results)
    used = _used_names(items, names)
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\r\n")
    writer.writerow(CSV_HEADER)
    for item in items:
        writer.writerow(
            [
                format_address(item.addr),
                format_address(item.func_addr) if item.in_function else "",
                _protect(used.get(item.func_addr, "")),
                item.access.value,
                "" if item.offset is None else format_address(item.offset),
                "" if item.size is None else str(item.size),
                _protect(item.field),
                item.il_level,
                _protect(item.il_expr_text),
            ]
        )
    return buffer.getvalue()


def dumps_csv_metadata(
    rows: int,
    *,
    target: Target | None = None,
    search: SearchInfo | None = None,
    binary: BinaryInfo | None = None,
    generator: tuple[str, str] | None = None,
) -> str:
    """The JSON sidecar of a CSV export of ``rows`` found rows (more than :data:`MAX_RESULTS` marks it cut)."""
    checked_generator = _check_header_args(target, search, binary, generator)
    if not _is_int(rows) or rows < 0:
        raise ValueError("rows must be a non-negative int")
    cut = rows > MAX_RESULTS
    document = {
        "format": METADATA_FORMAT_ID,
        "version": FORMAT_VERSION,
        "generator": _generator_json(checked_generator),
        "binary": _binary_json(binary),
        "target": _target_json(target),
        "search": _search_json(_with_rows_truncated(search, cut)),
        "rows": min(rows, MAX_RESULTS),
    }
    return json.dumps(document, ensure_ascii=False, indent=2) + "\n"


# ----------------------------------------------------------------------- reading


def _parse_hex(value: object, where: str) -> int:
    if isinstance(value, str) and _HEX.fullmatch(value):
        return int(value, 16)
    raise ParseError(f"{where}: expected a 0x-prefixed hexadecimal address")


def _parse_access(value: object, where: str, version: int) -> AccessKind:
    table = _ACCESS_NAMES_V1 if version == 1 else _ACCESS_NAMES
    if isinstance(value, str) and value in table:
        return table[value]
    raise ParseError(f"{where}: expected one of {', '.join(sorted(table))}")


def _check_name(value: object, where: str) -> str:
    if not isinstance(value, str) or not value:
        raise ParseError(f"{where}: expected a non-empty string")
    if len(value) > MAX_NAME_TEXT or not is_clean_text(value):
        raise ParseError(f"{where}: name is too long or contains control characters")
    return value


def _check_text(value: object, where: str, limit: int = MAX_NAME_TEXT) -> str:
    if not isinstance(value, str) or len(value) > limit or not is_clean_text(value):
        raise ParseError(f"{where}: expected a string of at most {limit} characters without control characters")
    return value


def _expect_keys(obj: dict, keys: frozenset[str], where: str) -> None:
    missing = sorted(keys - set(obj))
    if missing:
        raise ParseError(f"{where}: missing key {missing[0]!r}")
    extra = sorted(set(obj) - keys)
    if extra:
        raise ParseError(f"{where}: unexpected key {extra[0][:40]!r}")


def _make_result(
    addr: int,
    func_addr: int,
    access: AccessKind,
    expression: object,
    where: str,
    offset: int | None = None,
    size: int | None = None,
    field_name: str = "",
    il_level: str = "",
) -> XrefResult:
    if not isinstance(expression, str):
        raise ParseError(f"{where}: expression must be a string")
    try:
        return XrefResult(addr, func_addr, access, expression, offset, size, field_name, il_level)
    except (TypeError, ValueError) as exc:
        raise ParseError(f"{where}: {exc}") from None


def _remember_name(names: dict[int, str], func_addr: int, name: str, where: str) -> None:
    if func_addr == NO_FUNCTION:
        raise ParseError(f"{where}: a function name needs a function address")
    known = names.get(func_addr)
    if known is not None and known != name:
        raise ParseError(f"{where}: conflicting names for function {format_address(func_addr)}")
    names[func_addr] = name


def _parse_target(value: object, version: int) -> Target | None:
    if value is None:
        return None
    if not isinstance(value, dict):
        raise ParseError("target must be an object or null")
    _expect_keys(value, _TARGET_KEYS_V1 if version == 1 else _TARGET_KEYS, "target")
    kind = "address" if version == 1 else value["kind"]
    if kind not in TARGET_KINDS:
        raise ParseError(f"target.kind must be one of {', '.join(TARGET_KINDS)}")
    start = _parse_hex(value["start"], "target.start")
    length = value["length"]
    if not _is_int(length) or not 1 <= length <= MAX_ADDRESS + 1 - start:
        raise ParseError("target.length must be a positive integer within the address space")
    name = value["name"]
    if not isinstance(name, str) or len(name) > MAX_NAME_TEXT or not is_clean_text(name):
        raise ParseError("target.name must be a string without control characters")
    return Target(start, start + length, name, kind)


def _parse_generator(value: object) -> tuple[str, str] | None:
    if value is None:
        return None
    if not isinstance(value, dict):
        raise ParseError("generator must be an object or null")
    _expect_keys(value, _GENERATOR_KEYS, "generator")
    return (_check_text(value["name"], "generator.name", 128), _check_text(value["version"], "generator.version", 64))


def _parse_binary(value: object) -> BinaryInfo | None:
    if value is None:
        return None
    if not isinstance(value, dict):
        raise ParseError("binary must be an object or null")
    _expect_keys(value, _BINARY_KEYS, "binary")
    fields = {key: _check_text(value[key], f"binary.{key}") for key in ("file", "view_type", "arch", "platform")}
    sha256 = value["sha256"]
    if not isinstance(sha256, str) or (sha256 and not _SHA256.fullmatch(sha256)):
        raise ParseError("binary.sha256 must be 64 lowercase hexadecimal digits or empty")
    return BinaryInfo(sha256=sha256, **fields)


def _count(value: object, where: str) -> int:
    if not _is_int(value) or not 0 <= value <= _MAX_COUNT:  # type: ignore[operator]
        raise ParseError(f"{where} must be a non-negative integer")
    return value  # type: ignore[return-value]


def _flag(value: object, where: str) -> bool:
    if not isinstance(value, bool):
        raise ParseError(f"{where} must be true or false")
    return value


def _parse_search(value: object) -> SearchInfo | None:
    if value is None:
        return None
    if not isinstance(value, dict):
        raise ParseError("search must be an object or null")
    _expect_keys(value, _SEARCH_KEYS, "search")
    flags = {key: _flag(value[key], f"search.{key}") for key in ("truncated", "cancelled", "rows_truncated", "include_data", "data_flow")}
    counts_obj = value["counts"]
    if not isinstance(counts_obj, dict):
        raise ParseError("search.counts must be an object")
    _expect_keys(counts_obj, frozenset(_ACCESS_NAMES), "search.counts")
    counts = tuple((kind, _count(counts_obj[kind.value], f"search.counts.{kind.value}")) for kind in ACCESS_KINDS)
    lines = value["filter"]
    if not isinstance(lines, list) or len(lines) > _MAX_FILTER_LINES:
        raise ParseError(f"search.filter must be a list of at most {_MAX_FILTER_LINES} strings")
    max_refs = value["max_references"]
    if max_refs is not None and (not _is_int(max_refs) or not 1 <= max_refs <= _MAX_COUNT):
        raise ParseError("search.max_references must be a positive integer or null")
    info = SearchInfo(
        errors=_count(value["errors"], "search.errors"),
        unresolved=_count(value["unresolved"], "search.unresolved"),
        pruned=_count(value["pruned"], "search.pruned"),
        code_sites=_count(value["code_sites"], "search.code_sites"),
        data_sites=_count(value["data_sites"], "search.data_sites"),
        max_references=max_refs,
        counts=counts,
        filter=tuple(_check_text(line, "search.filter") for line in lines),
        **flags,
    )
    if _flag(value["complete"], "search.complete") != info.complete:
        raise ParseError("search.complete contradicts the other search fields")
    return info


def _parse_optional_hex(value: object, where: str) -> int | None:
    return None if value is None else _parse_hex(value, where)


def _parse_size(value: object, where: str) -> int | None:
    if value is None:
        return None
    if not _is_int(value) or not 1 <= value <= MAX_ACCESS_SIZE:  # type: ignore[operator]
        raise ParseError(f"{where}: expected an integer between 1 and {MAX_ACCESS_SIZE} or null")
    return value  # type: ignore[return-value]


def _parse_il_level(value: object, where: str) -> str:
    if not isinstance(value, str) or value not in IL_LEVELS:
        raise ParseError(f"{where}: expected one of {', '.join(repr(level) for level in IL_LEVELS)}")
    return value


def _load_document(data: str | bytes, format_id: str) -> tuple[dict, int]:
    document = load_json(data, max_bytes=MAX_INPUT_BYTES, max_depth=_MAX_JSON_DEPTH, max_tokens=_MAX_JSON_TOKENS)
    if not isinstance(document, dict):
        raise ParseError("the document must be a JSON object")
    if document.get("format") != format_id:
        raise ParseError("not an Xref Inspector export" if format_id == FORMAT_ID else "not an Xref Inspector CSV sidecar")
    version = document.get("version")
    if not _is_int(version) or version not in SUPPORTED_VERSIONS:
        raise ParseError("unsupported export version")
    return document, version  # type: ignore[return-value]


def loads_json(data: str | bytes) -> ExportDocument:
    """Read a document written by :func:`dumps_json` (export format version 2) or an export format version 1 file."""
    document, version = _load_document(data, FORMAT_ID)
    _expect_keys(document, _DOCUMENT_KEYS_V1 if version == 1 else _DOCUMENT_KEYS, "document")
    target = _parse_target(document["target"], version)
    generator = binary = search = None
    if version >= 2:
        generator = _parse_generator(document["generator"])
        binary = _parse_binary(document["binary"])
        search = _parse_search(document["search"])
    entries = document["results"]
    if not isinstance(entries, list):
        raise ParseError("results must be a list")
    if len(entries) > MAX_RESULTS:
        raise LimitExceeded(f"more than {MAX_RESULTS} results")
    results = []
    names: dict[int, str] = {}
    for index, entry in enumerate(entries):
        where = f"results[{index}]"
        if not isinstance(entry, dict):
            raise ParseError(f"{where} must be an object")
        _expect_keys(entry, _RESULT_KEYS_V1 if version == 1 else _RESULT_KEYS, where)
        addr = _parse_hex(entry["address"], f"{where}.address")
        function = entry["function"]
        func_addr = NO_FUNCTION if function is None else _parse_hex(function, f"{where}.function")
        name = entry["function_name"]
        if name is not None:
            _remember_name(names, func_addr, _check_name(name, f"{where}.function_name"), where)
        access = _parse_access(entry["access"], f"{where}.access", version)
        if version == 1:
            results.append(_make_result(addr, func_addr, access, entry["expression"], where))
            continue
        results.append(
            _make_result(
                addr,
                func_addr,
                access,
                entry["expression"],
                where,
                _parse_optional_hex(entry["offset"], f"{where}.offset"),
                _parse_size(entry["size"], f"{where}.size"),
                _check_text(entry["field"], f"{where}.field"),
                _parse_il_level(entry["il_level"], f"{where}.il_level"),
            )
        )
    return ExportDocument(tuple(results), target, tuple(sorted(names.items())), search, binary, generator, version)


def loads_csv_metadata(data: str | bytes) -> CsvMetadata:
    """Read a sidecar written by :func:`dumps_csv_metadata`."""
    document, version = _load_document(data, METADATA_FORMAT_ID)
    if version < 2:
        raise ParseError("unsupported sidecar version")
    _expect_keys(document, _METADATA_KEYS, "document")
    return CsvMetadata(
        _count(document["rows"], "rows"),
        _parse_target(document["target"], version),
        _parse_search(document["search"]),
        _parse_binary(document["binary"]),
        _parse_generator(document["generator"]),
    )


def _csv_row(row: list[str], where: str, version: int, names: dict[int, str]) -> XrefResult:
    addr = _parse_hex(row[0], f"{where}: address")
    func_addr = NO_FUNCTION if row[1] == "" else _parse_hex(row[1], f"{where}: function")
    name = _unprotect(row[2])
    if name:
        _remember_name(names, func_addr, _check_name(name, f"{where}: function_name"), where)
    access = _parse_access(row[3], f"{where}: access", version)
    if version == 1:
        return _make_result(addr, func_addr, access, _unprotect(row[4]), where)
    offset = None if row[4] == "" else _parse_hex(row[4], f"{where}: offset")
    if row[5] == "":
        size = None
    elif row[5].isascii() and row[5].isdigit() and len(row[5]) <= 6:
        size = _parse_size(int(row[5]), f"{where}: size")
    else:
        raise ParseError(f"{where}: size must be a decimal number")
    field_name = _check_text(_unprotect(row[6]), f"{where}: field")
    il_level = _parse_il_level(row[7], f"{where}: il_level")
    return _make_result(addr, func_addr, access, _unprotect(row[8]), where, offset, size, field_name, il_level)


def loads_csv(data: str | bytes) -> ExportDocument:
    """Read a file written by :func:`dumps_csv` (or an export format version 1 file)."""
    text = decode_text(data, MAX_INPUT_BYTES)
    if "\x00" in text:
        raise ParseError("the CSV text contains a NUL character")
    check_line_lengths(text, CSV_LINE_WINDOW)
    reader = csv.reader(io.StringIO(text, newline=""), strict=True)
    results = []
    names: dict[int, str] = {}
    try:
        header = next(reader, None)
        if header is not None and tuple(header) == CSV_HEADER:
            version = FORMAT_VERSION
        elif header is not None and tuple(header) == CSV_HEADER_V1:
            version = 1
        else:
            raise ParseError("the first row must be the header " + ",".join(CSV_HEADER))
        width = len(CSV_HEADER) if version == FORMAT_VERSION else len(CSV_HEADER_V1)
        for row in reader:
            where = f"line {reader.line_num}"
            if not row:
                continue
            if len(row) != width:
                raise ParseError(f"{where}: expected {width} fields")
            if len(results) >= MAX_RESULTS:
                raise LimitExceeded(f"more than {MAX_RESULTS} results")
            results.append(_csv_row(row, where, version, names))
    except csv.Error as exc:
        raise ParseError(f"invalid CSV: {str(exc)[:120]}") from None
    return ExportDocument(tuple(results), None, tuple(sorted(names.items())), version=version)
