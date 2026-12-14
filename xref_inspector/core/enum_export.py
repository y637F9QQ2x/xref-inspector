"""JSON and CSV export of enumeration member uses, with strict readers.

JSON (``"format": "xref-inspector-enum"``, ``"version": 1``)::

    {
      "format": "xref-inspector-enum",
      "version": 1,
      "generator": {"name": "Xref Inspector", "version": "1.1.3"},
      "enum": {"name": "Flags", "member": "FLAG_A", "value": "0x1"},
      "complete": true,
      "notes": ["Scanned 10 instructions in 1 function."],
      "matches": [
        {"address": "0x401000", "function": "0x401000", "function_name": "main", "in_data": false,
         "constant": "0x3", "form": "", "display": "default", "label": "FLAG_A|FLAG_B"}
      ]
    }

``enum.member`` is ``""`` and ``enum.value`` ``null`` when every member was
searched.  ``form`` is one of :data:`~xref_inspector.core.enum_xref.FORMS`
(``""``: the constant itself, ``"clear"``: an ``AND`` mask that clears the
member, ``"bit"``: a bit test, ``"composite"``: another member containing it) and
``display`` a :class:`~xref_inspector.core.enum_xref.DisplayKind` value.

CSV has the header ``address,function,function_name,in_data,constant,form,display,label``
with the same cells (``in_data`` is ``true``/``false``; cells that start with
``=``, ``+``, ``-``, ``@`` or ``'`` get a protecting ``'``).
"""

from __future__ import annotations

import csv
import io
import json
import re
from dataclasses import dataclass
from types import MappingProxyType
from typing import Iterable, Mapping

from .enum_xref import FORMS, DisplayKind, EnumMatch
from .errors import LimitExceeded, ParseError
from .models import MAX_ADDRESS, MAX_NAME_TEXT, NO_FUNCTION, clean_text, format_address, is_clean_text
from .export import CSV_LINE_WINDOW
from .strictjson import check_line_lengths, decode_text, load_json

__all__ = (
    "ENUM_CSV_HEADER",
    "ENUM_FORMAT_ID",
    "ENUM_FORMAT_VERSION",
    "MAX_ENUM_ROWS",
    "EnumExport",
    "dumps_enum_csv",
    "dumps_enum_json",
    "loads_enum_csv",
    "loads_enum_json",
)

ENUM_FORMAT_ID = "xref-inspector-enum"
ENUM_FORMAT_VERSION = 1
MAX_ENUM_ROWS = 100_000
ENUM_CSV_HEADER = ("address", "function", "function_name", "in_data", "constant", "form", "display", "label")
_MAX_INPUT_BYTES = 64 * 1024 * 1024
_MAX_NOTES = 64
_HEX = re.compile(r"0[xX][0-9a-fA-F]{1,16}")
_FORMULA_PREFIXES = ("=", "+", "-", "@", "'")
_DOCUMENT_KEYS = frozenset({"format", "version", "generator", "enum", "complete", "notes", "matches"})
_ENUM_KEYS = frozenset({"name", "member", "value"})
_MATCH_KEYS = frozenset({"address", "function", "function_name", "in_data", "constant", "form", "display", "label"})
_DISPLAYS = MappingProxyType({kind.value: kind for kind in DisplayKind})


@dataclass(frozen=True)
class EnumExport:
    """What the enum readers return."""

    matches: tuple[EnumMatch, ...]
    functions: tuple[tuple[int, int], ...] = ()
    """``(address, function start)`` of the matches found in functions, sorted."""
    names: tuple[tuple[int, str], ...] = ()
    data_addresses: frozenset[int] = frozenset()
    enum_name: str = ""
    member: str = ""
    value: int | None = None
    complete: bool = True
    notes: tuple[str, ...] = ()
    generator: tuple[str, str] | None = None


def _text(value: object, where: str, limit: int = MAX_NAME_TEXT) -> str:
    if not isinstance(value, str) or len(value) > limit or not is_clean_text(value):
        raise ParseError(f"{where}: expected a string of at most {limit} characters without control characters")
    return value


def _hex(value: object, where: str) -> int:
    if isinstance(value, str) and _HEX.fullmatch(value):
        return int(value, 16)
    raise ParseError(f"{where}: expected a 0x-prefixed hexadecimal number")


def _rows(
    matches: Iterable[EnumMatch],
    functions: Mapping[int, int],
    names: Mapping[int, str],
    data_addresses: Iterable[int],
) -> list[tuple[EnumMatch, int, str, bool]]:
    if not isinstance(functions, Mapping) or not isinstance(names, Mapping):
        raise TypeError("functions and names must be mappings")
    in_data = set(data_addresses)
    rows = []
    for match in matches:
        if not isinstance(match, EnumMatch):
            raise TypeError("matches must contain EnumMatch objects")
        if len(rows) >= MAX_ENUM_ROWS:
            raise LimitExceeded(f"cannot export more than {MAX_ENUM_ROWS} matches")
        data = match.addr in in_data
        func_addr = NO_FUNCTION if data else functions.get(match.addr, NO_FUNCTION)
        if func_addr != NO_FUNCTION and not (isinstance(func_addr, int) and 0 <= func_addr <= MAX_ADDRESS):
            func_addr = NO_FUNCTION
        name = names.get(func_addr, "") if func_addr != NO_FUNCTION else ""
        rows.append((match, func_addr, clean_text(name, MAX_NAME_TEXT) if isinstance(name, str) else "", data))
    return rows


def _header(
    enum_name: str, member: str, value: int | None, notes: tuple[str, ...], generator: tuple[str, str] | None
) -> dict:
    if value is not None and not (isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= MAX_ADDRESS):
        raise ValueError("value must be None or a 64-bit unsigned integer")
    if generator is not None and not (isinstance(generator, tuple) and len(generator) == 2):
        raise TypeError("generator must be a (name, version) tuple or None")
    return {
        "generator": None
        if generator is None
        else {"name": clean_text(generator[0], 128), "version": clean_text(generator[1], 64)},
        "enum": {
            "name": clean_text(enum_name, MAX_NAME_TEXT),
            "member": clean_text(member, MAX_NAME_TEXT),
            "value": None if value is None else format_address(value),
        },
        "notes": [clean_text(note, MAX_NAME_TEXT) for note in notes[:_MAX_NOTES]],
    }


def dumps_enum_json(
    matches: Iterable[EnumMatch],
    *,
    enum_name: str,
    member: str = "",
    value: int | None = None,
    functions: Mapping[int, int] | None = None,
    names: Mapping[int, str] | None = None,
    data_addresses: Iterable[int] = (),
    complete: bool = True,
    notes: tuple[str, ...] = (),
    generator: tuple[str, str] | None = None,
) -> str:
    """Serialize enumeration member uses as a JSON document."""
    header = _header(enum_name, member, value, notes, generator)
    rows = _rows(matches, functions or {}, names or {}, data_addresses)
    document = {
        "format": ENUM_FORMAT_ID,
        "version": ENUM_FORMAT_VERSION,
        "generator": header["generator"],
        "enum": header["enum"],
        "complete": bool(complete),
        "notes": header["notes"],
        "matches": [
            {
                "address": format_address(match.addr),
                "function": None if func_addr == NO_FUNCTION else format_address(func_addr),
                "function_name": name or None,
                "in_data": data,
                "constant": format_address(match.value),
                "form": match.form,
                "display": match.display.value,
                "label": match.label,
            }
            for match, func_addr, name, data in rows
        ],
    }
    return json.dumps(document, ensure_ascii=False, indent=2) + "\n"


def _protect(cell: str) -> str:
    return "'" + cell if cell.startswith(_FORMULA_PREFIXES) else cell


def _unprotect(cell: str) -> str:
    return cell[1:] if cell.startswith("'") else cell


def dumps_enum_csv(
    matches: Iterable[EnumMatch],
    *,
    functions: Mapping[int, int] | None = None,
    names: Mapping[int, str] | None = None,
    data_addresses: Iterable[int] = (),
    **_ignored: object,
) -> str:
    """Serialize enumeration member uses as CSV (the header arguments of :func:`dumps_enum_json` are accepted and ignored)."""
    rows = _rows(matches, functions or {}, names or {}, data_addresses)
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\r\n")
    writer.writerow(ENUM_CSV_HEADER)
    for match, func_addr, name, data in rows:
        writer.writerow(
            [
                format_address(match.addr),
                "" if func_addr == NO_FUNCTION else format_address(func_addr),
                _protect(name),
                "true" if data else "false",
                format_address(match.value),
                match.form,
                match.display.value,
                _protect(match.label),
            ]
        )
    return buffer.getvalue()


def _match(
    addr: int, func_addr: int, data: bool, constant: int, form: object, display: object, label: object, where: str
) -> EnumMatch:
    if form not in FORMS:
        raise ParseError(f"{where}: unknown form")
    if not isinstance(display, str) or display not in _DISPLAYS:
        raise ParseError(f"{where}: unknown display")
    if not _text(label, f"{where}: label"):
        raise ParseError(f"{where}: empty label")
    if data and func_addr != NO_FUNCTION:
        raise ParseError(f"{where}: a match in data has no function")
    return EnumMatch(addr, constant, label, _DISPLAYS[display], form)  # type: ignore[arg-type]


def _assemble(
    parsed: list[tuple[EnumMatch, int, str, bool]], where_names: str
) -> tuple[tuple[EnumMatch, ...], tuple[tuple[int, int], ...], tuple[tuple[int, str], ...], frozenset[int]]:
    names: dict[int, str] = {}
    functions: dict[int, int] = {}
    data: set[int] = set()
    for match, func_addr, name, in_data in parsed:
        if in_data:
            data.add(match.addr)
        elif func_addr != NO_FUNCTION:
            functions[match.addr] = func_addr
        if name:
            if func_addr == NO_FUNCTION:
                raise ParseError(f"{where_names}: a function name needs a function address")
            if names.get(func_addr, name) != name:
                raise ParseError(f"{where_names}: conflicting names for function {format_address(func_addr)}")
            names[func_addr] = name
    return tuple(match for match, _, _, _ in parsed), tuple(sorted(functions.items())), tuple(sorted(names.items())), frozenset(data)


def loads_enum_json(data: str | bytes) -> EnumExport:
    """Read a document written by :func:`dumps_enum_json`."""
    document = load_json(data, max_bytes=_MAX_INPUT_BYTES, max_depth=6, max_tokens=MAX_ENUM_ROWS * 24 + 512)
    if not isinstance(document, dict):
        raise ParseError("the document must be a JSON object")
    if document.get("format") != ENUM_FORMAT_ID:
        raise ParseError("not an Xref Inspector enum export")
    version = document.get("version")
    if not isinstance(version, int) or isinstance(version, bool) or version != ENUM_FORMAT_VERSION:
        raise ParseError("unsupported enum export version")
    missing = sorted(_DOCUMENT_KEYS - set(document)) or sorted(set(document) - _DOCUMENT_KEYS)
    if missing:
        raise ParseError(f"document: unexpected or missing key {missing[0][:40]!r}")
    generator = document["generator"]
    if generator is not None:
        if not isinstance(generator, dict) or set(generator) != {"name", "version"}:
            raise ParseError("generator must be {name, version} or null")
        generator = (_text(generator["name"], "generator.name", 128), _text(generator["version"], "generator.version", 64))
    enum = document["enum"]
    if not isinstance(enum, dict) or set(enum) != _ENUM_KEYS:
        raise ParseError("enum must be {name, member, value}")
    value = None if enum["value"] is None else _hex(enum["value"], "enum.value")
    complete = document["complete"]
    if not isinstance(complete, bool):
        raise ParseError("complete must be true or false")
    notes = document["notes"]
    if not isinstance(notes, list) or len(notes) > _MAX_NOTES:
        raise ParseError(f"notes must be a list of at most {_MAX_NOTES} strings")
    entries = document["matches"]
    if not isinstance(entries, list):
        raise ParseError("matches must be a list")
    if len(entries) > MAX_ENUM_ROWS:
        raise LimitExceeded(f"more than {MAX_ENUM_ROWS} matches")
    parsed = []
    for index, entry in enumerate(entries):
        where = f"matches[{index}]"
        if not isinstance(entry, dict) or set(entry) != _MATCH_KEYS:
            raise ParseError(f"{where} must be an object with the keys {', '.join(sorted(_MATCH_KEYS))}")
        func_addr = NO_FUNCTION if entry["function"] is None else _hex(entry["function"], f"{where}.function")
        name = entry["function_name"]
        name = "" if name is None else _text(name, f"{where}.function_name")
        in_data = entry["in_data"]
        if not isinstance(in_data, bool):
            raise ParseError(f"{where}.in_data must be true or false")
        match = _match(
            _hex(entry["address"], f"{where}.address"),
            func_addr,
            in_data,
            _hex(entry["constant"], f"{where}.constant"),
            entry["form"],
            entry["display"],
            entry["label"],
            where,
        )
        parsed.append((match, func_addr, name, in_data))
    matches, functions, names, data_addresses = _assemble(parsed, "matches")
    return EnumExport(
        matches,
        functions,
        names,
        data_addresses,
        _text(enum["name"], "enum.name"),
        _text(enum["member"], "enum.member"),
        value,
        complete,
        tuple(_text(note, "notes") for note in notes),
        generator,
    )


def loads_enum_csv(data: str | bytes) -> EnumExport:
    """Read a file written by :func:`dumps_enum_csv`."""
    text = decode_text(data, _MAX_INPUT_BYTES)
    if "\x00" in text:
        raise ParseError("the CSV text contains a NUL character")
    check_line_lengths(text, CSV_LINE_WINDOW)
    reader = csv.reader(io.StringIO(text, newline=""), strict=True)
    parsed = []
    try:
        header = next(reader, None)
        if header is None or tuple(header) != ENUM_CSV_HEADER:
            raise ParseError("the first row must be the header " + ",".join(ENUM_CSV_HEADER))
        for row in reader:
            where = f"line {reader.line_num}"
            if not row:
                continue
            if len(row) != len(ENUM_CSV_HEADER):
                raise ParseError(f"{where}: expected {len(ENUM_CSV_HEADER)} fields")
            if len(parsed) >= MAX_ENUM_ROWS:
                raise LimitExceeded(f"more than {MAX_ENUM_ROWS} matches")
            if row[3] not in ("true", "false"):
                raise ParseError(f"{where}: in_data must be true or false")
            func_addr = NO_FUNCTION if row[1] == "" else _hex(row[1], f"{where}: function")
            name = _text(_unprotect(row[2]), f"{where}: function_name")
            in_data = row[3] == "true"
            match = _match(_hex(row[0], f"{where}: address"), func_addr, in_data, _hex(row[4], f"{where}: constant"), row[5], row[6], _unprotect(row[7]), where)
            parsed.append((match, func_addr, name, in_data))
    except csv.Error as exc:
        raise ParseError(f"invalid CSV: {str(exc)[:120]}") from None
    matches, functions, names, data_addresses = _assemble(parsed, "the CSV rows")
    return EnumExport(matches, functions, names, data_addresses)
