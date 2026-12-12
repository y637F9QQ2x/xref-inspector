"""Seeded mutation fuzzing of the readers of user-supplied files.

``loads_enum_json``, ``loads_enum_csv`` and ``loads_csv_metadata`` read files a
user may have edited or received from someone else.  Each one gets at least 2000
mutated inputs (bit flips, truncation, inserted bytes and structure tokens,
deleted runs and digit runs inflated to 30 nines) plus purely random bytes.  Only
``ParseError`` (``LimitExceeded`` included) may escape; whatever is accepted must
survive a write and a second read unchanged, apart from the documented text
normalization of the writers.
"""

from __future__ import annotations

import random
import re
from dataclasses import replace

from xref_inspector.core.enum_export import EnumExport, dumps_enum_csv, dumps_enum_json, loads_enum_csv, loads_enum_json
from xref_inspector.core.enum_xref import DisplayKind, EnumMatch
from xref_inspector.core.errors import ParseError
from xref_inspector.core.export import (
    MAX_RESULTS,
    BinaryInfo,
    CsvMetadata,
    SearchInfo,
    Target,
    dumps_csv_metadata,
    loads_csv_metadata,
)
from xref_inspector.core.models import MAX_NAME_TEXT, AccessKind, clean_text

ITERATIONS = 2000
MAIN = 0x401000
HELPER = 0x40A7C0
GENERATOR = ("Xref Inspector", "dev")

MATCHES = (
    EnumMatch(0x401000, 0x3, "FLAG_A|FLAG_B", DisplayKind.ENUM),
    EnumMatch(0x4012A5, 0x1, "FLAG_A"),
    EnumMatch(0x40A7D4, 0xFFFFFFFE, "~(FLAG_A)", DisplayKind.DEFAULT, "clear"),
    EnumMatch(0x40B3E8, 0x1, "FLAG_A", DisplayKind.NUMERIC, "bit"),
    EnumMatch(0x40C5F0, 0x3, "PROT_RW (= FLAG_A|FLAG_B)", DisplayKind.DEFAULT, "composite"),
    EnumMatch(0x4E9B60, 0x5, "=FLAG_A|FLAG_C"),
)
FUNCTIONS = {0x401000: MAIN, 0x4012A5: MAIN, 0x40A7D4: HELPER, 0x40B3E8: HELPER, 0x40C5F0: HELPER}
NAMES = {MAIN: "main", HELPER: "-helper (int, char*)"}
DATA = frozenset({0x4E9B60})

_DIGIT_RUN = re.compile(rb"[0-9]+")
_TOKENS = (b"{", b"}", b"[", b"]", b'"', b",", b":", b"\\", b"\x00", b"\xff", b"0x", b"null", b"true", b"\r\n", b"'", b"=")


def _mutate(rng: random.Random, data: bytes) -> bytes:
    raw = bytearray(data)
    for _ in range(rng.randrange(1, 6)):
        action = rng.randrange(6)
        if action == 0 and raw:
            raw[rng.randrange(len(raw))] ^= 1 << rng.randrange(8)  # bit flip
        elif action == 1 and raw:
            del raw[rng.randrange(len(raw)) :]  # truncation
        elif action == 2:
            position = rng.randrange(len(raw) + 1)
            raw[position:position] = rng.choice(_TOKENS)
        elif action == 3 and raw:
            start = rng.randrange(len(raw))
            del raw[start : start + rng.randrange(1, 8)]
        elif action == 4:
            position = rng.randrange(len(raw) + 1)
            raw[position:position] = bytes(rng.getrandbits(8) for _ in range(rng.randrange(1, 6)))
        else:
            runs = list(_DIGIT_RUN.finditer(raw))
            if runs:
                run = rng.choice(runs)
                raw[run.start() : run.end()] = b"9" * 30  # an inflated count, length or address
    return bytes(raw)


def _input(rng: random.Random, seeds: list[bytes]) -> bytes:
    if rng.random() < 0.2:
        return bytes(rng.getrandbits(8) for _ in range(rng.randrange(0, 120)))
    return _mutate(rng, rng.choice(seeds))


def _clean(text: str, limit: int = MAX_NAME_TEXT) -> str:
    return clean_text(text, limit)


def _expected_enum(document: EnumExport, with_header: bool) -> EnumExport:
    """What writing ``document`` and reading it back gives.

    The writers clean text (whitespace runs collapse), a use in data has no
    function, and a function keeps its name only while a use belongs to it.
    """
    data = document.data_addresses
    functions = tuple((addr, func) for addr, func in document.functions if addr not in data)
    used = {func for _, func in functions}
    names = tuple((func, _clean(name)) for func, name in document.names if func in used and _clean(name))
    if not with_header:
        return EnumExport(document.matches, functions, names, data)
    generator = None
    if document.generator is not None:
        generator = (_clean(document.generator[0], 128), _clean(document.generator[1], 64))
    return EnumExport(
        document.matches,
        functions,
        names,
        data,
        _clean(document.enum_name),
        _clean(document.member),
        document.value,
        document.complete,
        tuple(_clean(note) for note in document.notes),
        generator,
    )


def _enum_arguments(document: EnumExport) -> dict:
    return {
        "functions": dict(document.functions),
        "names": dict(document.names),
        "data_addresses": document.data_addresses,
    }


def test_fuzz_enum_json_reader():
    rng = random.Random(42)
    seeds = [
        dumps_enum_json(
            MATCHES,
            enum_name="Flags",
            member="FLAG_A",
            value=1,
            functions=FUNCTIONS,
            names=NAMES,
            data_addresses=DATA,
            notes=("Scanned 6 instructions in 2 functions.", "Filter: Functions: main"),
            generator=GENERATOR,
        ).encode(),
        dumps_enum_json(MATCHES[:2], enum_name="Mode", complete=False, functions=FUNCTIONS, names=NAMES).encode(),
    ]
    accepted = 0
    for _ in range(ITERATIONS):
        data = _input(rng, seeds)
        try:
            document = loads_enum_json(data)
        except ParseError:
            continue
        accepted += 1
        assert isinstance(document, EnumExport)
        header = {
            "enum_name": document.enum_name,
            "member": document.member,
            "value": document.value,
            "complete": document.complete,
            "notes": document.notes,
            "generator": document.generator,
        }
        again = loads_enum_json(dumps_enum_json(document.matches, **header, **_enum_arguments(document)))
        assert again == _expected_enum(document, with_header=True)
        assert again.matches == document.matches
    assert accepted > 0


def test_fuzz_enum_csv_reader():
    rng = random.Random(42)
    seeds = [
        dumps_enum_csv(MATCHES, functions=FUNCTIONS, names=NAMES, data_addresses=DATA).encode(),
        dumps_enum_csv(MATCHES[2:5], functions=FUNCTIONS, names={HELPER: "'quoted, name\""}).encode(),
    ]
    accepted = 0
    for _ in range(ITERATIONS):
        data = _input(rng, seeds)
        try:
            document = loads_enum_csv(data)
        except ParseError:
            continue
        accepted += 1
        again = loads_enum_csv(dumps_enum_csv(document.matches, **_enum_arguments(document)))
        assert again == _expected_enum(document, with_header=False)
        assert again.matches == document.matches
    assert accepted > 0


def _expected_metadata(metadata: CsvMetadata) -> CsvMetadata:
    """What writing ``metadata`` and reading it back gives (more than MAX_RESULTS rows mark the rows cut)."""
    search = metadata.search
    if metadata.rows > MAX_RESULTS:
        search = replace(search if search is not None else SearchInfo(), rows_truncated=True)
    return CsvMetadata(min(metadata.rows, MAX_RESULTS), metadata.target, search, metadata.binary, metadata.generator)


def test_fuzz_csv_metadata_reader():
    rng = random.Random(42)
    search = SearchInfo(
        code_sites=4,
        data_sites=1,
        unresolved=1,
        max_references=10_000,
        counts=((AccessKind.READ, 2), (AccessKind.WRITE, 1), (AccessKind.ADDR_TAKEN, 2)),
        filter=("Access kinds shown: READ, WRITE",),
    )
    seeds = [
        dumps_csv_metadata(
            5,
            target=Target(0x404000, 0x404020, "config"),
            search=search,
            binary=BinaryInfo("sample.exe", "ab" * 32, "PE", "x86_64", "windows-x86_64"),
            generator=GENERATOR,
        ).encode(),
        dumps_csv_metadata(
            3,
            target=Target(0x18, 0x20, "Config.timeout", "type-field"),
            search=replace(search, cancelled=True, include_data=False, filter=()),
        ).encode(),
        dumps_csv_metadata(0).encode(),
    ]
    accepted = 0
    for _ in range(ITERATIONS):
        data = _input(rng, seeds)
        try:
            metadata = loads_csv_metadata(data)
        except ParseError:
            continue
        accepted += 1
        assert isinstance(metadata, CsvMetadata)
        written = dumps_csv_metadata(
            metadata.rows, target=metadata.target, search=metadata.search, binary=metadata.binary, generator=metadata.generator
        )
        again = loads_csv_metadata(written)
        assert again == _expected_metadata(metadata)
        assert loads_csv_metadata(dumps_csv_metadata(again.rows, target=again.target, search=again.search, binary=again.binary, generator=again.generator)) == again
    assert accepted > 0
