"""Export format version 2: search completeness, provenance, per-row detail, CSV sidecar."""

from __future__ import annotations

import json
import random

import pytest

from xref_inspector.core import export
from xref_inspector.core.errors import LimitExceeded, ParseError
from xref_inspector.core.export import (
    CSV_HEADER,
    BinaryInfo,
    CsvMetadata,
    ExportDocument,
    SearchInfo,
    Target,
    dumps_csv,
    dumps_csv_metadata,
    dumps_json,
    loads_csv,
    loads_csv_metadata,
    loads_json,
)
from xref_inspector.core.models import ACCESS_KINDS, IL_LEVELS, MAX_ADDRESS, NO_FUNCTION, AccessKind, XrefResult

READ, WRITE, ADDR, UNKNOWN = AccessKind.READ, AccessKind.WRITE, AccessKind.ADDR_TAKEN, AccessKind.UNKNOWN
MAIN = 0x401000
SHA = "ab" * 32
RESULTS = (
    XrefResult(0x401010, MAIN, WRITE, "[config].d = 1", 0x18, 4, "timeout", "MLIL"),
    XrefResult(0x401020, MAIN, READ, "w0 = [x8].d", 0, 8, "", "LLIL data flow"),
    XrefResult(0x401030, MAIN, UNKNOWN, "mov eax, [ebx]", il_level="disassembly"),
    XrefResult(0x405000, NO_FUNCTION, ADDR, "pointer in data: vtable", 0x18, None, "timeout", "data"),
)
TARGET = Target(0x404000, 0x404040, "config")
SEARCH = SearchInfo(
    truncated=True,
    errors=1,
    unresolved=1,
    pruned=2,
    code_sites=3,
    data_sites=1,
    include_data=True,
    data_flow=False,
    max_references=100,
    counts=tuple((kind, index) for index, kind in enumerate(ACCESS_KINDS)),
    filter=("Access kinds shown: READ",),
)
BINARY = BinaryInfo("sample.exe", SHA, "PE", "x86_64", "windows-x86_64")
GENERATOR = ("Xref Inspector", "1.1.0")


def test_full_json_round_trip():
    text = dumps_json(RESULTS, target=TARGET, names={MAIN: "main"}, search=SEARCH, binary=BINARY, generator=GENERATOR)
    document = loads_json(text)
    assert document == ExportDocument(RESULTS, TARGET, ((MAIN, "main"),), SEARCH, BINARY, GENERATOR)
    assert document.version == 2
    raw = json.loads(text)
    assert raw["search"]["complete"] is False
    assert raw["search"]["counts"] == {"READ": 0, "WRITE": 1, "ADDR_TAKEN": 2, "CALL": 3, "UNKNOWN": 4}
    assert raw["results"][0] == {
        "address": "0x401010",
        "function": "0x401000",
        "function_name": "main",
        "access": "WRITE",
        "offset": "0x18",
        "size": 4,
        "field": "timeout",
        "il_level": "MLIL",
        "expression": "[config].d = 1",
    }


def test_search_completeness():
    assert SearchInfo().complete
    for changes in ({"truncated": True}, {"cancelled": True}, {"rows_truncated": True}, {"errors": 1}):
        assert not SearchInfo(**changes).complete
    assert SearchInfo(unresolved=5, pruned=1).complete  # classified, but still every reference found
    assert SEARCH.count_map[AccessKind.CALL] == 3


@pytest.mark.parametrize(
    "changes, error",
    [
        ({"truncated": 1}, TypeError),
        ({"errors": -1}, ValueError),
        ({"errors": True}, ValueError),
        ({"max_references": 0}, ValueError),
        ({"counts": [(READ, 1)]}, TypeError),
        ({"counts": ((READ, -1),)}, ValueError),
        ({"counts": (("READ", 1),)}, ValueError),
        ({"filter": ["x"]}, ValueError),
        ({"filter": ("bad\nline",)}, ValueError),
        ({"filter": ("x",) * 33}, ValueError),
    ],
)
def test_search_info_validation(changes, error):
    with pytest.raises(error):
        SearchInfo(**changes)


@pytest.mark.parametrize(
    "changes",
    [{"sha256": "AB" * 32}, {"sha256": "ab"}, {"file": "a\nb"}, {"arch": 5}, {"platform": "x" * 2000}],
)
def test_binary_info_validation(changes):
    with pytest.raises((TypeError, ValueError)):
        BinaryInfo(**changes)


def test_type_field_targets():
    target = Target(0x18, 0x1C, "Config.timeout", "type-field")
    assert target.is_type_field and not TARGET.is_type_field
    assert loads_json(dumps_json(RESULTS, target=target)).target == target
    with pytest.raises(ValueError):
        Target(0, 1, "x", "symbol")


def test_v1_files_are_read_with_deref_as_unknown():
    v1 = {
        "format": "xref-inspector",
        "version": 1,
        "target": {"start": "0x404000", "length": 8, "name": "data_404000"},
        "results": [{"address": "0x1", "function": None, "function_name": None, "access": "DEREF", "expression": ""}],
    }
    document = loads_json(json.dumps(v1))
    assert document.version == 1 and document.results == (XrefResult(1, NO_FUNCTION, UNKNOWN, ""),)
    assert document.target == Target(0x404000, 0x404008, "data_404000")
    assert document.search is None and document.binary is None and document.generator is None
    v1["results"][0]["access"] = "UNKNOWN"  # version 1 never wrote UNKNOWN
    with pytest.raises(ParseError):
        loads_json(json.dumps(v1))


def _v2(**changes):
    document = json.loads(dumps_json(RESULTS, target=TARGET, names={MAIN: "main"}, search=SEARCH, binary=BINARY, generator=GENERATOR))
    for key, value in changes.items():
        document[key] = value
    return document


def _v2_entry(**changes):
    document = _v2()
    document["results"][0].update(changes)
    return document


def _v2_part(part, **changes):
    document = _v2()
    document[part] = dict(document[part], **changes)
    return document


def _without(part, key):
    document = _v2()
    del document[part][key]
    return document


@pytest.mark.parametrize(
    "document",
    [
        _v2(version=3),
        _v2(extra=1),
        _v2(generator=["Xref Inspector", "1"]),
        _v2(generator={"name": "x"}),
        _v2(generator={"name": "x", "version": 5}),
        _v2(binary="sample"),
        _v2_part("binary", sha256="ABC"),
        _v2_part("binary", file="a\nb"),
        _v2_part("binary", arch=None),
        _without("binary", "platform"),
        _v2(search=[]),
        _v2_part("search", complete=True),  # contradicts truncated/errors
        _v2_part("search", truncated="no"),
        _v2_part("search", errors=-1),
        _v2_part("search", errors=1.5),
        _v2_part("search", max_references=0),
        _v2_part("search", counts={"READ": 1}),
        _v2_part("search", counts=[]),
        _v2_part("search", counts={kind.value: -1 for kind in ACCESS_KINDS}),
        _v2_part("search", filter="x"),
        _v2_part("search", filter=["x"] * 40),
        _v2_part("search", filter=[5]),
        _without("search", "pruned"),
        _v2_part("target", kind="symbol"),
        _without("target", "kind"),
        _v2_entry(access="DEREF"),
        _v2_entry(offset="24"),
        _v2_entry(offset=24),
        _v2_entry(size=0),
        _v2_entry(size="4"),
        _v2_entry(size=1 << 20),
        _v2_entry(field=None),
        _v2_entry(field="a\u202eb"),
        _v2_entry(il_level="mlil"),
        _v2_entry(il_level=None),
    ],
)
def test_v2_reader_rejects_malformed_documents(document):
    with pytest.raises(ParseError):
        loads_json(json.dumps(document))


def test_v2_entry_without_detail_keys_is_rejected():
    document = _v2()
    del document["results"][0]["il_level"]
    with pytest.raises(ParseError):
        loads_json(json.dumps(document))


def test_csv_v2_round_trip_and_sidecar():
    text = dumps_csv(RESULTS, names={MAIN: "main"})
    assert text.splitlines()[0] == ",".join(CSV_HEADER)
    document = loads_csv(text)
    assert document == ExportDocument(RESULTS, None, ((MAIN, "main"),)) and document.version == 2
    sidecar = dumps_csv_metadata(len(RESULTS), target=TARGET, search=SEARCH, binary=BINARY, generator=GENERATOR)
    assert loads_csv_metadata(sidecar) == CsvMetadata(4, TARGET, SEARCH, BINARY, GENERATOR)
    assert loads_csv_metadata(sidecar.encode()) == loads_csv_metadata(sidecar)
    with pytest.raises(ValueError):
        dumps_csv_metadata(-1)
    with pytest.raises(TypeError):
        dumps_csv_metadata(1, target="x")  # type: ignore[arg-type]


HEADER = ",".join(CSV_HEADER) + "\r\n"


@pytest.mark.parametrize(
    "row",
    [
        "0x1,,,READ,,,,\r\n",  # 8 fields
        "0x1,,,DEREF,,,,,x\r\n",
        "0x1,,,READ,24,,,,x\r\n",
        "0x1,,,READ,,four,,,x\r\n",
        "0x1,,,READ,,0,,,x\r\n",
        "0x1,,,READ,,1234567,,,x\r\n",
        "0x1,,,READ,,-1,,,x\r\n",
        "0x1,,,READ,,,,mlil,x\r\n",
        "0x1,,,READ,,,a\u202eb,,x\r\n",
    ],
)
def test_csv_v2_reader_rejects_malformed_rows(row):
    with pytest.raises(ParseError):
        loads_csv(HEADER + row)


@pytest.mark.parametrize(
    "text",
    [
        "{}",
        '{"format": "xref-inspector", "version": 2}',
        '{"format": "xref-inspector-csv-metadata", "version": 1, "rows": 0}',
        '{"format": "xref-inspector-csv-metadata", "version": 2, "rows": 0}',
        '{"format": "xref-inspector-csv-metadata", "version": 2, "generator": null, "binary": null, "target": null, "search": null, "rows": -1}',
        '{"format": "xref-inspector-csv-metadata", "version": 2, "generator": null, "binary": null, "target": null, "search": null, "rows": 0, "x": 1}',
        "[1]",
    ],
)
def test_sidecar_reader_rejects_malformed_documents(text):
    with pytest.raises(ParseError):
        loads_csv_metadata(text)


def test_input_limits_cover_the_largest_export(monkeypatch):
    # 100000 sites with every access kind and long rows must still be readable
    assert export.MAX_RESULTS >= 100_000 * len(ACCESS_KINDS)
    assert export.MAX_INPUT_BYTES >= export.MAX_RESULTS * 300
    monkeypatch.setattr(export, "MAX_RESULTS", 2)
    with pytest.raises(LimitExceeded):
        loads_json(json.dumps(_v2(results=_v2()["results"][:1] * 3)))
    with pytest.raises(LimitExceeded):
        loads_csv(HEADER + "0x1,,,READ,,,,,x\r\n" * 3)


def _random_result(rng: random.Random) -> XrefResult:
    in_function = rng.random() < 0.8
    return XrefResult(
        rng.getrandbits(rng.choice([16, 64])),
        rng.getrandbits(32) if in_function else NO_FUNCTION,
        rng.choice(ACCESS_KINDS),
        "".join(rng.choice("ab =,\"'+-@\u00e9") for _ in range(rng.randrange(0, 12))),
        rng.choice([None, 0, rng.getrandbits(16), MAX_ADDRESS]),
        rng.choice([None, 1, 4, 8, 1 << 16]),
        rng.choice(["", "timeout", "items[3].name", "=x", "-y+0x2"]),
        rng.choice(IL_LEVELS),
    )


def test_fuzz_v2_round_trips():
    rng = random.Random(7)
    for _ in range(1000):
        results = tuple(_random_result(rng) for _ in range(rng.randrange(0, 8)))
        search = rng.choice([None, SEARCH, SearchInfo(cancelled=True)])
        assert loads_json(dumps_json(results, search=search)).results == results
        assert loads_csv(dumps_csv(results)).results == results
