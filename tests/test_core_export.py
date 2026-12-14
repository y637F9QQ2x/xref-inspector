"""JSON and CSV export: golden output, round trips, strict readers and fuzzing."""

from __future__ import annotations

import json
import random

import pytest

from xref_inspector.core import export
from xref_inspector.core.errors import LimitExceeded, ParseError
from xref_inspector.core.export import (
    CSV_HEADER,
    CSV_HEADER_V1,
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
from xref_inspector.core.models import MAX_ADDRESS, MAX_EXPR_TEXT, NO_FUNCTION, AccessKind, XrefResult

READ, WRITE, ADDR, CALL, DEREF = (
    AccessKind.READ,
    AccessKind.WRITE,
    AccessKind.ADDR_TAKEN,
    AccessKind.CALL,
    AccessKind.DEREF,
)
MAIN = 0x401000

RESULTS = (
    XrefResult(0x401010, MAIN, READ, "eax = [data_404000].d"),
    XrefResult(0x405000, NO_FUNCTION, ADDR, "pointer in data"),
)
TARGET = Target(0x404000, 0x404008, "data_404000")

# An export format version 1 file: the reader keeps accepting it.
GOLDEN_JSON = """{
  "format": "xref-inspector",
  "version": 1,
  "target": {
    "start": "0x404000",
    "length": 8,
    "name": "data_404000"
  },
  "results": [
    {
      "address": "0x401010",
      "function": "0x401000",
      "function_name": "main",
      "access": "READ",
      "expression": "eax = [data_404000].d"
    },
    {
      "address": "0x405000",
      "function": null,
      "function_name": null,
      "access": "ADDR_TAKEN",
      "expression": "pointer in data"
    }
  ]
}
"""


# ------------------------------------------------------------------ writers


GOLDEN_JSON_V2 = """{
  "format": "xref-inspector",
  "version": 2,
  "generator": null,
  "binary": null,
  "target": {
    "kind": "address",
    "start": "0x404000",
    "length": 8,
    "name": "data_404000"
  },
  "search": null,
  "results": [
    {
      "address": "0x401010",
      "function": "0x401000",
      "function_name": "main",
      "access": "READ",
      "offset": null,
      "size": null,
      "field": "",
      "il_level": "",
      "expression": "eax = [data_404000].d"
    },
    {
      "address": "0x405000",
      "function": null,
      "function_name": null,
      "access": "ADDR_TAKEN",
      "offset": null,
      "size": null,
      "field": "",
      "il_level": "",
      "expression": "pointer in data"
    }
  ]
}
"""


def test_json_golden_output():
    assert dumps_json(RESULTS, target=TARGET, names={MAIN: "main"}) == GOLDEN_JSON_V2


def test_json_without_target_and_names():
    document = json.loads(dumps_json(RESULTS))
    assert document["target"] is None
    assert [entry["function_name"] for entry in document["results"]] == [None, None]


def test_json_writer_keeps_unicode_and_order():
    results = [XrefResult(0x20, 0x10, CALL, "call(caf\u00e9_\u65e5\u672c)"), XrefResult(0x10, 0x10, READ, "")]
    text = dumps_json(results, names={0x10: "f\u00fcnc"})
    assert "caf\u00e9_\u65e5\u672c" in text and "f\u00fcnc" in text
    assert [entry["address"] for entry in json.loads(text)["results"]] == ["0x20", "0x10"]


def test_csv_golden_output_rfc4180_and_formula_protection():
    results = [
        XrefResult(0x401010, MAIN, READ, "eax = [data_404000].d", 0, 4, "count", "MLIL"),
        XrefResult(0x401020, MAIN, WRITE, '[x, y] = "q"', 8, 8, "-x", "LLIL data flow"),
        XrefResult(0x401030, MAIN, CALL, "=cmd|calc"),
        XrefResult(0x405000, NO_FUNCTION, ADDR, "pointer in data", il_level="data"),
    ]
    expected = (
        "address,function,function_name,access,offset,size,field,il_level,expression\r\n"
        "0x401010,0x401000,'-main,READ,0x0,4,count,MLIL,eax = [data_404000].d\r\n"
        '0x401020,0x401000,\'-main,WRITE,0x8,8,\'-x,LLIL data flow,"[x, y] = ""q"""\r\n'
        "0x401030,0x401000,'-main,CALL,,,,,'=cmd|calc\r\n"
        "0x405000,,,ADDR_TAKEN,,,,data,pointer in data\r\n"
    )
    assert dumps_csv(results, names={MAIN: "-main"}) == expected


@pytest.mark.parametrize("prefix", ["=", "+", "-", "@", "'"])
def test_csv_protects_formula_prefixes(prefix):
    text = dumps_csv([XrefResult(1, 2, READ, prefix + "SUM(A1)")], names={2: prefix + "name"})
    row = text.splitlines()[1]
    assert f",'{prefix}name," in row and row.endswith(f",'{prefix}SUM(A1)")
    document = loads_csv(text)
    assert document.results[0].il_expr_text == prefix + "SUM(A1)"
    assert document.name_map == {2: prefix + "name"}


def test_writers_clean_names_and_skip_unusable_ones():
    results = [XrefResult(1, 0x10, READ, ""), XrefResult(2, 0x20, READ, ""), XrefResult(3, 0x30, READ, ""), XrefResult(4, NO_FUNCTION, ADDR, "")]
    names = {0x10: "bad\nname\x00", 0x20: "   ", 0x30: 5, NO_FUNCTION: "data"}
    document = loads_json(dumps_json(results, names=names))  # type: ignore[arg-type]
    assert document.name_map == {0x10: "bad name\ufffd"}
    assert loads_csv(dumps_csv(results, names=names)).name_map == {0x10: "bad name\ufffd"}  # type: ignore[arg-type]


def test_writer_argument_errors(monkeypatch):
    with pytest.raises(TypeError):
        dumps_json([("not", "a", "result")])  # type: ignore[list-item]
    with pytest.raises(TypeError):
        dumps_csv(["x"])  # type: ignore[list-item]
    with pytest.raises(TypeError):
        dumps_json(RESULTS, target=(1, 2))  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        dumps_json(RESULTS, names=[(MAIN, "main")])  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        dumps_json(RESULTS, search={"complete": True})  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        dumps_json(RESULTS, binary="file")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        dumps_json(RESULTS, generator=["Xref Inspector", "1"])  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        dumps_json(RESULTS, generator=("bad\nname", "1"))


def test_writers_cut_rows_beyond_the_limit_and_say_so(monkeypatch):
    monkeypatch.setattr(export, "MAX_RESULTS", 1)
    document = loads_json(dumps_json(RESULTS))
    assert document.results == RESULTS[:1]
    assert document.search is not None and document.search.rows_truncated and not document.search.complete
    search = SearchInfo(code_sites=2)
    kept = loads_json(dumps_json(RESULTS, search=search)).search
    assert kept is not None and kept.code_sites == 2 and kept.rows_truncated
    assert loads_csv(dumps_csv(RESULTS)).results == RESULTS[:1]
    metadata = loads_csv_metadata(dumps_csv_metadata(2))
    assert metadata.rows == 1 and metadata.search is not None and metadata.search.rows_truncated
    assert loads_csv_metadata(dumps_csv_metadata(1)).search is None


@pytest.mark.parametrize(
    "fields, error",
    [
        ((5, 5), ValueError),
        ((6, 5), ValueError),
        ((-1, 5), ValueError),
        ((0, MAX_ADDRESS + 2), ValueError),
        ((0, 1, "bad\nname"), ValueError),
        ((0, 1, "x" * 2000), ValueError),
        ((0.0, 1), TypeError),
        ((0, True), TypeError),
        ((0, 1, None), TypeError),
    ],
)
def test_target_validation(fields, error):
    with pytest.raises(error):
        Target(*fields)


def test_target_length():
    assert TARGET.length == 8
    assert Target(MAX_ADDRESS, MAX_ADDRESS + 1).length == 1


# --------------------------------------------------------------- round trips


def test_json_round_trip():
    document = loads_json(dumps_json(RESULTS, target=TARGET, names={MAIN: "main", 0x999: "unused"}))
    assert document == ExportDocument(RESULTS, TARGET, ((MAIN, "main"),))
    assert loads_json(GOLDEN_JSON.encode("utf-8")) == document


def test_csv_round_trip():
    document = loads_csv(dumps_csv(RESULTS, names={MAIN: "main"}))
    assert document == ExportDocument(RESULTS, None, ((MAIN, "main"),))


def test_round_trips_at_the_edges():
    results = (
        XrefResult(0, 0, DEREF, ""),
        XrefResult(MAX_ADDRESS, MAX_ADDRESS, WRITE, "x" * MAX_EXPR_TEXT),
        XrefResult(5, NO_FUNCTION, ADDR, ' "quoted", and, commas '),
    )
    target = Target(MAX_ADDRESS, MAX_ADDRESS + 1, "")
    assert loads_json(dumps_json(results, target=target)) == ExportDocument(results, target)
    assert loads_csv(dumps_csv(results)) == ExportDocument(results)
    assert loads_json(dumps_json([])) == ExportDocument(())
    assert loads_csv(dumps_csv([])) == ExportDocument(())


_TEXT_ALPHABET = "abcXYZ 019,;\"'=+-@|`*_[]<>&\\\u00e9\u65e5\U0001F600"


def _random_text(rng: random.Random, limit: int) -> str:
    return "".join(rng.choice(_TEXT_ALPHABET) for _ in range(rng.randrange(0, limit)))


def _random_results(rng: random.Random) -> tuple[list[XrefResult], dict[int, str]]:
    functions = [NO_FUNCTION, 0, MAX_ADDRESS] + [rng.getrandbits(rng.choice([16, 32, 64])) for _ in range(3)]
    results = [
        XrefResult(rng.getrandbits(rng.choice([8, 32, 64])), rng.choice(functions), rng.choice(list(AccessKind)), _random_text(rng, 30))
        for _ in range(rng.randrange(0, 12))
    ]
    names = {}
    for function in functions:
        name = _random_text(rng, 12).strip()
        if function != NO_FUNCTION and name and " " * 2 not in name and rng.random() < 0.7:
            names[function] = name
    return results, names


def _expected_names(results, names):
    used = {}
    for item in results:
        if item.in_function and item.func_addr in names:
            used[item.func_addr] = names[item.func_addr]
    return tuple(sorted(used.items()))


def test_fuzz_json_round_trip():
    rng = random.Random(42)
    for _ in range(2000):
        results, names = _random_results(rng)
        start = rng.getrandbits(32)
        target = rng.choice([None, Target(start, start + rng.randrange(1, 4096), _random_text(rng, 10).strip())])
        document = loads_json(dumps_json(results, target=target, names=names))
        assert document == ExportDocument(tuple(results), target, _expected_names(results, names))


def test_fuzz_csv_round_trip():
    rng = random.Random(42)
    for _ in range(2000):
        results, names = _random_results(rng)
        text = dumps_csv(results, names=names)
        assert loads_csv(text) == ExportDocument(tuple(results), None, _expected_names(results, names))
        assert loads_csv(text.encode("utf-8")) == loads_csv(text)


# ------------------------------------------------------------- JSON strictness


def _document(**changes):
    document = json.loads(GOLDEN_JSON)
    document.update(changes)
    return document


def _entry(**changes):
    entry = json.loads(GOLDEN_JSON)["results"][0]
    entry.update(changes)
    return _document(results=[entry])


def _without(mapping, key):
    copy = dict(mapping)
    del copy[key]
    return copy


@pytest.mark.parametrize(
    "document",
    [
        [],
        "text",
        _without(_document(), "results"),
        _document(extra=1),
        _document(format="other"),
        _document(format=None),
        _document(version=2),
        _document(version=True),
        _document(version="1"),
        _document(target=[]),
        _document(target={"start": "0x10", "length": 1}),
        _document(target={"start": "0x10", "length": 1, "name": "", "end": "0x11"}),
        _document(target={"start": "16", "length": 1, "name": ""}),
        _document(target={"start": "0x10", "length": 0, "name": ""}),
        _document(target={"start": "0x10", "length": -1, "name": ""}),
        _document(target={"start": "0x10", "length": True, "name": ""}),
        _document(target={"start": "0xffffffffffffffff", "length": 2, "name": ""}),
        _document(target={"start": "0x10", "length": 1, "name": "bad\nname"}),
        _document(target={"start": "0x10", "length": 1, "name": None}),
        _document(results={}),
        _document(results=["entry"]),
        _entry(extra=1),
        _without(_entry(), "results"),
        _entry(address="401010"),
        _entry(address="0x"),
        _entry(address="0x10000000000000000"),
        _entry(address=4198416),
        _entry(address=" 0x401010"),
        _entry(function="main"),
        _entry(function=None, function_name="main"),
        _entry(function_name=""),
        _entry(function_name=5),
        _entry(function_name="bad\x00"),
        _entry(access="read"),
        _entry(access="JUMP"),
        _entry(access=None),
        _entry(expression=None),
        _entry(expression=["x"]),
        _entry(expression="line\nbreak"),
        _entry(expression="x" * (MAX_EXPR_TEXT + 1)),
    ],
)
def test_json_reader_rejects_malformed_documents(document):
    with pytest.raises(ParseError):
        loads_json(json.dumps(document))


def test_json_reader_rejects_conflicting_function_names():
    document = json.loads(dumps_json(RESULTS[:1] * 2, names={MAIN: "main"}))
    document["results"][1]["function_name"] = "other"
    with pytest.raises(ParseError):
        loads_json(json.dumps(document))
    document["results"][1]["function_name"] = None  # unnamed entries next to named ones are fine
    assert loads_json(json.dumps(document)).name_map == {MAIN: "main"}


def test_json_reader_accepts_uppercase_hex_and_bom():
    text = GOLDEN_JSON.replace('"0x401010"', '"0X401010"')
    assert loads_json(text).results[0].addr == 0x401010
    assert loads_json(b"\xef\xbb\xbf" + GOLDEN_JSON.encode()).results == RESULTS
    assert loads_json("\ufeff" + GOLDEN_JSON).results == RESULTS
    assert loads_json(bytearray(GOLDEN_JSON.encode())).results == RESULTS
    assert loads_json(memoryview(GOLDEN_JSON.encode())).results == RESULTS


@pytest.mark.parametrize(
    "text, error",
    [
        ("", ParseError),
        ("{", ParseError),
        ("not json", ParseError),
        (GOLDEN_JSON[:-10], ParseError),
        (GOLDEN_JSON.replace('"version": 1', '"version": 1.0'), ParseError),
        (GOLDEN_JSON.replace('"version": 1', '"version": NaN'), ParseError),
        (GOLDEN_JSON.replace('"version": 1', '"version": Infinity'), ParseError),
        (GOLDEN_JSON.replace('"version": 1', '"version": 1e0'), ParseError),
        (GOLDEN_JSON.replace('"version": 1', '"version": 1' + "0" * 30), LimitExceeded),
        (GOLDEN_JSON.replace('"version": 1,', '"version": 1, "version": 1,'), ParseError),
        ("[" * 50 + "]" * 50, LimitExceeded),
        ('{"a": "' + "[" * 100 + '"}', ParseError),
        ('{"x": "\\"[[[[[[[[[[[["}', ParseError),
    ],
)
def test_json_reader_text_level_defects(text, error):
    with pytest.raises(error):
        loads_json(text)


def test_json_reader_input_limits(monkeypatch):
    with pytest.raises(LimitExceeded):
        loads_json(b" " * (export.MAX_INPUT_BYTES + 1))
    with pytest.raises(LimitExceeded):
        loads_json(" " * (export.MAX_INPUT_BYTES + 1))
    with pytest.raises(LimitExceeded):
        loads_json("[" + "0," * (export._MAX_JSON_TOKENS + 1) + "0]")
    with pytest.raises(ParseError):
        loads_json(b"\xff\xfe{}")
    with pytest.raises(ParseError):
        loads_json('{"format": "xref-inspector", "version": 1, "target": null, "results": [], "x": "\ud800"}')
    with pytest.raises(TypeError):
        loads_json(123)  # type: ignore[arg-type]
    monkeypatch.setattr(export, "MAX_RESULTS", 1)
    with pytest.raises(LimitExceeded):
        loads_json(json.dumps(_document(results=json.loads(GOLDEN_JSON)["results"] * 2)))


# -------------------------------------------------------------- CSV strictness

HEADER = ",".join(CSV_HEADER_V1) + "\r\n"


@pytest.mark.parametrize(
    "text",
    [
        "",
        "address,function,access,expression\r\n",
        "Address,function,function_name,access,expression\r\n",
        HEADER + "0x1,,,READ\r\n",
        HEADER + "0x1,,,READ,x,extra\r\n",
        HEADER + "1,,,READ,x\r\n",
        HEADER + "0x1,main,,READ,x\r\n",
        HEADER + "0x1,,name,READ,x\r\n",
        HEADER + "0x1,0x2,,read,x\r\n",
        HEADER + "0x1,0x2,,,x\r\n",
        HEADER + '0x1,0x2,,READ,"unterminated\r\n',
        HEADER + '0x1,0x2,,READ,"a"b\r\n',
        HEADER + "0x1,0x2,,READ,x\x00y\r\n",
        HEADER + '0x1,0x2,,READ,"two\r\nlines"\r\n',
        HEADER + "0x1,0x2,,READ," + "x" * (MAX_EXPR_TEXT + 1) + "\r\n",
        HEADER + "0x1,0x2,,READ," + "x" * 200_000 + "\r\n",
        HEADER + "0x1,0x2,a,READ,x\r\n0x3,0x2,b,READ,y\r\n",
        HEADER + "0x1,0x2,bad\u202ename,READ,x\r\n",
    ],
)
def test_csv_reader_rejects_malformed_files(text):
    with pytest.raises(ParseError):
        loads_csv(text)


def test_csv_reader_tolerates_blank_lines_lf_and_bom():
    text = "\ufeff" + HEADER.replace("\r\n", "\n") + "\n0x1,0x2,main,READ,x\n\n0x3,,,ADDR_TAKEN,y\n"
    document = loads_csv(text)
    assert document == ExportDocument(
        (XrefResult(1, 2, READ, "x"), XrefResult(3, NO_FUNCTION, ADDR, "y")), None, ((2, "main"),)
    )
    assert loads_csv(b"\xef\xbb\xbf" + text[1:].encode()) == document


def test_csv_reader_unprotects_hand_written_quotes():
    assert loads_csv(HEADER + "0x1,0x2,'main,READ,'x\r\n").results[0].il_expr_text == "x"
    assert loads_csv(HEADER + "0x1,0x2,',READ,''\r\n") == ExportDocument((XrefResult(1, 2, READ, "'"),))


def test_csv_reader_limits(monkeypatch):
    with pytest.raises(LimitExceeded):
        loads_csv(b"a" * (export.MAX_INPUT_BYTES + 1))
    with pytest.raises(ParseError):
        loads_csv(b"\xc3\x28")
    with pytest.raises(TypeError):
        loads_csv(None)  # type: ignore[arg-type]
    monkeypatch.setattr(export, "MAX_RESULTS", 2)
    loads_csv(HEADER + "0x1,,,READ,\r\n" * 2)
    with pytest.raises(LimitExceeded):
        loads_csv(HEADER + "0x1,,,READ,\r\n" * 3)


# ------------------------------------------------------------------- fuzzing


def _mutate(rng: random.Random, data: bytes) -> bytes:
    raw = bytearray(data)
    for _ in range(rng.randrange(1, 6)):
        action = rng.randrange(5)
        if action == 0 and raw:
            raw[rng.randrange(len(raw))] = rng.getrandbits(8)
        elif action == 1 and raw:
            del raw[rng.randrange(len(raw)) :]
        elif action == 2:
            position = rng.randrange(len(raw) + 1)
            raw[position:position] = rng.choice([b"{", b"}", b"[", b"]", b'"', b",", b"\\", b"\x00", b"\xff", b"0x", b"null", b"\r\n"])
        elif action == 3 and raw:
            start = rng.randrange(len(raw))
            raw[start : start + rng.randrange(1, 8)] = b""
        else:
            position = rng.randrange(len(raw) + 1)
            raw[position:position] = bytes(rng.getrandbits(8) for _ in range(rng.randrange(1, 6)))
    return bytes(raw)


def test_fuzz_json_reader_only_raises_parse_errors():
    rng = random.Random(42)
    seed = dumps_json(RESULTS, target=TARGET, names={MAIN: "main"}).encode()
    accepted = 0
    for _ in range(3000):
        data = _mutate(rng, seed) if rng.random() < 0.8 else bytes(rng.getrandbits(8) for _ in range(rng.randrange(0, 80)))
        try:
            document = loads_json(data)
        except ParseError:
            continue
        accepted += 1
        assert isinstance(document, ExportDocument)
        assert loads_json(dumps_json(document.results, target=document.target, names=document.name_map)) == document
    assert accepted > 0


def test_fuzz_csv_reader_only_raises_parse_errors():
    rng = random.Random(42)
    seed = dumps_csv(RESULTS + (XrefResult(0x1, MAIN, WRITE, '"x", =y'),), names={MAIN: "main"}).encode()
    accepted = 0
    for _ in range(3000):
        data = _mutate(rng, seed) if rng.random() < 0.8 else bytes(rng.getrandbits(8) for _ in range(rng.randrange(0, 80)))
        try:
            document = loads_csv(data)
        except ParseError:
            continue
        accepted += 1
        assert loads_csv(dumps_csv(document.results, names=document.name_map)) == document
    assert accepted > 0


def test_fuzz_json_reader_with_random_structures():
    rng = random.Random(42)

    def value(depth):
        choice = rng.randrange(8)
        if depth > 3 or choice == 0:
            return rng.choice([None, True, 0, -1, 1 << 70, "0x10", "READ", "", "x\ny"])
        if choice < 4:
            return [value(depth + 1) for _ in range(rng.randrange(0, 4))]
        keys = ["format", "version", "target", "results", "address", "function", "function_name", "access", "expression", "start", "length", "name", "zzz"]
        return {rng.choice(keys): value(depth + 1) for _ in range(rng.randrange(0, 6))}

    for _ in range(2500):
        document = value(0)
        if isinstance(document, dict) and rng.random() < 0.5:
            document.update({"format": "xref-inspector", "version": 1})
        try:
            loads_json(json.dumps(document))
        except ParseError:
            pass


def _peak_memory(func):
    import tracemalloc

    tracemalloc.start()
    try:
        func()
    finally:
        peak = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
    return peak


def test_loads_csv_rejects_a_huge_line_before_building_it():
    # Regression: one line of millions of commas made csv build a huge row first.
    text = ",".join(CSV_HEADER) + "\r\n" + "," * 4_000_000

    def load():
        with pytest.raises(LimitExceeded, match="line"):
            loads_csv(text)

    assert _peak_memory(load) < 8 * 1024 * 1024
    long_row = ",".join(CSV_HEADER) + "\r\n" + "0x1," * (export.CSV_LINE_WINDOW // 2) + "\r\n"
    with pytest.raises(LimitExceeded):
        loads_csv(long_row)
