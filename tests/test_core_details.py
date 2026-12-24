"""Field layouts, enum forms and exports, offset filters, per-field/function summaries, ledger v2, new report parts."""

from __future__ import annotations

import json

import pytest

from xref_inspector.core.enum_export import (
    ENUM_CSV_HEADER,
    EnumExport,
    dumps_enum_csv,
    dumps_enum_json,
    loads_enum_csv,
    loads_enum_json,
)
from xref_inspector.core import enum_export
from xref_inspector.core.enum_xref import (
    FORM_BIT,
    FORM_CLEAR,
    FORM_COMPOSITE,
    DisplayKind,
    EnumMatch,
    EnumMatcher,
    find_enum_member_uses,
    scan_enum_constants,
)
from xref_inspector.core.errors import LimitExceeded, ParseError
from xref_inspector.core.export import Target
from xref_inspector.core.filters import (
    OffsetFilter,
    XrefFilter,
    field_counts,
    filter_xrefs,
    function_counts,
    parse_offset_filter,
    sort_xrefs,
)
from xref_inspector.core.layout import FieldInfo, Layout, Member, field_at, field_label
from xref_inspector.core.ledger import COLOR_NAMES, HighlightEntry, HighlightLedger
from xref_inspector.core.models import ACCESS_KINDS, NO_FUNCTION, AccessKind, XrefResult
from xref_inspector.core.report import (
    MAX_SUMMARY_ROWS,
    EnumReport,
    XrefReport,
    display_label,
    form_label,
    plural,
    render_enum_markdown,
    render_enum_text,
    render_xref_markdown,
    render_xref_text,
)

R, W, A, C, U = AccessKind.READ, AccessKind.WRITE, AccessKind.ADDR_TAKEN, AccessKind.CALL, AccessKind.UNKNOWN

# ------------------------------------------------------------------- layouts

INT4, INT2, INT8 = Layout(4), Layout(2), Layout(8)
INNER = Layout(4, (Member("x", 0, INT2), Member("y", 2, INT2)))
NAME = Layout(8, (Member("name", 0, INT4), Member("id", 4, INT4)))
CONFIG = Layout(
    0x30,
    (
        Member("magic", 0, INT4),
        Member("inner", 4, INNER),
        Member("items", 8, Layout(16, element=NAME, count=2)),
        Member("timeout", 0x18, INT8),
        Member("", 0x20, INT4),
    ),
)


@pytest.mark.parametrize(
    "offset, size, path",
    [
        (0, None, "magic"),
        (0, 4, "magic"),
        (2, 1, "magic+0x2"),
        (4, 2, "inner.x"),
        (6, None, "inner.y"),
        (4, 4, "inner"),  # wider than one member: the enclosing structure
        (8, 4, "items[0].name"),
        (0x14, 4, "items[1].id"),
        (0x10, 8, "items[1]"),
        (8, 16, "items"),
        (0x18, 8, "timeout"),
        (0x1C, 4, "timeout+0x4"),
        (0x20, 4, "field_20"),
        (0x24, 4, ""),  # padding
        (0, 0x30, ""),  # the whole variable
        (0x40, None, ""),
        (-1, None, ""),
        ("4", None, ""),
    ],
)
def test_field_labels(offset, size, path):
    assert field_label(CONFIG, offset, size) == path


def test_field_at_and_unions():
    assert field_at(CONFIG, 0x14) == FieldInfo("items[1].id", 0x14, 0x18)
    assert field_at(None, 0) is None
    union = Layout(8, (Member("as_int", 0, INT8), Member("as_short", 0, INT2)))
    assert field_label(union, 0, 2) == "as_int"
    assert field_label(Layout(4), 0) == ""  # a scalar has no fields
    array = Layout(12, element=INT4, count=3)
    assert field_label(array, 8) == "[2]" and field_label(array, 12) == ""
    empty_array = Layout(0, element=Layout(0), count=5)
    assert not empty_array.is_array and field_label(empty_array, 0) == ""
    with pytest.raises(TypeError):
        field_at("layout", 0)  # type: ignore[arg-type]
    deep = INT4
    for index in range(40):
        deep = Layout(4, (Member(f"m{index}", 0, deep),))
    assert field_label(deep, 0).count(".") == 31  # cut at MAX_LAYOUT_DEPTH


@pytest.mark.parametrize(
    "build, error",
    [
        (lambda: Member("a\nb", 0, INT4), ValueError),
        (lambda: Member("a", -1, INT4), ValueError),
        (lambda: Member("a", 0, "int"), TypeError),
        (lambda: Layout(-1), ValueError),
        (lambda: Layout(4, [Member("a", 0, INT4)]), TypeError),
        (lambda: Layout(4, element="int", count=1), TypeError),
        (lambda: Layout(4, count=-1), ValueError),
        (lambda: Layout(4, (Member("a", 0, INT4),), element=INT4, count=1), ValueError),
    ],
)
def test_layout_validation(build, error):
    with pytest.raises(error):
        build()


# --------------------------------------------------------------- enum forms

PROT = {"PROT_READ": 1, "PROT_WRITE": 2, "PROT_EXEC": 4, "PROT_SEM": 8, "PROT_RW": 3}


def test_cleared_masks_and_bit_tests():
    matcher = EnumMatcher(4, PROT, width=4)
    assert matcher.classify(0xFFFFFFFB, FORM_CLEAR) == ("~(PROT_EXEC)", FORM_CLEAR)
    assert matcher.classify(-5, FORM_CLEAR) == ("~(PROT_EXEC)", FORM_CLEAR)  # the same mask, sign-extended
    assert matcher.classify(0xFFFFFFF3, FORM_CLEAR) == ("~(PROT_EXEC|PROT_SEM)", FORM_CLEAR)
    assert matcher.classify(0xFFFFFFFE, FORM_CLEAR) is None  # clears PROT_READ only
    assert matcher.classify(0xFFFFFFFB) is None  # as a plain constant it is not a use
    assert matcher.classify(4, FORM_BIT) == ("PROT_EXEC", FORM_BIT)
    plain = EnumMatcher(1, {"A": 1, "B": 2, "C": 3})
    assert not plain.flags and plain.classify(0xFFFFFFFFFFFFFFFE, FORM_CLEAR) is None  # only for flag enumerations
    with pytest.raises(ValueError):
        matcher.classify(4, FORM_COMPOSITE)
    with pytest.raises(ValueError):
        matcher.label_for(4, "maybe")


def test_composite_members():
    off = EnumMatcher(1, PROT, width=4)
    assert off.label_for(3) is None
    on = EnumMatcher(1, PROT, width=4, composites=True)
    assert on.classify(3) == ("PROT_RW (= PROT_READ|PROT_WRITE)", FORM_COMPOSITE)
    assert on.classify(7) == ("PROT_READ|PROT_WRITE|PROT_EXEC", "")  # single bits are preferred
    assert on.classify(2) is None  # PROT_WRITE does not contain PROT_READ
    lonely = EnumMatcher(1, {"A": 1, "B": 2, "AB": 3, "ABC": 7}, flags=True, composites=True)
    assert lonely.classify(7) == ("ABC", FORM_COMPOSITE)  # no other members make up 7
    no_parts = EnumMatcher(1, {"A": 1, "WIDE": 0x81}, flags=True, composites=True)
    assert no_parts.classify(0x81) == ("WIDE", FORM_COMPOSITE)
    with pytest.raises(TypeError):
        EnumMatcher(1, PROT, composites="yes")  # type: ignore[arg-type]


def test_all_members_mode():
    matcher = EnumMatcher(None, {"NONE": 0, **PROT}, width=4)
    assert matcher.any_member and matcher.target is None
    assert matcher.label_for(0) is None  # zero members would match every zeroed register
    assert matcher.label_for(3) == "PROT_RW"
    assert matcher.label_for(5) == "PROT_READ|PROT_EXEC"
    assert matcher.label_for(0x10) is None
    assert matcher.classify(0xFFFFFFFE, FORM_CLEAR) == ("~(PROT_READ)", FORM_CLEAR)  # and eax, ~1 clears PROT_READ
    plain = EnumMatcher(None, {"RED": 0, "GREEN": 1, "BLUE": 2})
    assert plain.label_for(1) == "GREEN" and plain.label_for(3) is None
    assert find_enum_member_uses(None, PROT, [(0x10, 1), (0x20, 6), (0x30, 0x40)]) == [(0x10, "PROT_READ"), (0x20, "PROT_WRITE|PROT_EXEC")]


def test_scan_accepts_forms_and_deduplicates_per_form():
    constants = [(0x10, 0xFFFFFFFB, FORM_CLEAR), (0x10, 0xFFFFFFFB), (0x20, 4, FORM_BIT), (0x20, 4), (0x30, 4, "bogus"), (0x40, 3)]
    scan = scan_enum_constants(4, PROT, constants, width=4, composites=True)
    assert [(match.addr, match.label, match.form) for match in scan.matches] == [
        (0x10, "~(PROT_EXEC)", FORM_CLEAR),
        (0x20, "PROT_EXEC", ""),
        (0x20, "PROT_EXEC", FORM_BIT),
    ]
    assert scan.skipped == 1 and scan.max_results > 0
    overrides = {(0x20, 4): None}
    assert len(scan_enum_constants(4, PROT, [(0x20, 4)], width=4, overrides=overrides).matches) == 1  # type: ignore[arg-type]


# --------------------------------------------------------------- enum export

MATCHES = (
    EnumMatch(0x401000, 3, "FLAG_A|FLAG_B", DisplayKind.ENUM),
    EnumMatch(0x401010, 0xFFFFFFFE, "~(FLAG_A)", DisplayKind.DEFAULT, FORM_CLEAR),
    EnumMatch(0x405000, 1, "=FLAG_A", DisplayKind.NUMERIC),
)
FUNCTIONS = {0x401000: 0x400F00, 0x401010: 0x400F00}
NAMES = {0x400F00: "-main"}


def test_enum_json_round_trip():
    text = dumps_enum_json(
        MATCHES,
        enum_name="Flags",
        member="FLAG_A",
        value=1,
        functions=FUNCTIONS,
        names=NAMES,
        data_addresses={0x405000},
        complete=False,
        notes=("Scanned 3 instructions.",),
        generator=("Xref Inspector", "1.1.5"),
    )
    document = loads_enum_json(text)
    assert document == EnumExport(
        MATCHES,
        ((0x401000, 0x400F00), (0x401010, 0x400F00)),
        ((0x400F00, "-main"),),
        frozenset({0x405000}),
        "Flags",
        "FLAG_A",
        1,
        False,
        ("Scanned 3 instructions.",),
        ("Xref Inspector", "1.1.5"),
    )
    raw = json.loads(text)
    assert raw["matches"][2] == {
        "address": "0x405000",
        "function": None,
        "function_name": None,
        "in_data": True,
        "constant": "0x1",
        "form": "",
        "display": "numeric",
        "label": "=FLAG_A",
    }
    all_members = loads_enum_json(dumps_enum_json((), enum_name="Flags"))
    assert all_members.member == "" and all_members.value is None and all_members.complete and all_members.generator is None


def test_enum_csv_round_trip_and_formula_protection():
    text = dumps_enum_csv(MATCHES, functions=FUNCTIONS, names=NAMES, data_addresses={0x405000}, enum_name="ignored")
    lines = text.split("\r\n")
    assert lines[0] == ",".join(ENUM_CSV_HEADER)
    assert lines[1] == "0x401000,0x400f00,'-main,false,0x3,,enum,FLAG_A|FLAG_B"
    assert lines[3] == "0x405000,,,true,0x1,,numeric,'=FLAG_A"
    document = loads_enum_csv(text)
    assert document.matches == MATCHES and document.data_addresses == frozenset({0x405000})
    assert document.names == ((0x400F00, "-main"),)
    assert loads_enum_csv(text.encode()) == document


def test_enum_writers_validate_their_input(monkeypatch):
    with pytest.raises(TypeError):
        dumps_enum_json(["x"], enum_name="E")  # type: ignore[list-item]
    with pytest.raises(TypeError):
        dumps_enum_json(MATCHES, enum_name="E", functions=[(1, 2)])  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        dumps_enum_json(MATCHES, enum_name="E", value=-1)
    with pytest.raises(TypeError):
        dumps_enum_json(MATCHES, enum_name="E", generator="x")  # type: ignore[arg-type]
    monkeypatch.setattr(enum_export, "MAX_ENUM_ROWS", 2)
    with pytest.raises(LimitExceeded):
        dumps_enum_csv(MATCHES)
    bogus = loads_enum_json(dumps_enum_json(MATCHES[:1], enum_name="E", functions={0x401000: -5}))
    assert bogus.functions == ()  # an impossible function address is dropped


def _enum_doc(**changes):
    document = json.loads(dumps_enum_json(MATCHES, enum_name="Flags", member="FLAG_A", value=1, functions=FUNCTIONS, names=NAMES, data_addresses={0x405000}))
    document.update(changes)
    return document


def _enum_match(**changes):
    document = _enum_doc()
    document["matches"][0].update(changes)
    return document


@pytest.mark.parametrize(
    "document",
    [
        [],
        _enum_doc(format="xref-inspector"),
        _enum_doc(version=2),
        _enum_doc(version=True),
        _enum_doc(extra=1),
        _enum_doc(generator=["a", "b"]),
        _enum_doc(generator={"name": "a"}),
        _enum_doc(enum={"name": "E"}),
        _enum_doc(enum={"name": "E", "member": "", "value": "1"}),
        _enum_doc(enum={"name": "E\n", "member": "", "value": None}),
        _enum_doc(complete="yes"),
        _enum_doc(notes="x"),
        _enum_doc(notes=["x"] * 70),
        _enum_doc(notes=[5]),
        _enum_doc(matches={}),
        _enum_match(extra=1),
        _enum_match(address="401000"),
        _enum_match(function="main"),
        _enum_match(function_name=5),
        _enum_match(in_data="no"),
        _enum_match(in_data=True),  # a match in data with a function
        _enum_match(constant=3),
        _enum_match(form="mask"),
        _enum_match(display="enumeration"),
        _enum_match(display=None),
        _enum_match(label=""),
        _enum_match(label="a\nb"),
        _enum_match(function=None),  # a name without a function
    ],
)
def test_enum_json_reader_rejects_malformed_documents(document):
    with pytest.raises(ParseError):
        loads_enum_json(json.dumps(document))


def test_enum_json_reader_rejects_conflicting_names_and_limits(monkeypatch):
    document = _enum_doc()
    document["matches"][1]["function_name"] = "other"
    with pytest.raises(ParseError):
        loads_enum_json(json.dumps(document))
    monkeypatch.setattr(enum_export, "MAX_ENUM_ROWS", 1)
    with pytest.raises(LimitExceeded):
        loads_enum_json(json.dumps(_enum_doc()))


ENUM_HEADER = ",".join(ENUM_CSV_HEADER) + "\r\n"


@pytest.mark.parametrize(
    "text",
    [
        "",
        "address,function\r\n",
        ENUM_HEADER + "0x1,,,false,0x1,,default\r\n",
        ENUM_HEADER + "0x1,,,maybe,0x1,,default,A\r\n",
        ENUM_HEADER + "0x1,,,false,1,,default,A\r\n",
        ENUM_HEADER + "0x1,0x2,,true,0x1,,default,A\r\n",
        ENUM_HEADER + "0x1,,,false,0x1,mask,default,A\r\n",
        ENUM_HEADER + "0x1,,,false,0x1,,default,\r\n",
        ENUM_HEADER + "0x1,,name,false,0x1,,default,A\r\n",
        ENUM_HEADER + '0x1,,,false,0x1,,default,"A\r\n',
        ENUM_HEADER + "0x1,,,false,0x1,,default,A\x00\r\n",
    ],
)
def test_enum_csv_reader_rejects_malformed_files(text):
    with pytest.raises(ParseError):
        loads_enum_csv(text)


def test_enum_csv_reader_limits(monkeypatch):
    assert loads_enum_csv(ENUM_HEADER + "\r\n0x1,,,false,0x1,,default,A\r\n").matches == (EnumMatch(1, 1, "A"),)
    monkeypatch.setattr(enum_export, "MAX_ENUM_ROWS", 1)
    with pytest.raises(LimitExceeded):
        loads_enum_csv(ENUM_HEADER + "0x1,,,false,0x1,,default,A\r\n" * 2)


# ------------------------------------------------------------ offset filters

ROWS = (
    XrefResult(0x401010, 0x401000, W, "[config+0x18].q = 5", 0x18, 8, "timeout", "MLIL"),
    XrefResult(0x401020, 0x401000, R, "eax = [config+6].w", 6, 2, "inner.y", "MLIL"),
    XrefResult(0x401030, 0x402000, R, "eax = [config+0x10].d", 0x10, 4, "items[1].name", "LLIL"),
    XrefResult(0x401040, 0x402000, U, "mov eax, [ebx+0x10]", il_level="disassembly"),
    XrefResult(0x405000, NO_FUNCTION, A, "pointer in data: table", 0x1A, None, "timeout+0x2", "data"),
)


@pytest.mark.parametrize(
    "text, expected",
    [
        ("", OffsetFilter()),
        ("0x18", OffsetFilter(((0x18, 0x18),))),
        ("24, 0x10-0x17, timeout", OffsetFilter(((24, 24), (0x10, 0x17)), ("timeout",))),
        ("0x10 - 0x17", OffsetFilter(((0x10, 0x17),))),
        ("inner, inner, 0x1,0x1", OffsetFilter(((1, 1),), ("inner",))),
        (" , items[1]", OffsetFilter((), ("items[1]",))),
    ],
)
def test_parse_offset_filter(text, expected):
    assert parse_offset_filter(text) == expected


@pytest.mark.parametrize(
    "text, error",
    [
        ("0x", ParseError),
        ("0xZZ", ParseError),
        ("0x10-", ParseError),
        ("0x10-0x8", ParseError),
        ("1" * 21, ParseError),
        ("18446744073709551616", ParseError),
        ("a b", ParseError),
        ("x\ty", ParseError),
        ("x" * 5000, LimitExceeded),
        (",".join(str(n) for n in range(300)), LimitExceeded),
    ],
)
def test_parse_offset_filter_rejects(text, error):
    with pytest.raises(error):
        parse_offset_filter(text)
    with pytest.raises(TypeError):
        parse_offset_filter(None)  # type: ignore[arg-type]


def test_offset_filter_matches_offsets_and_fields():
    by_offset = parse_offset_filter("0x10-0x18")
    assert [row.addr for row in ROWS if by_offset.matches(row)] == [0x401010, 0x401030]
    by_field = parse_offset_filter("timeout, items")
    assert [row.addr for row in ROWS if by_field.matches(row)] == [0x401010, 0x401030, 0x405000]
    assert parse_offset_filter("inner").matches(ROWS[1]) and not parse_offset_filter("inn").matches(ROWS[1])
    assert OffsetFilter().matches(ROWS[3])
    assert by_offset.describe() == "0x10-0x18" and parse_offset_filter("0x1, x").describe() == "0x1, x"


def test_filter_xrefs_by_offset_text_and_resolution():
    assert filter_xrefs(ROWS, None, offsets=parse_offset_filter("timeout")) == [ROWS[0], ROWS[4]]
    assert filter_xrefs(ROWS, None, text="EAX") == [ROWS[1], ROWS[2], ROWS[3]]
    assert filter_xrefs(ROWS, None, unresolved_only=True) == [ROWS[3]]
    assert filter_xrefs(ROWS, {R}, {0x402000}, text="config") == [ROWS[2]]
    for kwargs in ({"offsets": "0x10"}, {"text": None}, {"unresolved_only": 1}):
        with pytest.raises(TypeError):
            filter_xrefs(ROWS, None, **kwargs)  # type: ignore[arg-type]


def test_xref_filter():
    assert not XrefFilter().active and XrefFilter().apply(ROWS) == list(ROWS)
    everything = XrefFilter(
        frozenset({R, W}), frozenset({0x401000}), ("main",), parse_offset_filter("0x18"), "q", False
    )
    assert everything.active and everything.apply(ROWS) == [ROWS[0]]
    assert everything.describe() == [
        "Access kinds shown: READ, WRITE",
        "Functions: main",
        "Offsets and fields: 0x18",
        "Expression contains: q",
    ]
    unlabelled = XrefFilter(functions=frozenset({0x402000, 0x401000}), unresolved_only=True)
    assert unlabelled.describe() == ["Functions: 0x401000, 0x402000", "Only references the IL could not resolve"]
    assert XrefFilter(kinds=frozenset()).describe() == ["Access kinds shown: none"]


def test_counts_per_function_and_field():
    per_function = function_counts(ROWS)
    assert per_function[0x401000][W] == 1 and per_function[0x401000][R] == 1
    assert per_function[0x402000][U] == 1 and per_function[NO_FUNCTION][A] == 1
    assert set(per_function[0x401000]) == set(ACCESS_KINDS)
    per_field = field_counts(ROWS)
    assert list(per_field) == ["timeout", "inner.y", "items[1].name", "timeout+0x2"]
    with pytest.raises(TypeError):
        function_counts(["x"])  # type: ignore[list-item]
    with pytest.raises(TypeError):
        field_counts(["x"])  # type: ignore[list-item]


def test_sort_by_function_name():
    names = {0x401000: "zeta", 0x402000: "Alpha"}
    ordered = sort_xrefs(ROWS, "function", names=names)
    assert [row.addr for row in ordered] == [0x401030, 0x401040, 0x401010, 0x401020, 0x405000]
    unnamed_first = sort_xrefs(ROWS, "function", names={0x402000: "Alpha"})
    assert [row.func_addr for row in unnamed_first][:2] == [0x401000, 0x401000]
    assert sort_xrefs(ROWS, "func") == sort_xrefs(ROWS, "function", names={})
    with pytest.raises(TypeError):
        sort_xrefs(ROWS, "function", names=[(1, "a")])  # type: ignore[arg-type]
    same_site = [XrefResult(1, 2, R, "x", 8), XrefResult(1, 2, R, "x", 0), XrefResult(1, 2, R, "x")]
    assert [row.offset for row in sort_xrefs(same_site)] == [None, 0, 8]


# -------------------------------------------------------------------- ledger


def test_ledger_entries_record_the_architecture():
    ledger = HighlightLedger.of([HighlightEntry(1, 2, "RedHighlightColor", "thumb2")])
    assert HighlightLedger.from_json(ledger.to_json()) == ledger
    assert '"thumb2"' in ledger.to_json()
    v1 = '{"format":"xref-inspector-highlights","version":1,"entries":[["0x1","0x2","RedHighlightColor"]]}'
    assert HighlightLedger.from_json(v1).entries == (HighlightEntry(1, 2, "RedHighlightColor", ""),)
    for bad in (
        '{"format":"xref-inspector-highlights","version":1,"entries":[["0x1","0x2","RedHighlightColor","x86"]]}',
        '{"format":"xref-inspector-highlights","version":2,"entries":[["0x1","0x2","RedHighlightColor"]]}',
        '{"format":"xref-inspector-highlights","version":2,"entries":[["0x1","0x2","RedHighlightColor",5]]}',
        '{"format":"xref-inspector-highlights","version":2,"entries":[["0x1","0x2","RedHighlightColor","a\\tb"]]}',
        '{"format":"xref-inspector-highlights","version":3,"entries":[]}',
    ):
        with pytest.raises(ParseError):
            HighlightLedger.from_json(bad)
    with pytest.raises(TypeError):
        HighlightEntry(1, 2, "RedHighlightColor", None)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        HighlightEntry(1, 2, "RedHighlightColor", "x" * 65)
    assert COLOR_NAMES[AccessKind.WRITE] == "red" and COLOR_NAMES[AccessKind.UNKNOWN] == "magenta"


# -------------------------------------------------------------------- reports


def test_plural():
    assert plural(1, "use") == "1 use" and plural(0, "use") == "0 uses" and plural(2, "match", "matches") == "2 matches"


def test_wide_targets_show_offsets_fields_and_a_field_summary():
    report = XrefReport(
        target=Target(0x404000, 0x404030, "config"),
        results=ROWS,
        counts={W: 1, R: 2, U: 1, A: 1},
        names={0x401000: "main", 0x402000: "helper"},
        code_sites=4,
        data_sites=1,
    )
    markdown = render_xref_markdown(report)
    assert "5 referencing sites: 4 instructions and 1 pointer in data." in markdown
    assert "## Accesses per field" in markdown and "## Accesses per function" in markdown
    field_rows = [line for line in markdown.splitlines() if line.startswith("| inner.y") or line.startswith("| timeout")]
    assert field_rows[0].startswith("| inner.y |")  # ordered by offset
    assert "| [0x401020](binaryninja://?expr=0x401020) | main | READ | 0x6 | 2 | inner.y | MLIL | `eax = [config+6].w` |" in markdown
    assert "| helper | 1 | 0 | 0 | 0 | 1 | 2 |" in markdown
    text = render_xref_text(report)
    assert "Accesses per field:" in text and "Offset  Size  Field" in text
    assert "0x401020  main           READ        0x6     2     inner.y" in text


def test_sites_line_mentions_several_kinds_per_instruction():
    rows = (XrefResult(1, 2, W, "x", 0), XrefResult(1, 2, R, "x", 0))
    report = XrefReport(target=Target(0x10, 0x11), results=rows, counts={W: 1, R: 1}, code_sites=1, data_sites=0)
    assert "1 referencing site: 1 instruction and 0 pointers in data. An instruction can access the target in several ways" in render_xref_markdown(report)
    assert "referencing site" not in render_xref_markdown(XrefReport(target=Target(0x10, 0x11), results=rows, counts={W: 1, R: 1}))


def test_type_field_target_line():
    report = XrefReport(target=Target(0x18, 0x20, "Config.timeout", "type-field"), results=(), counts={})
    assert "Target: type field Config.timeout at offset 0x18 (8 bytes)" in render_xref_markdown(report)
    assert render_xref_text(report).startswith("References to type field Config.timeout at offset 0x18 (8 bytes)")


def test_summaries_are_capped():
    rows = tuple(XrefResult(n, 0x1000 + n, R, "") for n in range(MAX_SUMMARY_ROWS + 5))
    report = XrefReport(target=Target(0x10, 0x11), results=rows, counts={R: len(rows)})
    assert f"Only the first {MAX_SUMMARY_ROWS} of {MAX_SUMMARY_ROWS + 5} entries are shown." in render_xref_markdown(report)
    assert f"Only the first {MAX_SUMMARY_ROWS} of {MAX_SUMMARY_ROWS + 5} entries are shown." in render_xref_text(report)


def test_enum_report_forms_data_and_all_members():
    report = EnumReport(
        enum_name="Prot",
        member="",
        value=None,
        matches=(
            EnumMatch(0x10, 0xFFFFFFFB, "~(PROT_EXEC)", DisplayKind.DEFAULT, FORM_CLEAR),
            EnumMatch(0x20, 4, "PROT_EXEC", DisplayKind.NUMERIC, FORM_BIT),
            EnumMatch(0x30, 3, "PROT_RW (= PROT_READ|PROT_WRITE)", DisplayKind.DEFAULT, FORM_COMPOSITE),
            EnumMatch(0x405000, 1, "PROT_READ"),
        ),
        functions={0x10: 0x1000},
        data_addresses=frozenset({0x405000}),
    )
    markdown = render_enum_markdown(report)
    assert markdown.splitlines()[0] == "# Uses of the members of Prot"
    assert "| [0x10](binaryninja://?expr=0x10) | 0x1000 | 0xfffffffb | cleared by AND | no display type | `~(PROT_EXEC)` |" in markdown
    assert "| bit test | hex/decimal display |" in markdown and "| through another member |" in markdown
    assert "| [0x405000](binaryninja://?expr=0x405000) | (data) | 0x1 | value |" in markdown
    text = render_enum_text(report)
    assert text.splitlines()[0] == "Uses of the members of Prot" and "4 uses." in text
    assert [display_label(kind) for kind in DisplayKind] == ["no display type", "hex/decimal display", "shown as this enum", "other display"]
    assert form_label("") == "value" and form_label("unknown") == "value"
    one = EnumReport(enum_name="E", member="M", value=1, matches=(EnumMatch(1, 1, "M"),))
    assert "1 use." in render_enum_markdown(one).splitlines() and "1 use." in render_enum_text(one).splitlines()


def test_loads_enum_csv_rejects_a_huge_line_before_building_it():
    import tracemalloc

    text = ENUM_HEADER + "," * 4_000_000
    tracemalloc.start()
    try:
        with pytest.raises(LimitExceeded, match="line"):
            loads_enum_csv(text)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < 8 * 1024 * 1024
