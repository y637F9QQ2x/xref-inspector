"""Enum filter, filtered enum reports, member lookup by name and by path, and the export completeness rules."""

from __future__ import annotations

import pytest

from xref_inspector.core.enum_filter import FORM_NAMES, MAX_ENUM_FILTER_TEXT, EnumFilter
from xref_inspector.core.enum_xref import FORM_BIT, FORM_CLEAR, FORM_COMPOSITE, FORM_PLAIN, FORMS, EnumMatch
from xref_inspector.core.export import SearchInfo, Target, dumps_json, loads_json
from xref_inspector.core.layout import FieldInfo, Layout, Member, field_by_path, field_named
from xref_inspector.core.models import NO_FUNCTION, AccessKind, XrefResult
from xref_inspector.core.report import EnumReport, render_enum_markdown, render_enum_text

MAIN, HELPER = 0x401000, 0x402000
MATCHES = (
    EnumMatch(0x401010, 1, "FLAG_A"),
    EnumMatch(0x401020, 0xFFFFFFFE, "~(FLAG_A)", form=FORM_CLEAR),
    EnumMatch(0x402010, 3, "FLAG_A|FLAG_B"),
    EnumMatch(0x402020, 3, "PROT_RW (= FLAG_A|FLAG_B)", form=FORM_COMPOSITE),
    EnumMatch(0x405000, 5, "FLAG_A|FLAG_C"),
)
FUNCTIONS = {0x401010: MAIN, 0x401020: MAIN, 0x402010: HELPER, 0x402020: HELPER}
DATA = {0x405000}


def _addresses(matches):
    return [match.addr for match in matches]


# ---------------------------------------------------------------- enum filter


def test_default_filter_keeps_everything():
    efilter = EnumFilter()
    assert not efilter.active and efilter.describe() == [] and efilter.reads_data
    assert efilter.apply(MATCHES, FUNCTIONS, DATA) == MATCHES
    assert [FORM_NAMES[form] for form in FORMS] == ["value", "cleared by AND", "bit test", "through another member"]


def test_function_filter_keeps_only_those_functions_and_drops_data():
    efilter = EnumFilter(frozenset({HELPER}), ("helper",))
    assert _addresses(efilter.apply(MATCHES, FUNCTIONS, DATA)) == [0x402010, 0x402020]
    assert efilter.describe() == ["Functions: helper"]
    assert not efilter.reads_data  # a use in data belongs to no function
    unnamed = EnumFilter(frozenset({HELPER, MAIN}))
    assert unnamed.describe() == ["Functions: 0x401000, 0x402000"]
    assert _addresses(unnamed.apply(MATCHES, FUNCTIONS, DATA)) == [0x401010, 0x401020, 0x402010, 0x402020]
    # an address the scan did not attribute to a function is not in any chosen function
    assert efilter.apply((EnumMatch(0x403000, 1, "FLAG_A"),), FUNCTIONS) == ()


def test_form_data_and_text_filters():
    plain = EnumFilter(forms=frozenset({FORM_PLAIN}))
    assert _addresses(plain.apply(MATCHES, FUNCTIONS, DATA)) == [0x401010, 0x402010, 0x405000]
    assert plain.describe() == ["Uses shown: value"]
    nothing = EnumFilter(forms=frozenset())
    assert nothing.apply(MATCHES, FUNCTIONS, DATA) == () and nothing.describe() == ["Uses shown: none"]
    code_only = EnumFilter(include_data=False)
    assert _addresses(code_only.apply(MATCHES, FUNCTIONS, DATA)) == [0x401010, 0x401020, 0x402010, 0x402020]
    assert code_only.describe() == ["Uses in data variables are not shown"] and not code_only.reads_data
    text = EnumFilter(text="flag_b")  # case insensitive
    assert _addresses(text.apply(MATCHES, FUNCTIONS, DATA)) == [0x402010, 0x402020]
    assert text.describe() == ["Label contains: flag_b"]
    combined = EnumFilter(frozenset({MAIN}), ("main",), frozenset({FORM_CLEAR, FORM_BIT}), False, "A")
    assert _addresses(combined.apply(MATCHES, FUNCTIONS, DATA)) == [0x401020]
    assert combined.describe() == [
        "Functions: main",
        "Uses shown: cleared by AND, bit test",
        "Uses in data variables are not shown",
        "Label contains: A",
    ]
    assert combined.keeps(MATCHES[0], NO_FUNCTION, False) is False  # not in main
    assert EnumFilter().keeps(MATCHES[4], NO_FUNCTION, True) is True


@pytest.mark.parametrize(
    "kwargs, error",
    [
        ({"functions": {1}}, TypeError),
        ({"functions": frozenset({-1})}, TypeError),
        ({"functions": frozenset({True})}, TypeError),
        ({"function_labels": ["main"]}, TypeError),
        ({"function_labels": (1,)}, TypeError),
        ({"forms": frozenset({"other"})}, ValueError),
        ({"forms": {FORM_PLAIN}}, ValueError),
        ({"include_data": 1}, TypeError),
        ({"text": 5}, ValueError),
        ({"text": "a\x00b"}, ValueError),
        ({"text": "x" * (MAX_ENUM_FILTER_TEXT + 1)}, ValueError),
    ],
)
def test_enum_filter_validation(kwargs, error):
    with pytest.raises(error):
        EnumFilter(**kwargs)


def test_enum_filter_rejects_wrong_inputs():
    assert EnumFilter(text="x" * MAX_ENUM_FILTER_TEXT).text  # the limit itself is allowed
    with pytest.raises(TypeError):
        EnumFilter().apply(MATCHES, [(0x401010, MAIN)])  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        EnumFilter().keeps("match", MAIN, False)  # type: ignore[arg-type]


# ------------------------------------------------------- filtered enum reports


def _report(matches, found=None, filters=()):
    return EnumReport(
        enum_name="Flags", member="FLAG_A", value=1, matches=tuple(matches), functions=FUNCTIONS, names={MAIN: "main"}, filters=filters, found=found
    )


def test_filtered_enum_report_counts_and_lists_the_filter():
    shown = EnumFilter(frozenset({MAIN}), ("main",)).apply(MATCHES, FUNCTIONS, DATA)
    report = _report(shown, len(MATCHES), ("Functions: main",))
    markdown = render_enum_markdown(report)
    assert "Functions: main" in markdown.splitlines()
    assert "2 of 5 uses found match the filter." in markdown.splitlines()
    assert "0x402010" not in markdown
    text = render_enum_text(report)
    assert "Functions: main" in text and "2 of 5 uses found match the filter." in text
    one = render_enum_markdown(_report(shown[:1], 5))
    assert "1 of 5 uses found matches the filter." in one


def test_filtered_enum_report_without_matches_and_unfiltered_counts():
    nothing = _report((), 5, ("Label contains: zzz",))
    assert render_enum_markdown(nothing).rstrip().endswith("No uses match the filter.")
    assert render_enum_text(nothing).rstrip().endswith("No uses match the filter.")
    none_found = _report((), 0, ("Label contains: zzz",))
    assert render_enum_markdown(none_found).rstrip().endswith("No uses found.")
    unfiltered = _report(MATCHES)
    assert "5 uses." in render_enum_markdown(unfiltered).splitlines()
    assert "5 uses." in render_enum_text(unfiltered).splitlines()
    # a found count below the rows shown is never printed as such
    assert "2 of 2 uses found match the filter." in render_enum_markdown(_report(MATCHES[:2], 1))


# ------------------------------------------------------------ member lookup

INNER = Layout(4, (Member("x", 0, Layout(2)), Member("y", 2, Layout(2))))
CONFIG = Layout(
    0x20,
    (
        Member("magic", 0, Layout(4)),
        Member("inner", 4, INNER),
        Member("items", 8, Layout(16, element=Layout(4), count=4)),
        Member("timeout", 0x18, Layout(8)),
    ),
)
UNION = Layout(8, (Member("as_int", 0, Layout(4)), Member("as_long", 0, Layout(8))))


def test_field_named_finds_the_member_called_so_at_the_offset():
    assert field_named(CONFIG, 0x18, "timeout") == FieldInfo("timeout", 0x18, 0x20)
    assert field_named(CONFIG, 6, "y") == FieldInfo("inner.y", 6, 8)
    assert field_named(CONFIG, 4, "inner") == FieldInfo("inner", 4, 8)
    assert field_named(CONFIG, 4, "x") == FieldInfo("inner.x", 4, 6)  # the innermost part named x
    assert field_named(UNION, 0, "as_long") == FieldInfo("as_long", 0, 8)
    assert field_named(UNION, 0, "as_int") == FieldInfo("as_int", 0, 4)  # every union member is found
    array = Layout(16, (Member("items", 0, Layout(16, element=INNER, count=4)),))
    assert field_named(array, 10, "y") == FieldInfo("items[2].y", 10, 12)  # through array elements
    assert field_named(Layout(4, (Member("", 0, Layout(4)),)), 0, "field_0") is None  # unnamed members have no name


@pytest.mark.parametrize("offset, name", [(0x18, "magic"), (0x19, "timeout"), (0x40, "timeout"), (-1, "magic"), (True, "magic"), (0, ""), (0, None)])
def test_field_named_misses(offset, name):
    assert field_named(CONFIG, offset, name) is None
    assert field_named(None, 0, "magic") is None


def test_field_named_limits():
    from xref_inspector.core.layout import MAX_LAYOUT_DEPTH

    deep = Layout(4, (Member("leaf", 0, Layout(4)),))
    for _ in range(MAX_LAYOUT_DEPTH + 4):
        deep = Layout(4, (Member("level", 0, deep),))
    assert field_named(deep, 0, "leaf") is None  # deeper than MAX_LAYOUT_DEPTH: not searched
    assert field_named(deep, 0, "level") == FieldInfo(".".join(["level"] * MAX_LAYOUT_DEPTH), 0, 4)  # the deepest searched
    short = Layout(16, (Member("pair", 0, Layout(16, element=Layout(2), count=2)),))  # wider than its elements
    assert field_named(short, 8, "pair") is None and field_named(short, 0, "pair") == FieldInfo("pair", 0, 16)


def test_field_by_path_walks_member_names():
    assert field_by_path(CONFIG, ("timeout",)) == FieldInfo("timeout", 0x18, 0x20)
    assert field_by_path(CONFIG, ["inner", "y"]) == FieldInfo("inner.y", 6, 8)
    assert field_by_path(CONFIG, ("items",)) == FieldInfo("items", 8, 0x18)
    assert field_by_path(UNION, ("as_int",)) == FieldInfo("as_int", 0, 4)


@pytest.mark.parametrize(
    "names",
    [(), ("nope",), ("inner", "z"), ("magic", "x"), ("items", "x"), ("inner", 3), "timeout", None, ("inner",) * 40, ("",)],
)
def test_field_by_path_misses(names):
    assert field_by_path(CONFIG, names) is None


def test_member_lookup_rejects_non_layouts():
    assert field_by_path(None, ("x",)) is None
    with pytest.raises(TypeError):
        field_by_path("layout", ("x",))  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        field_named("layout", 0, "x")  # type: ignore[arg-type]


# ------------------------------------------------- export completeness rules


def test_a_filtered_export_is_complete_and_lists_its_filter():
    rows = [XrefResult(0x401010, MAIN, AccessKind.WRITE, "x", 0, 4)]
    search = SearchInfo(code_sites=3, counts=((AccessKind.WRITE, 1), (AccessKind.READ, 2)), filter=("Access kinds shown: WRITE",))
    document = loads_json(dumps_json(rows, target=Target(0x404000, 0x404008, "g"), search=search))
    assert document.search.complete and document.search.filter == ("Access kinds shown: WRITE",)
    assert document.search.count_map[AccessKind.READ] == 2 and len(document.results) == 1


def test_pruned_and_unresolved_do_not_make_a_search_incomplete():
    assert SearchInfo(pruned=2, unresolved=3).complete
    for incomplete in (SearchInfo(truncated=True), SearchInfo(cancelled=True), SearchInfo(rows_truncated=True), SearchInfo(errors=1)):
        assert not incomplete.complete
