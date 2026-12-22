"""Filtering, sorting, summaries and the function-list parser."""

from __future__ import annotations

import random

import pytest

from xref_inspector.core.errors import LimitExceeded, ParseError
from xref_inspector.core.filters import (
    ACCESS_PRIORITY,
    MAX_FILTER_ITEMS,
    MAX_FILTER_TEXT,
    SORT_KEYS,
    FunctionFilter,
    dedupe_xrefs,
    filter_xrefs,
    normalize_sort_key,
    parse_function_filter,
    parse_kind_names,
    site_kinds,
    sort_xrefs,
    strongest_kind,
    summarize,
)
from xref_inspector.core.models import ACCESS_KINDS, NO_FUNCTION, AccessKind, XrefResult

R, W, A, C, D = (AccessKind.READ, AccessKind.WRITE, AccessKind.ADDR_TAKEN, AccessKind.CALL, AccessKind.DEREF)

MAIN = 0x401000
HELPER = 0x402000

SAMPLE = [
    XrefResult(0x401020, MAIN, W, "[data_404000].d = eax"),
    XrefResult(0x401010, MAIN, R, "eax = [data_404000].d"),
    XrefResult(0x402008, HELPER, C, "call(data_404000)"),
    XrefResult(0x405000, NO_FUNCTION, A, "pointer in data"),
    XrefResult(0x401010, MAIN, W, "[data_404000].d = eax + 1"),
    XrefResult(0x402004, HELPER, A, "rcx = &data_404000"),
    XrefResult(0x401030, MAIN, D, "unimplemented"),
]


# --------------------------------------------------------------------- filters


def test_filter_by_access_kind_keeps_order():
    assert filter_xrefs(SAMPLE, {W}) == [SAMPLE[0], SAMPLE[4]]
    assert filter_xrefs(SAMPLE, {R, C}) == [SAMPLE[1], SAMPLE[2]]
    assert filter_xrefs(SAMPLE, W) == [SAMPLE[0], SAMPLE[4]]
    assert filter_xrefs(SAMPLE, "write") == [SAMPLE[0], SAMPLE[4]]
    assert filter_xrefs(SAMPLE, ["READ", "address taken"]) == [SAMPLE[1], SAMPLE[3], SAMPLE[5]]
    assert filter_xrefs(SAMPLE, None) == SAMPLE
    assert filter_xrefs(SAMPLE, set()) == []
    assert filter_xrefs(SAMPLE, frozenset(ACCESS_KINDS)) == SAMPLE


def test_filter_by_function():
    assert filter_xrefs(SAMPLE, None, {HELPER}) == [SAMPLE[2], SAMPLE[5]]
    assert filter_xrefs(SAMPLE, {A}, [HELPER, NO_FUNCTION]) == [SAMPLE[3], SAMPLE[5]]
    assert filter_xrefs(SAMPLE, {W}, {HELPER}) == []
    assert filter_xrefs(SAMPLE, None, set()) == []
    assert filter_xrefs(SAMPLE, None, None) == SAMPLE
    assert filter_xrefs(iter(SAMPLE), {R}, (MAIN,)) == [SAMPLE[1]]


@pytest.mark.parametrize(
    "kinds, functions, error",
    [
        ({"JUMP"}, None, ParseError),
        (5, None, TypeError),
        (None, "0x401000", TypeError),
        (None, b"\x00", TypeError),
        (None, 0x401000, TypeError),
        (None, {True}, TypeError),
        (None, {"main"}, TypeError),
        (None, [1.0], TypeError),
    ],
)
def test_filter_argument_errors(kinds, functions, error):
    with pytest.raises(error):
        filter_xrefs(SAMPLE, kinds, functions)


def test_filter_rejects_foreign_items():
    with pytest.raises(TypeError):
        filter_xrefs(SAMPLE + [("not", "a", "result")], None)


# --------------------------------------------------------------------- sorting


def _keys(results):
    return [(item.addr, item.access.value) for item in results]


def test_sort_by_address():
    assert _keys(sort_xrefs(SAMPLE, "address")) == [
        (0x401010, "READ"),
        (0x401010, "WRITE"),
        (0x401020, "WRITE"),
        (0x401030, "UNKNOWN"),
        (0x402004, "ADDR_TAKEN"),
        (0x402008, "CALL"),
        (0x405000, "ADDR_TAKEN"),
    ]


def test_sort_by_function_puts_data_references_last():
    assert _keys(sort_xrefs(SAMPLE, "function")) == [
        (0x401010, "READ"),
        (0x401010, "WRITE"),
        (0x401020, "WRITE"),
        (0x401030, "UNKNOWN"),
        (0x402004, "ADDR_TAKEN"),
        (0x402008, "CALL"),
        (0x405000, "ADDR_TAKEN"),
    ]
    data_first = [XrefResult(0x10, NO_FUNCTION, A, ""), XrefResult(0x20, 0x5, R, "")]
    assert sort_xrefs(data_first, "function") == list(reversed(data_first))


def test_sort_by_access_and_text():
    assert _keys(sort_xrefs(SAMPLE, "access")) == [
        (0x401010, "READ"),
        (0x401010, "WRITE"),
        (0x401020, "WRITE"),
        (0x402004, "ADDR_TAKEN"),
        (0x405000, "ADDR_TAKEN"),
        (0x402008, "CALL"),
        (0x401030, "UNKNOWN"),
    ]
    assert [item.il_expr_text for item in sort_xrefs(SAMPLE, "text")] == sorted(item.il_expr_text for item in SAMPLE)


def test_sort_reverse_and_aliases():
    forward = sort_xrefs(SAMPLE, "address")
    assert sort_xrefs(SAMPLE, "address", reverse=True) == list(reversed(forward))
    for alias, canonical in [("addr", "address"), (" FUNC ", "function"), ("func_addr", "function"), ("kind", "access"), ("il", "text"), ("expression", "text"), ("IL_EXPR_TEXT", "text")]:
        assert normalize_sort_key(alias) == canonical
        assert sort_xrefs(SAMPLE, alias) == sort_xrefs(SAMPLE, canonical)
    assert set(SORT_KEYS) == {"address", "function", "access", "text"}


@pytest.mark.parametrize("key", ["", "size", "address ", None, 3, "a" * 40])
def test_unknown_sort_keys(key):
    if key == "address ":
        assert normalize_sort_key(key) == "address"
        return
    with pytest.raises(ValueError):
        normalize_sort_key(key)
    with pytest.raises(ValueError):
        sort_xrefs(SAMPLE, key)  # type: ignore[arg-type]


def test_sort_argument_errors():
    with pytest.raises(TypeError):
        sort_xrefs(SAMPLE, "address", reverse=1)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        sort_xrefs([1, 2], "address")  # type: ignore[list-item]


def test_sorting_is_a_total_order():
    rng = random.Random(42)
    for _ in range(2000):
        items = [
            XrefResult(
                rng.choice([0x10, 0x20, 0x30]),
                rng.choice([NO_FUNCTION, 0x1, 0x2]),
                rng.choice(ACCESS_KINDS),
                rng.choice(["a", "b", ""]),
            )
            for _ in range(rng.randrange(0, 10))
        ]
        key = rng.choice(SORT_KEYS)
        expected = sort_xrefs(items, key)
        shuffled = list(items)
        rng.shuffle(shuffled)
        assert sort_xrefs(shuffled, key) == expected


# ----------------------------------------------------------- dedupe / summaries


def test_dedupe_keeps_the_first_of_each_key():
    duplicate = XrefResult(0x401010, MAIN, R, "another text")
    assert dedupe_xrefs(SAMPLE + [duplicate, SAMPLE[0]]) == SAMPLE
    with pytest.raises(TypeError):
        dedupe_xrefs([None])  # type: ignore[list-item]


def test_summarize_counts_every_kind():
    counts = summarize(SAMPLE)
    assert list(counts) == list(ACCESS_KINDS)
    assert counts == {R: 1, W: 2, A: 2, C: 1, D: 1}
    assert summarize([]) == {kind: 0 for kind in ACCESS_KINDS}
    with pytest.raises(TypeError):
        summarize(["x"])  # type: ignore[list-item]


def test_strongest_kind_and_site_kinds():
    assert ACCESS_PRIORITY == (W, R, C, A, D)
    assert strongest_kind([R, W]) is W
    assert strongest_kind([A, D, C]) is C
    assert strongest_kind([]) is None
    assert site_kinds(SAMPLE) == {
        (MAIN, 0x401010): W,
        (MAIN, 0x401020): W,
        (MAIN, 0x401030): D,
        (HELPER, 0x402004): A,
        (HELPER, 0x402008): C,
    }
    assert list(site_kinds(SAMPLE)) == sorted(site_kinds(SAMPLE))
    with pytest.raises(TypeError):
        site_kinds([1])  # type: ignore[list-item]


def test_parse_kind_names():
    kinds, rejected = parse_kind_names(["READ", "write", "bogus", 5, "CALL", "READ"])
    assert kinds == {R, W, C}
    assert rejected == ("bogus", "5")
    many, _ = parse_kind_names(["READ"] * 100 + ["WRITE"])
    assert many == {R}  # at most 64 names are read


# --------------------------------------------------------- function list parser


@pytest.mark.parametrize(
    "text, addresses, names",
    [
        ("", (), ()),
        ("   ", (), ()),
        (",,, ,", (), ()),
        ("main", (), ("main",)),
        (" main , sub_401000 ,0x401000", (0x401000,), ("main", "sub_401000")),
        ("0X1F, 0x1f, 0x00000000000001f", (0x1F,), ()),
        ("foo(int, char*), bar", (), ("foo(int, char*)", "bar")),
        ("ns::f(std::pair<int, int>, (*)(void)), g", (), ("ns::f(std::pair<int, int>, (*)(void))", "g")),
        ("operator<, operator()", (), ("operator<", "operator()")),
        ("main, main, 0x10, 0x10", (0x10,), ("main",)),
        ("0xffffffffffffffff", (0xFFFFFFFFFFFFFFFF,), ()),
        ("x0x10, 0", (), ("x0x10", "0")),
        ("caf\u00e9", (), ("caf\u00e9",)),
    ],
)
def test_parse_function_filter(text, addresses, names):
    spec = parse_function_filter(text)
    assert spec == FunctionFilter(addresses, names)
    assert spec.empty is (not addresses and not names)


@pytest.mark.parametrize(
    "text, error",
    [
        ("0x", ParseError),
        ("0xZZ", ParseError),
        ("0x10000000000000000", ParseError),
        ("0x 10", ParseError),
        ("f(", ParseError),
        ("f)", ParseError),
        ("(a), b)", ParseError),
        ("main\n", ParseError),
        ("tab\there", ParseError),
        ("rtl\u202e", ParseError),
        ("(" * 33 + ")" * 33, LimitExceeded),
        ("x" * (MAX_FILTER_TEXT + 1), LimitExceeded),
        (",".join(f"f{index}" for index in range(MAX_FILTER_ITEMS + 1)), LimitExceeded),
    ],
)
def test_parse_function_filter_errors(text, error):
    with pytest.raises(error):
        parse_function_filter(text)


def test_parse_function_filter_limits_are_inclusive():
    assert len(parse_function_filter(",".join(f"f{index}" for index in range(MAX_FILTER_ITEMS))).names) == MAX_FILTER_ITEMS
    assert parse_function_filter("(" * 32 + ")" * 32).names == ("(" * 32 + ")" * 32,)
    assert parse_function_filter("x" * MAX_FILTER_TEXT).names == ("x" * MAX_FILTER_TEXT,)


def test_parse_function_filter_type_error():
    with pytest.raises(TypeError):
        parse_function_filter(b"main")  # type: ignore[arg-type]


def test_fuzz_parse_function_filter():
    rng = random.Random(42)
    alphabet = "ab_:<>(),  0x1fF\t\u00e9\u202e"
    accepted = 0
    for _ in range(4000):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randrange(0, 30)))
        try:
            spec = parse_function_filter(text)
        except ParseError:
            continue
        accepted += 1
        assert all(name and name == name.strip() and not name.lower().startswith("0x") for name in spec.names)
        assert len(set(spec.names)) == len(spec.names)
        assert len(set(spec.addresses)) == len(spec.addresses)
        assert all(0 <= address < (1 << 64) for address in spec.addresses)
        rebuilt = ", ".join([f"0x{address:x}" for address in spec.addresses] + list(spec.names))
        assert parse_function_filter(rebuilt) == spec
    assert accepted > 500


def test_xref_filter_describes_no_function_without_labels():
    from xref_inspector.core.filters import XrefFilter

    xfilter = XrefFilter(functions=frozenset({NO_FUNCTION, 0x401000}))
    assert xfilter.active
    assert xfilter.describe() == ["Functions: (no function), 0x401000"]
    assert XrefFilter(functions=frozenset({NO_FUNCTION})).describe() == ["Functions: (no function)"]
