"""Access kinds, XrefResult validation and the shared text rules."""

from __future__ import annotations

import dataclasses
import random

import pytest

from xref_inspector.core.errors import ParseError
from xref_inspector.core.models import (
    ACCESS_KINDS,
    IL_LEVELS,
    MAX_ADDRESS,
    MAX_EXPR_TEXT,
    NO_FUNCTION,
    AccessKind,
    XrefResult,
    clean_text,
    fit_unsigned,
    format_address,
    is_clean_text,
)


# ----------------------------------------------------------------- AccessKind


def test_access_kinds_in_declaration_order():
    assert [kind.value for kind in ACCESS_KINDS] == ["READ", "WRITE", "ADDR_TAKEN", "CALL", "UNKNOWN"]
    assert [kind.order for kind in ACCESS_KINDS] == [0, 1, 2, 3, 4]
    assert all(kind.name == kind.value for kind in ACCESS_KINDS)


def test_access_kind_labels():
    assert AccessKind.READ.label == "read"
    assert AccessKind.WRITE.label == "write"
    assert AccessKind.ADDR_TAKEN.label == "address taken"
    assert AccessKind.CALL.label == "call"
    assert AccessKind.UNKNOWN.label == "not classified"


def test_deref_is_an_alias_of_unknown():
    # development builds called the unclassified kind DEREF (pre-release name); old settings and callers keep working
    assert AccessKind.DEREF is AccessKind.UNKNOWN
    assert len(ACCESS_KINDS) == 5 and AccessKind.UNKNOWN.name == "UNKNOWN"


@pytest.mark.parametrize(
    "text, expected",
    [
        ("READ", AccessKind.READ),
        ("read", AccessKind.READ),
        ("  Write ", AccessKind.WRITE),
        ("ADDR_TAKEN", AccessKind.ADDR_TAKEN),
        ("addr-taken", AccessKind.ADDR_TAKEN),
        ("address taken", AccessKind.ADDR_TAKEN),
        ("Address_Taken", AccessKind.ADDR_TAKEN),
        ("call", AccessKind.CALL),
        ("DEREF", AccessKind.UNKNOWN),
        ("dereference", AccessKind.UNKNOWN),
        ("dereference (undetermined)", AccessKind.UNKNOWN),
        ("UNKNOWN", AccessKind.UNKNOWN),
        ("unknown", AccessKind.UNKNOWN),
        ("undetermined", AccessKind.UNKNOWN),
        ("not classified", AccessKind.UNKNOWN),
    ],
)
def test_access_kind_parse(text, expected):
    assert AccessKind.parse(text) is expected


def test_access_kind_parse_passes_kinds_through():
    for kind in ACCESS_KINDS:
        assert AccessKind.parse(kind) is kind
        assert AccessKind.parse(kind.label) is kind


@pytest.mark.parametrize("value", ["", "reads", "R", "W", "jump", "x" * 65, None, 1, b"READ", ["READ"]])
def test_access_kind_parse_rejects(value):
    with pytest.raises(ParseError):
        AccessKind.parse(value)


def test_access_kind_parse_error_message_is_bounded():
    with pytest.raises(ParseError) as info:
        AccessKind.parse("y" * 60)
    assert len(str(info.value)) < 80


# ------------------------------------------------------------------ XrefResult


def test_xref_result_fields_and_properties():
    result = XrefResult(0x401000, 0x400F00, AccessKind.WRITE, "[data_404000].d = 1")
    assert result.in_function
    assert result.key == (0x401000, 0x400F00, AccessKind.WRITE, None)
    assert (result.offset, result.size, result.field, result.il_level) == (None, None, "", "")
    assert result.resolved
    data = XrefResult(0x402000, NO_FUNCTION, AccessKind.ADDR_TAKEN, "pointer in data")
    assert not data.in_function
    assert XrefResult(0, 0, AccessKind.READ, "") == XrefResult(0, 0, AccessKind.READ, "")
    assert hash(result) == hash(XrefResult(0x401000, 0x400F00, AccessKind.WRITE, "[data_404000].d = 1"))


def test_xref_result_is_frozen():
    result = XrefResult(1, 2, AccessKind.READ, "x")
    with pytest.raises(dataclasses.FrozenInstanceError):
        result.addr = 5  # type: ignore[misc]


def test_xref_result_address_bounds():
    XrefResult(MAX_ADDRESS, MAX_ADDRESS, AccessKind.READ, "")
    with pytest.raises(ValueError):
        XrefResult(MAX_ADDRESS + 1, 0, AccessKind.READ, "")
    with pytest.raises(ValueError):
        XrefResult(-1, 0, AccessKind.READ, "")
    with pytest.raises(ValueError):
        XrefResult(0, -2, AccessKind.READ, "")
    with pytest.raises(ValueError):
        XrefResult(0, MAX_ADDRESS + 1, AccessKind.READ, "")


@pytest.mark.parametrize(
    "fields",
    [
        (True, 0, AccessKind.READ, ""),
        (1.0, 0, AccessKind.READ, ""),
        ("1", 0, AccessKind.READ, ""),
        (0, False, AccessKind.READ, ""),
        (0, None, AccessKind.READ, ""),
        (0, 0, "READ", ""),
        (0, 0, None, ""),
        (0, 0, AccessKind.READ, None),
        (0, 0, AccessKind.READ, b"x"),
    ],
)
def test_xref_result_rejects_wrong_types(fields):
    with pytest.raises(TypeError):
        XrefResult(*fields)


@pytest.mark.parametrize("text", ["a\nb", "tab\there", "nul\x00", "\x7f", "\x85", "rtl\u202eoverride", "zw\u200bsp", "\ud800", "\ufeffbom", "line\u2028sep"])
def test_xref_result_rejects_unclean_text(text):
    with pytest.raises(ValueError):
        XrefResult(0, 0, AccessKind.READ, text)


def test_xref_result_text_length_limit():
    XrefResult(0, 0, AccessKind.READ, "x" * MAX_EXPR_TEXT)
    with pytest.raises(ValueError):
        XrefResult(0, 0, AccessKind.READ, "x" * (MAX_EXPR_TEXT + 1))


# ------------------------------------------------------------------ text rules


@pytest.mark.parametrize(
    "text, clean",
    [
        ("", True),
        ("eax = [0x404000].d", True),
        ("caf\u00e9 \u65e5\u672c \U0001F600", True),
        ("\u00a0nbsp", True),
        ("tab\t", False),
        ("\x00", False),
        ("\x1f", False),
        ("\x7f", False),
        ("\x9f", False),
        ("soft\u00adhyphen", False),
        ("\u061c", False),
        ("\u180e", False),
        ("\u200d", False),
        ("\u2029", False),
        ("\u2066isolate", False),
        ("\udfff", False),
        ("\ufffb", False),
        ("\U000e0041", False),
        ("\U000e0080", True),
    ],
)
def test_is_clean_text(text, clean):
    assert is_clean_text(text) is clean


@pytest.mark.parametrize("value", [None, 1, b"text", ["x"]])
def test_is_clean_text_rejects_non_strings(value):
    assert is_clean_text(value) is False


def test_clean_text_examples():
    assert clean_text(None) == ""
    assert clean_text("  eax  =\t[rsp]\n") == "eax = [rsp]"
    assert clean_text("a\u2028b\u2029c\x85d") == "a b c d"
    assert clean_text("x\x00y") == "x\ufffdy"
    assert clean_text("evil\u202etxt.exe") == "evil\ufffdtxt.exe"
    assert clean_text(b"caf\xc3\xa9 \xff") == "caf\u00e9 \ufffd"
    assert clean_text(bytearray(b"ok")) == "ok"
    assert clean_text(0x10) == "16"
    assert clean_text("\ud800lone") == "\ufffdlone"


def test_clean_text_truncates_with_an_ellipsis():
    result = clean_text("abcdefghij", 5)
    assert result == "abcd\u2026"
    assert len(clean_text("x" * 5000)) == MAX_EXPR_TEXT
    assert clean_text("abcd efgh", 6) == "abcd\u2026"  # trailing space before the ellipsis is dropped
    assert clean_text("abc", 1) == "\u2026"
    assert clean_text("abc", 3) == "abc"


def test_clean_text_handles_hostile_objects():
    class Broken:
        def __str__(self):
            raise RuntimeError("no")

    class NotText:
        def __str__(self):
            return 5  # type: ignore[return-value]

    assert clean_text(Broken()) == ""
    assert clean_text(NotText()) == ""


@pytest.mark.parametrize("limit", [0, -1, True, 1.5, "3"])
def test_clean_text_validates_limit(limit):
    with pytest.raises(ValueError):
        clean_text("x", limit)


def test_clean_text_fuzz_always_produces_clean_bounded_text():
    rng = random.Random(42)
    alphabet = "ab \t\n\r\x00\x1b\x7f\x85\u00ad\u200b\u202e\u2028\ufeff\ud800\udc00\u00e9\u65e5\U0001F600|`*"
    for _ in range(3000):
        length = rng.randrange(0, 80)
        text = "".join(rng.choice(alphabet) for _ in range(length))
        limit = rng.randrange(1, 40)
        result = clean_text(text, limit)
        assert is_clean_text(result)
        assert len(result) <= limit
        assert result == result.strip()
        assert "  " not in result
        assert clean_text(result, limit) == result  # idempotent


def test_clean_text_fuzz_random_bytes():
    rng = random.Random(42)
    for _ in range(2000):
        raw = bytes(rng.getrandbits(8) for _ in range(rng.randrange(0, 64)))
        result = clean_text(raw, 32)
        assert is_clean_text(result) and len(result) <= 32


# ---------------------------------------------------------------- fit_unsigned


@pytest.mark.parametrize(
    "value, bits, expected",
    [
        (5, 8, 5),
        (255, 8, 255),
        (256, 8, None),
        (-1, 8, 0xFF),
        (-128, 8, 0x80),
        (-129, 8, None),
        (-1, 32, 0xFFFFFFFF),
        (0xFFFFFFFFFFFFFFFF, 32, 0xFFFFFFFF),
        (0xFFFFFFFF80000000, 32, 0x80000000),
        (0xFFFFFFFF7FFFFFFF, 32, None),
        (0x100000000, 32, None),
        (-1, 64, 0xFFFFFFFFFFFFFFFF),
        (-(1 << 63), 64, 1 << 63),
        (-(1 << 63) - 1, 64, None),
        (1 << 64, 64, None),
        (0, 1, 0),
        (-1, 1, 1),
        (True, 8, None),
        (1.0, 8, None),
        ("1", 8, None),
        (None, 8, None),
    ],
)
def test_fit_unsigned(value, bits, expected):
    assert fit_unsigned(value, bits) == expected


@pytest.mark.parametrize("bits", [0, 65, -8, True, 8.0])
def test_fit_unsigned_validates_bits(bits):
    with pytest.raises(ValueError):
        fit_unsigned(1, bits)


def test_fit_unsigned_fuzz_round_trips_two_complement():
    rng = random.Random(42)
    for _ in range(3000):
        bits = rng.choice([8, 16, 32, 64])
        value = rng.randrange(-(1 << (bits - 1)), 1 << bits)
        result = fit_unsigned(value, bits)
        assert result is not None and 0 <= result < (1 << bits)
        assert result == value % (1 << bits)


def test_format_address():
    assert format_address(0) == "0x0"
    assert format_address(0x404000) == "0x404000"
    assert format_address(MAX_ADDRESS) == "0xffffffffffffffff"
    for bad in (-1, MAX_ADDRESS + 1, True, 1.0, "0x1"):
        with pytest.raises(ValueError):
            format_address(bad)  # type: ignore[arg-type]


def test_xref_result_detail_fields():
    result = XrefResult(0x401000, 0x400F00, AccessKind.READ, "x", 0x18, 4, "config.timeout", "MLIL data flow")
    assert result.key == (0x401000, 0x400F00, AccessKind.READ, 0x18)
    assert result.resolved
    assert not XrefResult(1, 2, AccessKind.UNKNOWN, "mov eax, [ebx]", il_level="disassembly").resolved
    XrefResult(0, 0, AccessKind.READ, "", MAX_ADDRESS, 1 << 16, "f" * 1024, "data")
    for level in IL_LEVELS:
        assert XrefResult(0, 0, AccessKind.READ, "", il_level=level).il_level == level


@pytest.mark.parametrize(
    "changes, error",
    [
        ({"offset": -1}, ValueError),
        ({"offset": MAX_ADDRESS + 1}, ValueError),
        ({"offset": True}, TypeError),
        ({"offset": "0x1"}, TypeError),
        ({"size": 0}, ValueError),
        ({"size": (1 << 16) + 1}, ValueError),
        ({"size": 4.0}, TypeError),
        ({"size": False}, TypeError),
        ({"field": None}, TypeError),
        ({"field": "a\nb"}, ValueError),
        ({"field": "f" * 1025}, ValueError),
        ({"il_level": None}, TypeError),
        ({"il_level": "mlil"}, ValueError),
        ({"il_level": "MLIL "}, ValueError),
    ],
)
def test_xref_result_validates_detail_fields(changes, error):
    with pytest.raises(error):
        XrefResult(0, 0, AccessKind.READ, "", **changes)
