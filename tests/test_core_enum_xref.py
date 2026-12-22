"""Enumeration member uses: exact matches, flag decomposition and display-type overrides.

Known-answer vectors use constants from public headers:

* Linux ``asm-generic/mman-common.h``: ``PROT_READ 0x1``, ``PROT_WRITE 0x2``,
  ``PROT_EXEC 0x4``, ``MAP_PRIVATE 0x02``, ``MAP_ANONYMOUS 0x20``.
* Linux ``asm-generic/fcntl.h``: ``O_WRONLY 01``, ``O_RDWR 02``, ``O_CREAT 0100``,
  ``O_EXCL 0200``, ``O_TRUNC 01000``, ``O_APPEND 02000`` (octal).
* Windows SDK ``winnt.h``: ``PAGE_*`` protections, ``MEM_COMMIT 0x1000``,
  ``MEM_RESERVE 0x2000`` and ``GENERIC_READ 0x80000000``, ``GENERIC_WRITE 0x40000000``,
  ``GENERIC_EXECUTE 0x20000000``, ``GENERIC_ALL 0x10000000``.
"""

from __future__ import annotations

import itertools
import random

import binaryninja as bn
import pytest

from xref_inspector.core.enum_xref import (
    MAX_MEMBERS,
    MAX_TOKENS_PER_INSTRUCTION,
    DisplayKind,
    DisplayOverride,
    EnumMatch,
    EnumMatcher,
    combine_overrides,
    display_kind_from_name,
    extract_constants,
    find_enum_member_uses,
    is_flag_enum,
    resolve_member_values,
    scan_enum_constants,
)
from xref_inspector.core.models import MAX_NAME_TEXT, is_clean_text

PROT = {"PROT_NONE": 0x0, "PROT_READ": 0x1, "PROT_WRITE": 0x2, "PROT_EXEC": 0x4}
MAP = {"MAP_SHARED": 0x01, "MAP_PRIVATE": 0x02, "MAP_FIXED": 0x10, "MAP_ANONYMOUS": 0x20}
OPEN = {
    "O_RDONLY": 0o0,
    "O_WRONLY": 0o1,
    "O_RDWR": 0o2,
    "O_CREAT": 0o100,
    "O_EXCL": 0o200,
    "O_TRUNC": 0o1000,
    "O_APPEND": 0o2000,
}
PAGE = {
    "PAGE_NOACCESS": 0x01,
    "PAGE_READONLY": 0x02,
    "PAGE_READWRITE": 0x04,
    "PAGE_WRITECOPY": 0x08,
    "PAGE_EXECUTE": 0x10,
    "PAGE_EXECUTE_READ": 0x20,
    "PAGE_EXECUTE_READWRITE": 0x40,
    "PAGE_EXECUTE_WRITECOPY": 0x80,
    "PAGE_GUARD": 0x100,
    "PAGE_NOCACHE": 0x200,
    "PAGE_WRITECOMBINE": 0x400,
}
MEM = {"MEM_COMMIT": 0x1000, "MEM_RESERVE": 0x2000, "MEM_DECOMMIT": 0x4000, "MEM_RELEASE": 0x8000}
GENERIC = {
    "GENERIC_ALL": 0x10000000,
    "GENERIC_EXECUTE": 0x20000000,
    "GENERIC_WRITE": 0x40000000,
    "GENERIC_READ": 0x80000000,
}
FLAGS = {"FLAG_A": 0x1, "FLAG_B": 0x2, "FLAG_C": 0x4}


# ----------------------------------------------------------- the spec example


def test_spec_flag_decomposition():
    constants = [(0x10, 0x1), (0x20, 0x3), (0x30, 0x2), (0x40, 0x7), (0x50, 0x8), (0x60, 0x5)]
    assert find_enum_member_uses(FLAGS["FLAG_A"], FLAGS, constants) == [
        (0x10, "FLAG_A"),
        (0x20, "FLAG_A|FLAG_B"),
        (0x40, "FLAG_A|FLAG_B|FLAG_C"),
        (0x60, "FLAG_A|FLAG_C"),
    ]
    assert find_enum_member_uses(FLAGS["FLAG_B"], FLAGS, constants) == [
        (0x20, "FLAG_A|FLAG_B"),
        (0x30, "FLAG_B"),
        (0x40, "FLAG_A|FLAG_B|FLAG_C"),
    ]


def test_searching_a_composite_value():
    constants = [(0x10, 0x3), (0x20, 0x7), (0x30, 0x1), (0x40, 0x2)]
    assert find_enum_member_uses(0x3, FLAGS, constants) == [(0x10, "FLAG_A|FLAG_B"), (0x20, "FLAG_A|FLAG_B|FLAG_C")]


# --------------------------------------------------------- known-answer vectors


def test_linux_prot_flags():
    constants = [(0x1000, 0x3), (0x1004, 0x7), (0x1008, 0x5), (0x100C, 0x0), (0x1010, 0x6)]
    assert find_enum_member_uses(PROT["PROT_WRITE"], PROT, constants) == [
        (0x1000, "PROT_READ|PROT_WRITE"),
        (0x1004, "PROT_READ|PROT_WRITE|PROT_EXEC"),
        (0x1010, "PROT_WRITE|PROT_EXEC"),
    ]
    # PROT_NONE is zero: only an exact zero is a use of it
    assert find_enum_member_uses(PROT["PROT_NONE"], PROT, constants) == [(0x100C, "PROT_NONE")]


def test_linux_map_flags():
    assert find_enum_member_uses(MAP["MAP_ANONYMOUS"], MAP, [(0x10, 0x22), (0x20, 0x32), (0x30, 0x12)]) == [
        (0x10, "MAP_PRIVATE|MAP_ANONYMOUS"),
        (0x20, "MAP_PRIVATE|MAP_FIXED|MAP_ANONYMOUS"),
    ]


def test_linux_open_flags_fopen_write_mode():
    # fopen("w") opens with O_WRONLY|O_CREAT|O_TRUNC == 01101 == 0x241
    assert is_flag_enum(OPEN.values())
    assert find_enum_member_uses(OPEN["O_CREAT"], OPEN, [(0x40, 0o1101)]) == [(0x40, "O_WRONLY|O_CREAT|O_TRUNC")]
    assert find_enum_member_uses(OPEN["O_TRUNC"], OPEN, [(0x40, 0o1101)]) == [(0x40, "O_WRONLY|O_CREAT|O_TRUNC")]
    assert find_enum_member_uses(OPEN["O_APPEND"], OPEN, [(0x40, 0o1101)]) == []
    assert find_enum_member_uses(OPEN["O_RDONLY"], OPEN, [(0x40, 0o1101), (0x44, 0)]) == [(0x44, "O_RDONLY")]


def test_windows_page_guard_allocation():
    assert find_enum_member_uses(PAGE["PAGE_GUARD"], PAGE, [(0x10, 0x104), (0x20, 0x04), (0x30, 0x140)], width=4) == [
        (0x10, "PAGE_READWRITE|PAGE_GUARD"),
        (0x30, "PAGE_EXECUTE_READWRITE|PAGE_GUARD"),
    ]


def test_windows_virtualalloc_commit_reserve():
    assert find_enum_member_uses(MEM["MEM_RESERVE"], MEM, [(0x10, 0x3000), (0x20, 0x2000)], width=4) == [
        (0x10, "MEM_COMMIT|MEM_RESERVE"),
        (0x20, "MEM_RESERVE"),
    ]


def test_windows_generic_access_as_signed_32_bit_immediates():
    # GENERIC_READ|GENERIC_WRITE == 0xC0000000, often encoded as the signed immediate -0x40000000
    constants = [(0x10, -0x40000000), (0x20, 0xFFFFFFFFC0000000), (0x30, 0xC0000000), (0x40, 0x1C0000000)]
    assert find_enum_member_uses(GENERIC["GENERIC_READ"], GENERIC, constants, width=4) == [
        (0x10, "GENERIC_WRITE|GENERIC_READ"),
        (0x20, "GENERIC_WRITE|GENERIC_READ"),
        (0x30, "GENERIC_WRITE|GENERIC_READ"),
    ]
    scan = scan_enum_constants(GENERIC["GENERIC_READ"], GENERIC, constants, width=4)
    assert {match.value for match in scan.matches} == {0xC0000000}


# ------------------------------------------------------------------ is_flag_enum


@pytest.mark.parametrize(
    "values, expected",
    [
        (PROT.values(), True),
        (MAP.values(), True),
        (OPEN.values(), True),
        (PAGE.values(), True),
        (MEM.values(), True),
        (GENERIC.values(), True),
        (FLAGS.values(), True),
        ([0, 1, 2, 3], False),
        ([1, 2, 3, 4, 5], False),
        ([1, 2], False),
        ([2, 4], True),
        ([1, 2, 3, 5], False),
        ([1, 2, 4, 0xFFFFFFFF], True),
        ([1, 2, 4, 7], True),
        ([1, 2, 4, 9], False),
        ([1], False),
        ([0], False),
        ([], False),
        ([1, 2, 4, True, -8, "16", None, 1.0], True),
        ([True, False, 2], False),
    ],
)
def test_is_flag_enum(values, expected):
    assert is_flag_enum(values) is expected


def test_auto_detection_drives_decomposition():
    sequential = {"RED": 0, "GREEN": 1, "BLUE": 2, "ALPHA": 3}
    assert find_enum_member_uses(1, sequential, [(0x10, 3), (0x20, 1)]) == [(0x20, "GREEN")]
    assert find_enum_member_uses(1, sequential, [(0x10, 3), (0x20, 1)], flags=True) == [(0x20, "GREEN")]
    tiny = {"READ": 1, "WRITE": 2}
    assert find_enum_member_uses(1, tiny, [(0x10, 3)]) == []
    assert find_enum_member_uses(1, tiny, [(0x10, 3)], flags=True) == [(0x10, "READ|WRITE")]
    assert find_enum_member_uses(1, FLAGS, [(0x10, 3)], flags=False) == []


# ------------------------------------------------------------- matching rules


def test_a_constant_equal_to_another_member_is_not_a_use():
    members = {"A": 1, "B": 2, "AB": 3, "C": 4}
    constants = [(0x10, 3), (0x20, 7), (0x30, 1)]
    assert find_enum_member_uses(1, members, constants, flags=True) == [(0x20, "A|B|C"), (0x30, "A")]
    assert find_enum_member_uses(3, members, constants, flags=True) == [(0x10, "AB"), (0x20, "AB|C")]


def test_constants_with_bits_outside_the_members_are_not_uses():
    assert find_enum_member_uses(1, FLAGS, [(0x10, 0x9), (0x20, 0x101)]) == []


def test_masks_and_overlapping_members():
    members = {"LOW": 0x3, "MID": 0x6, "TOP": 0x8, "B0": 0x1, "B3": 0x8}
    matcher = EnumMatcher(0x3, members, flags=True)
    assert matcher.label_for(0x7) == "LOW|MID"
    assert matcher.label_for(0xB) == "LOW|TOP"
    assert matcher.label_for(0x10) is None


def test_aliases_and_preferred_names():
    members = {"A": 1, "ALIAS_A": 1, "B": 2, "C": 4}
    assert find_enum_member_uses(1, members, [(0x10, 1), (0x20, 3)]) == [(0x10, "A"), (0x20, "A|B")]
    assert find_enum_member_uses(1, members, [(0x10, 1), (0x20, 3)], preferred="ALIAS_A") == [
        (0x10, "ALIAS_A"),
        (0x20, "ALIAS_A|B"),
    ]
    # a preferred name with another value is ignored
    assert find_enum_member_uses(1, members, [(0x10, 1)], preferred="B") == [(0x10, "A")]


def test_values_that_are_not_members():
    assert find_enum_member_uses(0x10, FLAGS, [(0x1, 0x10), (0x2, 0x11)]) == [(0x1, "0x10")]
    assert find_enum_member_uses(0x10, {}, [(0x1, 0x10)]) == [(0x1, "0x10")]


def test_width_limits_values():
    small = {"X": 0x80, "Y": 0x40, "Z": 0x01}
    assert find_enum_member_uses(0x80, small, [(0x1, -0x80), (0x2, 0x180), (0x3, 0xC0)], width=1) == [
        (0x1, "X"),
        (0x3, "Y|X"),
    ]
    assert find_enum_member_uses(0x180, small, [(0x1, 0x180)], width=1) == []


def test_zero_valued_target_never_decomposes():
    members = {"NONE": 0, "A": 1, "B": 2, "C": 4}
    assert find_enum_member_uses(0, members, [(0x1, 0), (0x2, 3)]) == [(0x1, "NONE")]


def test_labels_are_clean_and_bounded():
    members = {f"FLAG_{'X' * 200}_{bit}": 1 << bit for bit in range(12)}
    matcher = EnumMatcher(1, members)
    label = matcher.label_for((1 << 12) - 1)
    assert label is not None and len(label) <= MAX_NAME_TEXT and is_clean_text(label)


def test_invalid_members_are_ignored():
    members = {"": 1, "bad\nname": 2, "B" * 300: 4, "OK": 8, "NOT_INT": "16", "BOOL": True, "BIG": 1 << 70, 5: 32}
    matcher = EnumMatcher(8, members)  # type: ignore[arg-type]
    assert matcher.members == (("OK", 8),)
    assert matcher.label_for(8) == "OK"


def test_matcher_properties_and_cache():
    matcher = EnumMatcher(1, FLAGS, enum_name="Flags")
    assert matcher.flags and matcher.target == 1 and matcher.target_name == "FLAG_A" and matcher.width == 8
    assert matcher.label_for(3) == matcher.label_for(3) == "FLAG_A|FLAG_B"
    assert matcher.label_for("3") is None and matcher.label_for(True) is None
    assert matcher.normalize(-1) == (1 << 64) - 1
    out_of_range = EnumMatcher(1 << 40, FLAGS, width=4)
    assert out_of_range.target is None and out_of_range.label_for(0) is None


# ------------------------------------------------------------- display types


def test_display_kind_names_cover_the_real_enum():
    expected = {
        "DefaultIntegerDisplayType": DisplayKind.DEFAULT,
        "BinaryDisplayType": DisplayKind.NUMERIC,
        "SignedOctalDisplayType": DisplayKind.NUMERIC,
        "UnsignedOctalDisplayType": DisplayKind.NUMERIC,
        "SignedDecimalDisplayType": DisplayKind.NUMERIC,
        "UnsignedDecimalDisplayType": DisplayKind.NUMERIC,
        "SignedHexadecimalDisplayType": DisplayKind.NUMERIC,
        "UnsignedHexadecimalDisplayType": DisplayKind.NUMERIC,
        "CharacterConstantDisplayType": DisplayKind.OTHER,
        "PointerDisplayType": DisplayKind.OTHER,
        "FloatDisplayType": DisplayKind.OTHER,
        "DoubleDisplayType": DisplayKind.OTHER,
        "EnumerationDisplayType": DisplayKind.ENUM,
        "InvertedCharacterConstantDisplayType": DisplayKind.OTHER,
        "UnsignedComplementDecimalDisplayType": DisplayKind.NUMERIC,
        "UnsignedComplementHexadecimalDisplayType": DisplayKind.NUMERIC,
    }
    assert set(expected) == set(bn.IntegerDisplayType.__members__)
    for name, kind in expected.items():
        assert display_kind_from_name(name) is kind
        assert display_kind_from_name(f"IntegerDisplayType.{name}") is kind


@pytest.mark.parametrize("name", ["", "SomeFutureDisplayType", None, 12, "x" * 200, b"EnumerationDisplayType"])
def test_unknown_display_types_are_default(name):
    assert display_kind_from_name(name) is DisplayKind.DEFAULT


def test_display_override_validation():
    assert DisplayOverride() == DisplayOverride(DisplayKind.DEFAULT, "")
    with pytest.raises(TypeError):
        DisplayOverride("enum")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        DisplayOverride(DisplayKind.ENUM, None)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        DisplayOverride(DisplayKind.ENUM, "bad\x00name")
    with pytest.raises(ValueError):
        DisplayOverride(DisplayKind.ENUM, "x" * (MAX_NAME_TEXT + 1))


def test_display_overrides_filter_matches():
    constants = [(0x10, 3), (0x20, 3), (0x30, 3), (0x40, 3), (0x50, 3), (0x60, 3), (0x70, 3), (0x80, 3)]
    overrides = {
        (0x10, 3): DisplayOverride(DisplayKind.DEFAULT),
        (0x20, 3): DisplayOverride(DisplayKind.NUMERIC),
        (0x30, 3): DisplayOverride(DisplayKind.ENUM, "Flags"),
        (0x40, 3): DisplayOverride(DisplayKind.ENUM, "OtherEnum"),
        (0x50, 3): DisplayOverride(DisplayKind.ENUM, ""),
        (0x60, 3): DisplayOverride(DisplayKind.OTHER),
        (0x70, 3): "not an override",
    }
    scan = scan_enum_constants(1, FLAGS, constants, enum_name="Flags", overrides=overrides)  # type: ignore[arg-type]
    assert [(match.addr, match.display) for match in scan.matches] == [
        (0x10, DisplayKind.DEFAULT),
        (0x20, DisplayKind.NUMERIC),
        (0x30, DisplayKind.ENUM),
        (0x50, DisplayKind.ENUM),
        (0x70, DisplayKind.DEFAULT),
        (0x80, DisplayKind.DEFAULT),
    ]
    # without a searched enum name every enumeration override is accepted
    unnamed = scan_enum_constants(1, FLAGS, constants, overrides=overrides)  # type: ignore[arg-type]
    assert [match.addr for match in unnamed.matches] == [0x10, 0x20, 0x30, 0x40, 0x50, 0x70, 0x80]


def test_display_overrides_use_the_constant_as_given():
    overrides = {(0x10, -1): DisplayOverride(DisplayKind.OTHER)}
    assert find_enum_member_uses(0xFF, {"ALL": 0xFF, "B0": 1}, [(0x10, -1)], width=1, overrides=overrides) == []
    assert find_enum_member_uses(0xFF, {"ALL": 0xFF, "B0": 1}, [(0x10, 0xFF)], width=1, overrides=overrides) == [
        (0x10, "ALL")
    ]


def test_matcher_keeps():
    matcher = EnumMatcher(1, FLAGS, enum_name="Flags")
    assert matcher.keeps(None)
    assert matcher.keeps(DisplayOverride(DisplayKind.NUMERIC))
    assert not matcher.keeps(DisplayOverride(DisplayKind.OTHER))
    assert matcher.match(3, DisplayOverride(DisplayKind.ENUM, "Flags")) == "FLAG_A|FLAG_B"
    assert matcher.match(3, DisplayOverride(DisplayKind.ENUM, "Other")) is None
    with pytest.raises(TypeError):
        matcher.keeps("default")  # type: ignore[arg-type]


def test_combine_overrides():
    default = DisplayOverride(DisplayKind.DEFAULT)
    numeric = DisplayOverride(DisplayKind.NUMERIC)
    same = DisplayOverride(DisplayKind.ENUM, "Flags")
    other_enum = DisplayOverride(DisplayKind.ENUM, "Other")
    char = DisplayOverride(DisplayKind.OTHER)
    assert combine_overrides([], "Flags") is None
    assert combine_overrides(["junk", None], "Flags") is None
    assert combine_overrides([char, other_enum], "Flags") is char
    assert combine_overrides([char, default], "Flags") is default
    assert combine_overrides([default, numeric], "Flags") is numeric
    assert combine_overrides([numeric, same, default], "Flags") is same
    assert combine_overrides([other_enum, numeric], "") is other_enum  # no searched name: any enum is "same"


# ------------------------------------------------------------- scan details


def test_scan_sorts_deduplicates_and_counts_skipped_entries():
    constants = [(0x30, 1), (0x10, 3), (0x10, 3), (0x10, 1), "junk", (0x20,), (True, 1), (-1, 1), (1 << 64, 1), (0x40, 1.0), [0x50, 1]]
    scan = scan_enum_constants(1, FLAGS, constants)
    assert scan.matches == (
        EnumMatch(0x10, 1, "FLAG_A"),
        EnumMatch(0x10, 3, "FLAG_A|FLAG_B"),
        EnumMatch(0x30, 1, "FLAG_A"),
        EnumMatch(0x50, 1, "FLAG_A"),
    )
    assert scan.skipped == 6 and not scan.truncated and scan.flags
    assert find_enum_member_uses(1, FLAGS, constants) == [(0x10, "FLAG_A"), (0x10, "FLAG_A|FLAG_B"), (0x30, "FLAG_A"), (0x50, "FLAG_A")]


def test_scan_result_limit():
    constants = [(address, 1) for address in range(100)]
    scan = scan_enum_constants(1, FLAGS, constants, max_results=10)
    assert len(scan.matches) == 10 and scan.truncated
    assert [match.addr for match in scan.matches] == list(range(10))
    empty = scan_enum_constants(1, FLAGS, constants, max_results=0)
    assert empty.matches == () and empty.truncated
    assert not scan_enum_constants(1, FLAGS, [(1, 2)], max_results=0).truncated


def test_scan_accepts_generators():
    scan = scan_enum_constants(1, FLAGS, ((address, 3) for address in range(5)))
    assert len(scan.matches) == 5


@pytest.mark.parametrize(
    "kwargs, error",
    [
        ({"value": "1"}, TypeError),
        ({"value": True}, TypeError),
        ({"enum_members": [("A", 1)]}, TypeError),
        ({"flags": "yes"}, TypeError),
        ({"width": 0}, ValueError),
        ({"width": 9}, ValueError),
        ({"width": True}, ValueError),
        ({"overrides": [((1, 1), DisplayOverride())]}, TypeError),
        ({"max_results": -1}, ValueError),
        ({"max_results": 1.5}, ValueError),
        ({"enum_name": 5}, TypeError),
        ({"preferred": None}, TypeError),
    ],
)
def test_scan_argument_validation(kwargs, error):
    arguments = {"value": 1, "enum_members": FLAGS, "constants": [(1, 1)]}
    arguments.update(kwargs)
    with pytest.raises(error):
        scan_enum_constants(**arguments)


# ---------------------------------------------------------- member resolution


def test_resolve_member_values_follows_c_auto_numbering():
    members = [("A", None), ("B", None), ("C", 10), ("D", None), ("E", -1), ("F", None), ("G", None)]
    assert resolve_member_values(members, width=4) == {
        "A": 0,
        "B": 1,
        "C": 10,
        "D": 11,
        "E": 0xFFFFFFFF,
        "F": 0,
        "G": 1,
    }


def test_resolve_member_values_skips_bad_entries():
    members = [
        ("A", 1),
        ("A", 2),  # repeated name: the first wins (the counter still advances)
        ("", None),  # invalid names are skipped but still take the next value (3)
        ("bad\x00", None),  # 4
        ("TOO_BIG", 1 << 40),  # does not fit 4 bytes
        ("AFTER_BIG", None),  # (1 << 40) + 1: does not fit either
        "junk",  # malformed entries do not advance the counter
        ("X",),
        ("FLOAT", 1.5),
        ("NEXT", None),  # (1 << 40) + 2
        (None, 7),
        ("LAST", None),  # 8
    ]
    assert resolve_member_values(members, width=4) == {"A": 1, "LAST": 8}


def test_resolve_member_values_bounds():
    assert resolve_member_values([("A", 0x1FF)], width=1) == {}
    assert resolve_member_values([("A", -1)], width=8) == {"A": (1 << 64) - 1}
    many = [(f"M{index}", index) for index in range(MAX_MEMBERS + 10)]
    assert len(resolve_member_values(many)) == MAX_MEMBERS
    with pytest.raises(ValueError):
        resolve_member_values([("A", 1)], width=0)


# --------------------------------------------------------------------- tokens


def T(kind, value=0, operand=0):
    return (kind, value, operand)


def test_extract_constants_from_instruction_tokens():
    mov_eax_3 = [T("InstructionToken"), T("TextToken"), T("RegisterToken"), T("OperandSeparatorToken"), T("IntegerToken", 3, 1)]
    assert extract_constants(mov_eax_3) == [(3, 1)]
    store_immediate = [
        T("InstructionToken"),
        T("BeginMemoryOperandToken"),
        T("RegisterToken"),
        T("TextToken"),
        T("IntegerToken", 8, 0),
        T("EndMemoryOperandToken"),
        T("OperandSeparatorToken"),
        T("IntegerToken", 5, 1),
    ]
    assert extract_constants(store_immediate) == [(5, 1)]
    mixed = [
        T("PossibleAddressToken", 0x404000, 0),
        T("CharacterConstantToken", 0x41, 1),
        T("EnumerationMemberToken", 3, 2),
        T("FloatingPointToken", 7, 3),
        T("CodeRelativeAddressToken", 0x401000, 4),
        T("IntegerToken", 3, 2),
        T("IntegerToken", 3, 5),
    ]
    assert extract_constants(mixed) == [(0x404000, 0), (0x41, 1), (3, 2), (3, 5)]


def test_extract_constants_is_robust():
    tokens = [
        T("EndMemoryOperandToken"),
        T("EndMemoryOperandToken"),
        T("IntegerToken", 1, 0),
        T("BeginMemoryOperandToken"),
        T("BeginMemoryOperandToken"),
        T("EndMemoryOperandToken"),
        T("IntegerToken", 2, 0),
        T("EndMemoryOperandToken"),
        T("IntegerToken", 3, 0),
        "junk",
        (["IntegerToken"], 4, 0),
        ("IntegerToken", 5),
        ("IntegerToken", True, 0),
        ("IntegerToken", 6, None),
        ("IntegerToken", "7", 0),
        [  "IntegerToken", 8, 1],
    ]
    assert extract_constants(tokens) == [(1, 0), (3, 0), (8, 1)]
    flood = [T("IntegerToken", index, 0) for index in range(MAX_TOKENS_PER_INSTRUCTION + 50)]
    assert len(extract_constants(flood)) == MAX_TOKENS_PER_INSTRUCTION


# --------------------------------------------------------------------- fuzzing


def _subset_or(values: list[int], target: int) -> bool:
    for size in range(1, len(values) + 1):
        for combo in itertools.combinations(values, size):
            accumulated = 0
            for value in combo:
                accumulated |= value
            if accumulated == target:
                return True
    return False


def test_fuzz_matching_against_a_brute_force_oracle():
    rng = random.Random(42)
    for _ in range(2500):
        count = rng.randrange(1, 6)
        values = [rng.choice([1 << rng.randrange(8), rng.getrandbits(8)]) for _ in range(count)]
        members = {f"M{index}": value for index, value in enumerate(values)}
        target_index = rng.randrange(count)
        target = values[target_index]
        matcher = EnumMatcher(target, members, flags=True, width=1)
        nonzero = sorted({value for value in values if value})
        for constant in [rng.getrandbits(8) for _ in range(6)] + [target, target | rng.getrandbits(8)]:
            label = matcher.label_for(constant)
            if constant == target:
                expected = True
            elif target == 0 or constant in values or (constant & target) != target:
                expected = False
            else:
                expected = _subset_or(nonzero, constant)
            assert (label is not None) is expected, (members, target, constant, label)
            if label is not None and constant != target:
                names = label.split("|")
                accumulated = 0
                for name in names:
                    accumulated |= members[name]
                    assert members[name] & ~constant == 0
                assert accumulated == constant
                assert matcher.target_name in names


def test_fuzz_scan_never_raises_and_is_consistent():
    rng = random.Random(42)
    kinds = list(DisplayKind)
    for _ in range(2000):
        members = {f"F{bit}": 1 << bit for bit in rng.sample(range(16), rng.randrange(1, 6))}
        if rng.random() < 0.3:
            members["ALL"] = 0xFFFF
        value = rng.choice(list(members.values()) + [rng.getrandbits(16)])
        constants = []
        overrides = {}
        for _ in range(rng.randrange(0, 20)):
            entry = (rng.randrange(0, 64), rng.choice([rng.getrandbits(16), -rng.getrandbits(15), value, rng.getrandbits(70)]))
            constants.append(entry if rng.random() < 0.9 else rng.choice(["junk", (1,), (True, 1), None]))
            if rng.random() < 0.3 and isinstance(entry, tuple):
                overrides[entry] = DisplayOverride(rng.choice(kinds), rng.choice(["", "E", "Other"]))
        scan = scan_enum_constants(value, members, constants, width=2, enum_name="E", overrides=overrides, flags=rng.choice([None, True, False]))
        keys = [(match.addr, match.value, match.label) for match in scan.matches]
        assert keys == sorted(keys) and len({(m.addr, m.value) for m in scan.matches}) == len(keys)
        matcher = EnumMatcher(value, members, width=2, enum_name="E", flags=scan.flags)
        for match in scan.matches:
            assert match.label == matcher.label_for(match.value)
            assert is_clean_text(match.label) and len(match.label) <= MAX_NAME_TEXT


def test_fuzz_scan_with_the_search_matcher_is_identical():
    # The plugin passes the matcher of its search (its cache already filled) to the post-scan.
    rng = random.Random(42)
    kinds = list(DisplayKind)
    for _ in range(2000):
        members = {f"F{bit}": 1 << bit for bit in rng.sample(range(16), rng.randrange(1, 6))}
        if rng.random() < 0.3:
            members["ALL"] = 0xFFFF
        value = rng.choice(list(members.values()) + [rng.getrandbits(16), None])
        constants = []
        overrides = {}
        for _ in range(rng.randrange(0, 20)):
            form = rng.choice(["", "", "clear", "bit"])
            entry = (rng.randrange(0, 64), rng.choice([rng.getrandbits(16), -rng.getrandbits(15), value or 1, rng.getrandbits(70)]), form)
            constants.append(entry if rng.random() < 0.9 else rng.choice(["junk", (1,), (True, 1), None]))
            if rng.random() < 0.3 and isinstance(entry, tuple):
                overrides[entry[:2]] = DisplayOverride(rng.choice(kinds), rng.choice(["", "E", "Other"]))
        arguments = dict(
            flags=rng.choice([None, True, False]),
            width=2,
            enum_name="E",
            overrides=overrides,
            preferred=rng.choice(["", "F1", "ALL"]),
            composites=rng.choice([True, False]),
        )
        matcher = EnumMatcher(
            value,
            members,
            flags=arguments["flags"],
            width=2,
            enum_name="E",
            preferred=arguments["preferred"],
            composites=arguments["composites"],
        )
        for entry in constants:  # warm the cache the way the search does
            if isinstance(entry, tuple) and len(entry) == 3 and isinstance(entry[1], int) and not isinstance(entry[0], bool):
                matcher.classify(entry[1], entry[2])
        expected = scan_enum_constants(value, members, constants, **arguments)
        assert scan_enum_constants(value, members, constants, matcher=matcher, **arguments) == expected
        assert find_enum_member_uses(value, members, constants, matcher=matcher, **arguments) == find_enum_member_uses(
            value, members, constants, **arguments
        )


def test_scan_rejects_a_matcher_of_another_type():
    for bad in ("matcher", {"value": 1}, 1):
        with pytest.raises(TypeError):
            scan_enum_constants(1, PROT, [(0x10, 1)], matcher=bad)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            find_enum_member_uses(1, PROT, [(0x10, 1)], matcher=bad)  # type: ignore[arg-type]
    # the matcher's own arguments win over the ones passed beside it
    matcher = EnumMatcher(2, PROT, width=4)
    assert [m.value for m in scan_enum_constants(1, {}, [(0x10, 1), (0x20, 2)], matcher=matcher).matches] == [2]


def test_fuzz_extract_constants_against_an_oracle():
    rng = random.Random(42)
    names = list(bn.InstructionTextTokenType.__members__)
    for _ in range(2500):
        tokens = []
        for _ in range(rng.randrange(0, 15)):
            kind = rng.choice(names + ["BeginMemoryOperandToken", "EndMemoryOperandToken", "IntegerToken"])
            tokens.append((kind, rng.choice([0, 1, 3, 0x404000, rng.getrandbits(64)]), rng.randrange(0, 4)))
        expected, seen, depth = [], set(), 0
        for kind, value, operand in tokens:
            if kind == "BeginMemoryOperandToken":
                depth += 1
            elif kind == "EndMemoryOperandToken":
                depth = max(0, depth - 1)
            elif depth == 0 and kind in ("IntegerToken", "PossibleAddressToken", "CharacterConstantToken", "EnumerationMemberToken"):
                if (value, operand) not in seen:
                    seen.add((value, operand))
                    expected.append((value, operand))
        assert extract_constants(tokens) == expected


def test_fuzz_resolve_member_values():
    rng = random.Random(42)
    for _ in range(2000):
        entries = []
        for _ in range(rng.randrange(0, 12)):
            name = rng.choice(["A", "B", "C", "", "bad\n", 5, None, "D" * 300])
            value = rng.choice([None, 0, 1, -1, rng.getrandbits(40), 1.5, "1", True])
            entries.append((name, value) if rng.random() < 0.9 else rng.choice(["junk", (1,), None]))
        width = rng.choice([1, 2, 4, 8])
        result = resolve_member_values(entries, width)
        assert all(isinstance(name, str) and is_clean_text(name) and name for name in result)
        assert all(0 <= value < (1 << (8 * width)) for value in result.values())


def test_flag_decomposition_matches_a_plain_subset_search():
    # The per-bit candidate index must pick exactly the candidates a plain test would.
    rng = random.Random(296)
    members = {f"B{bit}": 1 << bit for bit in range(0, 16, 2)}
    members.update({f"M{index}": rng.getrandbits(16) & rng.getrandbits(16) for index in range(300)})
    matcher = EnumMatcher(None, members, flags=True, width=2)
    for _ in range(400):
        constant = rng.getrandbits(16)
        plain = [index for index, (_, value) in enumerate(matcher._candidates) if value & ~constant == 0]
        assert matcher._within(constant) == plain
    assert matcher._within(0) == []
    assert EnumMatcher(None, {"Z": 0}, flags=True, width=1)._within(0xFF) == []


def test_scan_enum_constants_can_be_cancelled():
    from xref_inspector.core.enum_xref import CANCEL_POLL

    constants = [(0x1000 + index, 1) for index in range(CANCEL_POLL * 3)]
    polls = []

    def cancel_on_second_poll():
        polls.append(1)
        return len(polls) >= 2

    scan = scan_enum_constants(1, {"A": 1}, constants, cancelled=cancel_on_second_poll)
    assert scan.cancelled and not scan.truncated and len(polls) == 2
    assert len(scan.matches) == CANCEL_POLL * 2 - 1
    finished = scan_enum_constants(1, {"A": 1}, constants, cancelled=lambda: False)
    assert not finished.cancelled and len(finished.matches) == len(constants)


# ------------------------------------------------- failed reads and caps (A-A1, A-A2)


def test_an_unreadable_member_value_is_skipped_not_numbered():
    from xref_inspector.core.enum_xref import UNREADABLE, resolve_members

    resolved = resolve_members([("A", UNREADABLE), ("B", 5), ("C", UNREADABLE), ("D", None), ("E", 9), ("F", None)], width=4)
    # A and C failed to read: no value is made up for them, nor for D, which follows C
    assert resolved.values == {"B": 5, "E": 9, "F": 10}
    assert resolved.skipped == 3 and not resolved.truncated
    first = resolve_members([("A", UNREADABLE), ("B", None)])
    assert first.values == {} and first.skipped == 2
    assert resolve_member_values([("A", UNREADABLE)]) == {}


def test_resolve_members_counts_every_skipped_entry():
    from xref_inspector.core.enum_xref import resolve_members

    members = [("A", 1), ("A", 2), ("", None), ("bad\x00", None), ("TOO_BIG", 1 << 40), "junk", ("FLOAT", 1.5), ("LAST", None)]
    resolved = resolve_members(members, width=4)
    # LAST would be (1 << 40) + 1, which does not fit 4 bytes either
    assert resolved.values == {"A": 1} and resolved.skipped == len(members) - 1
    many = [(f"M{index}", index) for index in range(MAX_MEMBERS + 10)]
    capped = resolve_members(many)
    assert len(capped.values) == MAX_MEMBERS and capped.truncated and capped.skipped == 0
    exact = resolve_members(many[:MAX_MEMBERS])
    assert len(exact.values) == MAX_MEMBERS and not exact.truncated


def test_matcher_counts_dropped_members():
    matcher = EnumMatcher(1, {"A": 1, "": 2, "B\n": 4, "BIG": 1 << 40}, width=4)
    assert matcher.dropped == 3 and [name for name, _ in matcher.members] == ["A"]
    assert EnumMatcher(1, PROT).dropped == 0
    many = {f"M{index}": index for index in range(MAX_MEMBERS + 7)}
    assert EnumMatcher(1, many, flags=False).dropped == 7


def test_extract_token_constants_reports_the_token_cap():
    from xref_inspector.core.enum_xref import extract_token_constants

    flood = [T("IntegerToken", index, 0) for index in range(MAX_TOKENS_PER_INSTRUCTION + 1)]
    constants, truncated = extract_token_constants(flood)
    assert len(constants) == MAX_TOKENS_PER_INSTRUCTION and truncated
    constants, truncated = extract_token_constants(flood[:MAX_TOKENS_PER_INSTRUCTION])
    assert len(constants) == MAX_TOKENS_PER_INSTRUCTION and not truncated
    assert extract_token_constants([T("IntegerToken", 3, 1)]) == ([(3, 1)], False)


# ----------------------------------------------------- decomposition budget (A-A3)


def _crafted_flag_enum(composites: int) -> dict[str, int]:
    """64 single-bit flags plus many two-bit composites: every multi-bit constant passes is_flag_enum."""
    members = {f"BIT{bit}": 1 << bit for bit in range(64)}
    pairs = itertools.combinations(range(64), 2)
    for index, (low, high) in enumerate(itertools.islice(pairs, composites)):
        members[f"PAIR{index}"] = (1 << low) | (1 << high)
    return members


def test_flag_decomposition_work_is_bounded():
    from xref_inspector.core.enum_xref import COVER_FREE_WORK

    members = _crafted_flag_enum(2000)
    budget = 200_000
    matcher = EnumMatcher(None, members, width=8, max_work=budget)
    assert matcher.flags
    rng = random.Random(7)
    constants = [(0x1000 + index, rng.getrandbits(64) | 0x3) for index in range(2000)]
    scan = scan_enum_constants(None, members, constants, width=8, matcher=matcher)
    assert matcher.exhausted and scan.exhausted
    # every decomposition stops as soon as the charged steps pass the budget
    assert matcher._charged <= budget + len(matcher._candidates)
    assert matcher.work <= budget + len(constants) * (COVER_FREE_WORK + 2 * len(matcher._candidates))
    # exact member values are still found after the budget ran out
    assert matcher.classify(1 << 40) == ("BIT40", "")


def test_small_flag_enums_never_use_the_budget():
    flags12 = {f"F{bit}": 1 << bit for bit in range(12)}
    matcher = EnumMatcher(None, flags12, width=4, max_work=0)
    constants = [(index, index) for index in range(1, 1 << 12)]
    scan = scan_enum_constants(None, flags12, constants, width=4, matcher=matcher)
    assert not scan.exhausted and not matcher.exhausted
    assert len(scan.matches) == (1 << 12) - 1
    targeted = EnumMatcher(1, flags12, width=4, max_work=0)
    assert targeted.classify(0xFFF)[0] == "|".join(f"F{bit}" for bit in range(12))


def test_max_work_is_validated():
    for bad in (-1, 1.5, True, None):
        with pytest.raises(ValueError):
            EnumMatcher(1, PROT, max_work=bad)


def test_scan_polls_cancellation_by_decomposition_work():
    from xref_inspector.core.enum_xref import CANCEL_WORK

    members = _crafted_flag_enum(2000)
    matcher = EnumMatcher(None, members, width=8, max_work=10 * CANCEL_WORK)
    rng = random.Random(11)
    constants = [(0x1000 + index, rng.getrandbits(64) | 0x3) for index in range(400)]
    polls = []

    def never():
        polls.append(matcher.work)
        return False

    scan_enum_constants(None, members, constants, width=8, matcher=matcher, cancelled=never)
    # fewer than CANCEL_POLL constants, so every poll came from the work counter
    assert polls and all(later - earlier >= CANCEL_WORK for earlier, later in zip([0] + polls, polls))
    stopped = scan_enum_constants(
        None, members, constants, width=8, matcher=EnumMatcher(None, members, width=8), cancelled=lambda: True
    )
    assert stopped.cancelled
