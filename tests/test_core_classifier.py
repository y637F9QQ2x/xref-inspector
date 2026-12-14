"""IL operation/role classification.

The operation names in the tables are checked against the real Binary Ninja enums
(``LowLevelILOperation``, ``MediumLevelILOperation``, ``HighLevelILOperation``),
which the fake ``binaryninja`` package copies verbatim from binaryninja-api
revision 775c3b5e.
"""

from __future__ import annotations

import itertools
import random

import binaryninja as bn
import pytest

from xref_inspector.core import classifier as c
from xref_inspector.core.models import ACCESS_KINDS, AccessKind

READ, WRITE, ADDR, CALL, DEREF = (
    AccessKind.READ,
    AccessKind.WRITE,
    AccessKind.ADDR_TAKEN,
    AccessKind.CALL,
    AccessKind.DEREF,
)

REAL_OPS = frozenset(
    itertools.chain(
        bn.LowLevelILOperation.__members__, bn.MediumLevelILOperation.__members__, bn.HighLevelILOperation.__members__
    )
)

FAMILIES = {
    "LOAD_OPS": c.LOAD_OPS,
    "STORE_OPS": c.STORE_OPS,
    "ADDRESS_OF_OPS": c.ADDRESS_OF_OPS,
    "CALL_OPS": c.CALL_OPS,
    "SYSCALL_OPS": c.SYSCALL_OPS,
    "JUMP_OPS": c.JUMP_OPS,
    "ASSIGN_OPS": c.ASSIGN_OPS,
    "DEREF_OPS": c.DEREF_OPS,
    "UNDETERMINED_OPS": c.UNDETERMINED_OPS,
    "INTRINSIC_OPS": c.INTRINSIC_OPS,
    "LEAF_OPS": c.LEAF_OPS,
    "VALUE_OPS": c.VALUE_OPS,
}


# --------------------------------------------------------------- the spec cases


def test_spec_examples():
    assert c.classify_xref("MLIL_LOAD", "src") is READ
    assert c.classify_xref("MLIL_STORE", "dst") is WRITE
    assert c.classify_xref("MLIL_ADDRESS_OF", "src") is ADDR
    assert c.classify_xref("MLIL_CALL", "dest") is CALL
    assert c.classify_xref("NOT_AN_OP", "src") is DEREF


# ------------------------------------------------------------ table integrity


def test_every_table_entry_is_a_real_binary_ninja_operation():
    unknown = sorted(c.KNOWN_OPS - REAL_OPS)
    assert not unknown, f"not Binary Ninja IL operations: {unknown}"


def test_families_are_disjoint():
    for (name_a, ops_a), (name_b, ops_b) in itertools.combinations(FAMILIES.items(), 2):
        assert not ops_a & ops_b, f"{name_a} and {name_b} share {sorted(ops_a & ops_b)}"
    assert c.KNOWN_OPS == frozenset().union(*FAMILIES.values())


def test_reference_leaves_are_constant_leaves_with_integers():
    assert c.REFERENCE_LEAF_OPS == c.LEAF_OPS  # CONST_DATA carries the address its data was read from
    assert c.IMPLICIT_LOAD_LEAF_OPS == {"MLIL_IMPORT", "HLIL_IMPORT", "MLIL_CONST_DATA", "HLIL_CONST_DATA"}
    assert {"MLIL_CONST_PTR", "MLIL_IMPORT", "MLIL_EXTERN_PTR", "LLIL_CONST_PTR", "HLIL_IMPORT"} <= c.REFERENCE_LEAF_OPS


def test_every_level_is_covered():
    for level, enum_class in (
        ("LLIL", bn.LowLevelILOperation),
        ("MLIL", bn.MediumLevelILOperation),
        ("HLIL", bn.HighLevelILOperation),
    ):
        known = [name for name in enum_class.__members__ if name in c.KNOWN_OPS]
        assert all(name.startswith(level + "_") for name in known)
        assert len(known) >= 60, level


# ---------------------------------------------------------------- family rules


def _cases(ops, roles, expected):
    return [(op, role, expected) for op in sorted(ops) for role in roles]


FAMILY_CASES = (
    _cases(c.LOAD_OPS, ["src", "", "offset", "anything"], READ)
    + _cases(c.STORE_OPS, ["dest", "dst", "destination"], WRITE)
    + _cases(c.STORE_OPS, ["src", "source"], ADDR)
    + _cases(c.STORE_OPS, ["", "offset", "dest_memory"], DEREF)
    + _cases(c.ADDRESS_OF_OPS, ["src", "", "offset"], ADDR)
    + _cases(c.CALL_OPS, ["dest", "", "output"], CALL)
    + _cases(c.CALL_OPS, ["params", "param", "args", "params[3]", "stack"], ADDR)
    + _cases(c.JUMP_OPS, ["dest", "", "targets"], CALL)
    + _cases(c.SYSCALL_OPS, ["params", "", "stack"], ADDR)
    + _cases(c.ASSIGN_OPS, ["dest"], WRITE)
    + _cases(c.ASSIGN_OPS, ["src"], ADDR)
    + _cases(c.ASSIGN_OPS, ["", "dest_memory"], DEREF)
    + _cases(c.DEREF_OPS, ["src", "", "offset"], DEREF)
    + _cases(c.DEREF_OPS, ["index"], ADDR)
    + _cases(c.VALUE_OPS, ["src", "left", "right", "condition", ""], ADDR)
    + _cases(c.LEAF_OPS, ["", "constant"], ADDR)
    + _cases(c.UNDETERMINED_OPS, ["params", "src", ""], DEREF)
)


@pytest.mark.parametrize("op, role, expected", FAMILY_CASES)
def test_family_rules(op, role, expected):
    assert c.classify_xref(op, role) is expected


@pytest.mark.parametrize(
    "op, role, expected",
    [
        ("MLIL_LOAD_STRUCT", "src", READ),
        ("MLIL_LOAD_SSA", "src", READ),
        ("LLIL_LOAD", "src", READ),
        ("MLIL_STORE_STRUCT", "dest", WRITE),
        ("MLIL_STORE_SSA", "dest", WRITE),
        ("MLIL_STORE_OUTPUT", "dest", WRITE),
        ("LLIL_STORE", "dest", WRITE),
        ("MLIL_SET_VAR", "src", ADDR),
        ("MLIL_SET_VAR_SSA", "src", ADDR),
        ("LLIL_SET_REG", "src", ADDR),
        ("LLIL_PUSH", "src", ADDR),
        ("MLIL_RET", "src", ADDR),
        ("MLIL_CMP_E", "right", ADDR),
        ("MLIL_IF", "condition", ADDR),
        ("MLIL_CALL_UNTYPED", "dest", CALL),
        ("MLIL_TAILCALL", "dest", CALL),
        ("LLIL_CALL_STACK_ADJUST", "dest", CALL),
        ("LLIL_RET", "dest", CALL),
        ("MLIL_JUMP_TO", "dest", CALL),
        ("MLIL_SYSCALL", "params", ADDR),
        ("MLIL_INTRINSIC", "params", DEREF),
        ("MLIL_UNIMPL_MEM", "src", DEREF),
        ("MLIL_MEMORY_INTRINSIC_SSA", "params", DEREF),
        ("HLIL_DEREF", "src", DEREF),
        ("HLIL_ARRAY_INDEX", "index", ADDR),
        ("HLIL_ASSIGN", "dest", WRITE),
        ("HLIL_ADDRESS_OF", "src", ADDR),
        ("HLIL_CALL", "params", ADDR),
        ("HLIL_VAR_INIT", "src", ADDR),
        ("MLIL_IMPORT", "", ADDR),
        # operations without a rule: the conservative default
        ("MLIL_NOP", "", DEREF),
        ("MLIL_VAR", "src", DEREF),
        ("MLIL_GOTO", "dest", DEREF),
        ("MLIL_FADD", "left", DEREF),
        ("MLIL_RET_HINT", "dest", DEREF),
        ("LLIL_REG", "src", DEREF),
        ("HLIL_BLOCK", "body", DEREF),
        ("HLIL_STRUCT_FIELD", "src", DEREF),
    ],
)
def test_individual_operations(op, role, expected):
    assert c.classify_xref(op, role) is expected


def test_every_real_operation_classifies_without_error():
    for op in sorted(REAL_OPS):
        for role in ("", "src", "dest", "params", "left", "index"):
            kind = c.classify_xref(op, role)
            assert kind in ACCESS_KINDS
            if op not in c.KNOWN_OPS:
                assert kind is DEREF


# ---------------------------------------------------------------- normalization


@pytest.mark.parametrize(
    "raw",
    [
        "MLIL_LOAD",
        "mlil_load",
        "  Mlil_Load\t",
        "MediumLevelILOperation.MLIL_LOAD",
        "binaryninja.enums.MediumLevelILOperation.MLIL_LOAD",
        "<MediumLevelILOperation.MLIL_LOAD: 6>",
        "< MediumLevelILOperation.MLIL_LOAD : 6 >",
        "<MLIL_LOAD>",
    ],
)
def test_normalize_op_accepts_spellings(raw):
    assert c.normalize_op(raw) == "MLIL_LOAD"
    assert c.classify_xref(raw, "src") is READ


def test_normalize_op_accepts_real_enum_spellings():
    for member in itertools.chain(bn.LowLevelILOperation, bn.MediumLevelILOperation, bn.HighLevelILOperation):
        assert c.normalize_op(member.name) == member.name
        assert c.normalize_op(repr(member)) == member.name


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "   ",
        "MLIL LOAD",
        "MLIL-LOAD",
        "1MLIL_LOAD",
        "_MLIL_LOAD",
        "MLIL_LOAD.",
        "ML\u0130L_LOAD",  # dotted capital I: upper() tricks are refused
        "ml\u0131l_load",  # dotless i
        "\uff2d\uff2c\uff29\uff2c_LOAD",  # fullwidth letters
        "M" * 65,
        "x" * 300,
        "<MediumLevelILOperation.MLIL_LOAD: six>",
    ],
)
def test_normalize_op_rejects(raw):
    assert c.normalize_op(raw) == ""
    assert c.classify_xref(raw, "src") is DEREF


@pytest.mark.parametrize("value", [None, 6, 6.0, b"MLIL_LOAD", ["MLIL_LOAD"], object(), bn.MediumLevelILOperation.MLIL_LOAD])
def test_non_string_operations_are_unknown(value):
    assert c.normalize_op(value) == ""
    assert c.classify_xref(value, "src") is DEREF
    assert c.is_known_op(value) is False


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("dest", "dest"),
        ("dst", "dest"),
        ("DST", "dest"),
        ("destination", "dest"),
        ("source", "src"),
        (" Src ", "src"),
        ("params", "params"),
        ("param", "params"),
        ("parameters", "params"),
        ("args", "params"),
        ("argument", "params"),
        ("params[2]", "params"),
        ("params[ 12 ]", "params"),
        ("params[]", "params"),
        ("lhs", "left"),
        ("rhs", "right"),
        ("cond", "condition"),
        ("output_exprs", "output_exprs"),
        ("", ""),
        ("2nd", ""),
        ("dest!", ""),
        ("d\u00e9st", ""),
        ("x" * 65, ""),
        ("y" * 300, ""),
    ],
)
def test_normalize_role(raw, expected):
    assert c.normalize_role(raw) == expected


@pytest.mark.parametrize("value", [None, 1, b"dest", ("dest",)])
def test_non_string_roles_are_empty(value):
    assert c.normalize_role(value) == ""
    assert c.classify_xref("MLIL_STORE", value) is DEREF
    assert c.classify_xref("MLIL_LOAD", value) is READ


def test_is_known_op_and_is_transparent():
    assert c.is_known_op("mlil_store")
    assert not c.is_known_op("MLIL_NOP")
    assert c.is_transparent("MLIL_ADD", "left") and c.is_transparent("MLIL_ADD", "right")
    assert c.is_transparent("MLIL_SUB", "left") and not c.is_transparent("MLIL_SUB", "right")
    assert c.is_transparent("LLIL_ZX", "src") and c.is_transparent("HLIL_LOW_PART", "src")
    assert c.is_transparent("MLIL_CALL_PARAM", "src") and c.is_transparent("MLIL_CALL_PARAM", "")
    assert not c.is_transparent("MLIL_AND", "left")
    assert not c.is_transparent("MLIL_LOAD", "src")
    assert not c.is_transparent(None, None)


# ------------------------------------------------------------------- paths


def P(*steps):
    return [tuple(step.split(":")) for step in steps]


@pytest.mark.parametrize(
    "path, expected",
    [
        ([], DEREF),
        (P("MLIL_LOAD:src"), READ),
        (P("MLIL_LOAD:src", "MLIL_SET_VAR:src"), READ),
        (P("MLIL_STORE:dest"), WRITE),
        (P("MLIL_STORE:src"), ADDR),
        (P("MLIL_STORE:"), DEREF),
        # pointer arithmetic is looked through
        (P("MLIL_ADD:left", "MLIL_LOAD:src", "MLIL_SET_VAR:src"), READ),
        (P("MLIL_ADD:right", "MLIL_STORE:dest"), WRITE),
        (P("MLIL_SUB:left", "MLIL_LOAD:src"), READ),
        (P("MLIL_SUB:right", "MLIL_LOAD:src"), ADDR),
        (P("MLIL_ZX:src", "MLIL_ADD:left", "MLIL_LOAD:src"), READ),
        (P("MLIL_LOW_PART:src", "MLIL_STORE:dest"), WRITE),
        (P("MLIL_ADD:left"), ADDR),
        (P("MLIL_ADD:left", "MLIL_ADD:right"), ADDR),
        (P("MLIL_ADD:left", "MLIL_SET_VAR:src"), ADDR),
        (P("MLIL_AND:left", "MLIL_LOAD:src"), ADDR),
        (P("MLIL_MUL:left", "MLIL_LOAD:src"), ADDR),
        # calls
        (P("MLIL_CALL:dest"), CALL),
        (P("MLIL_CALL:params"), ADDR),
        (P("MLIL_CALL_PARAM:src", "MLIL_CALL_UNTYPED:params"), ADDR),
        (P("MLIL_LOAD:src", "MLIL_CALL:dest"), READ),
        (P("MLIL_STORE_OUTPUT:dest", "MLIL_CALL:output"), WRITE),
        (P("MLIL_TAILCALL:dest"), CALL),
        (P("MLIL_ADD:left", "MLIL_CALL:dest"), CALL),
        # control flow and comparisons
        (P("MLIL_JUMP_TO:dest"), CALL),
        (P("MLIL_LOAD:src", "MLIL_ADD:left", "MLIL_LOAD:src", "MLIL_JUMP_TO:dest"), READ),
        (P("MLIL_CMP_E:right", "MLIL_IF:condition"), ADDR),
        (P("MLIL_RET:src"), ADDR),
        (P("MLIL_INTRINSIC:params"), DEREF),
        (P("MLIL_UNIMPL_MEM:src", "MLIL_SET_VAR:src"), DEREF),
        # LLIL
        (P("LLIL_LOAD:src", "LLIL_SET_REG:src"), READ),
        (P("LLIL_STORE:dest"), WRITE),
        (P("LLIL_ADD:left", "LLIL_STORE:dest"), WRITE),
        (P("LLIL_PUSH:src"), ADDR),
        (P("LLIL_CALL:dest"), CALL),
        (P("LLIL_RET:dest"), CALL),
        (P("LLIL_SET_REG:src"), ADDR),
        # HLIL dereferences take their direction from the context
        (P("HLIL_DEREF:src", "HLIL_ASSIGN:dest"), WRITE),
        (P("HLIL_DEREF:src", "HLIL_ASSIGN:src"), READ),
        (P("HLIL_DEREF:src"), READ),
        (P("HLIL_DEREF:src", "HLIL_STRUCT_FIELD:src", "HLIL_ASSIGN:dest"), WRITE),
        (P("HLIL_DEREF:src", "HLIL_STRUCT_FIELD:src", "HLIL_ARRAY_INDEX:src", "HLIL_ASSIGN_UNPACK:dest"), WRITE),
        (P("HLIL_DEREF_FIELD:src", "HLIL_ADDRESS_OF:src"), ADDR),
        (P("HLIL_DEREF:src", "HLIL_DEREF:src", "HLIL_ASSIGN:dest"), READ),
        (P("HLIL_ADD:left", "HLIL_DEREF:src", "HLIL_ASSIGN:dest"), WRITE),
        (P("HLIL_ARRAY_INDEX:src", "HLIL_ASSIGN:dest"), WRITE),
        (P("HLIL_ARRAY_INDEX_SSA:src", "HLIL_ASSIGN_MEM_SSA:dest"), WRITE),
        (P("HLIL_ARRAY_INDEX:index", "HLIL_ASSIGN:dest"), ADDR),
        (P("HLIL_DEREF:src", "HLIL_CALL:params"), READ),
        (P("HLIL_DEREF_SSA:src", "HLIL_STRUCT_FIELD:src"), READ),
        (P("HLIL_ASSIGN:dest"), WRITE),
        (P("HLIL_CALL:dest"), CALL),
    ],
)
def test_classify_path(path, expected):
    assert c.classify_path(path) is expected
    assert c.classify_path(tuple(path)) is expected
    assert c.classify_path(iter(path)) is expected
    assert c.classify_path([list(step) for step in path]) is expected


def test_classify_path_normalizes_each_step():
    path = [("<MediumLevelILOperation.MLIL_ADD: 23>", "LEFT"), ("mlil_load", " Src ")]
    assert c.classify_path(path) is READ


@pytest.mark.parametrize(
    "path",
    [None, 5, "MLIL_LOAD", [None], [("MLIL_LOAD",)], [("MLIL_LOAD", "src", "x")], [object()], [(1, 2)]],
)
def test_malformed_paths_are_undetermined_or_safe(path):
    kind = c.classify_path(path)
    assert kind in ACCESS_KINDS
    if path in (None, 5, [None], [("MLIL_LOAD",)], [("MLIL_LOAD", "src", "x")], [(1, 2)]):
        assert kind is DEREF


def test_classify_path_from_a_failing_iterator():
    def steps():
        yield ("MLIL_DEREF_THAT_IS_NOT", "src")
        raise RuntimeError("broken iterator")

    assert c.classify_path(steps()) is DEREF


def test_classify_path_reads_at_most_max_path_length_steps():
    assert c.classify_path([("MLIL_LOAD", "src")] + [("junk", "junk")] * 1000) is READ
    long_arithmetic = [("MLIL_ADD", "left")] * (c.MAX_PATH_LENGTH + 5) + [("MLIL_LOAD", "src")]
    assert c.classify_path(long_arithmetic) is ADDR
    just_fits = [("MLIL_ADD", "left")] * (c.MAX_PATH_LENGTH - 1) + [("MLIL_LOAD", "src")]
    assert c.classify_path(just_fits) is READ


# --------------------------------------------------------------------- fuzzing


def test_fuzz_random_operation_names_default_to_deref():
    rng = random.Random(42)
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_ .<>:-\u00e9\u0130\u0131\t"
    unknown = 0
    for _ in range(5000):
        name = "".join(rng.choice(alphabet) for _ in range(rng.randrange(0, 24)))
        role = "".join(rng.choice(alphabet) for _ in range(rng.randrange(0, 10)))
        kind = c.classify_xref(name, role)
        assert kind in ACCESS_KINDS
        if c.normalize_op(name) not in c.KNOWN_OPS:
            unknown += 1
            assert kind is DEREF
    assert unknown >= 4990


def test_fuzz_random_names_with_real_prefixes_default_to_deref():
    rng = random.Random(42)
    for _ in range(3000):
        name = rng.choice(["MLIL_", "LLIL_", "HLIL_"]) + "".join(
            rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ_") for _ in range(rng.randrange(1, 12))
        )
        expected = DEREF if name not in c.KNOWN_OPS else c.classify_xref(name, "src")
        assert c.classify_xref(name, "src") is expected


def _mutate(rng: random.Random, name: str) -> str:
    choice = rng.randrange(6)
    if choice == 0:
        return name.lower()
    if choice == 1:
        position = rng.randrange(len(name))
        return name[:position] + rng.choice("XYZ_9 .") + name[position + 1 :]
    if choice == 2:
        return rng.choice(["", " ", "\t", "Enum.", "<"]) + name + rng.choice(["", " ", "_", ": 1>", ">"])
    if choice == 3:
        return name[: rng.randrange(1, len(name) + 1)]
    if choice == 4:
        return name + rng.choice(["_SSA", "_X", "2"])
    return "".join(char.lower() if rng.random() < 0.5 else char for char in name)


def test_fuzz_mutated_operation_names():
    rng = random.Random(42)
    known = sorted(c.KNOWN_OPS)
    roles = ["src", "dest", "params", "left", "index", "", "dst"]
    for _ in range(4000):
        name = _mutate(rng, rng.choice(known))
        role = rng.choice(roles)
        kind = c.classify_xref(name, role)
        canonical = c.normalize_op(name)
        if canonical in c.KNOWN_OPS:
            assert kind is c.classify_xref(canonical, role)
        else:
            assert kind is DEREF


def test_fuzz_random_paths_are_safe_and_deterministic():
    rng = random.Random(42)
    ops = sorted(c.KNOWN_OPS) + ["JUNK", "", "MLIL_NOP", "HLIL_STRUCT_FIELD"]
    roles = ["src", "dest", "params", "left", "right", "index", "", "output", "condition"]
    for _ in range(3000):
        path = [(rng.choice(ops), rng.choice(roles)) for _ in range(rng.randrange(0, 8))]
        first = c.classify_path(path)
        assert first in ACCESS_KINDS
        assert c.classify_path(list(path)) is first


def test_fuzz_single_step_paths_match_single_step_classification():
    rng = random.Random(42)
    ops = sorted(c.KNOWN_OPS)
    roles = ["src", "dest", "params", "left", "right", "index", "", "stack"]
    for _ in range(3000):
        op, role = rng.choice(ops), rng.choice(roles)
        expected = READ if (op in c.DEREF_OPS and role == "src") else c.classify_xref(op, role)
        assert c.classify_path([(op, role)]) is expected


def test_fuzz_transparent_prefixes_do_not_change_the_result():
    rng = random.Random(42)
    transparent = [("MLIL_ADD", "left"), ("MLIL_ADD", "right"), ("MLIL_SUB", "left"), ("MLIL_ZX", "src"), ("LLIL_SX", "src")]
    deciders = [("MLIL_LOAD", "src"), ("MLIL_STORE", "dest"), ("MLIL_STORE", "src"), ("MLIL_CALL", "dest"), ("MLIL_SET_VAR", "src")]
    for _ in range(2000):
        decider = rng.choice(deciders)
        prefix = [rng.choice(transparent) for _ in range(rng.randrange(0, 6))]
        assert c.classify_path(prefix + [decider]) is c.classify_xref(*decider)


@pytest.mark.parametrize(
    ("name", "pointer", "kind"),
    [
        ("_mm_mask_loadu_epi8", 2, AccessKind.READ),  # (src, k, mem)
        ("_mm512_mask_load_ps", 2, AccessKind.READ),
        ("_mm512_maskz_load_ps", 1, AccessKind.READ),  # (k, mem)
        ("_mm256_maskz_loadu_epi32", 1, AccessKind.READ),
        ("_mm_loadh_pi", 1, AccessKind.READ),  # (a, mem)
        ("_mm_loadl_pd", 1, AccessKind.READ),
        ("_mm_maskmoveu_si128", 2, AccessKind.WRITE),  # (a, mask, mem)
        ("_m_maskmovq", 2, AccessKind.WRITE),
        # unchanged: the pointer comes first
        ("_mm_loadu_si128", 0, AccessKind.READ),
        ("_mm_loadl_epi64", 0, AccessKind.READ),
        ("_mm_maskload_ps", 0, AccessKind.READ),
        ("_mm512_mask_storeu_epi8", 0, AccessKind.WRITE),
        ("_mm_maskstore_ps", 0, AccessKind.WRITE),
    ],
)
def test_x86_vector_intrinsics_use_the_intel_pointer_position(name, pointer, kind):
    assert c.classify_intrinsic(name, pointer) == (kind,)
    other = 0 if pointer else 1
    assert c.classify_intrinsic(name, other) == (AccessKind.ADDR_TAKEN,)
