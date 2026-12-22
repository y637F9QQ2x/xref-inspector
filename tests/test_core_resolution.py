"""Classification of implicit loads, intrinsics and struct fields; the data-flow search tier; enum constants of trees."""

from __future__ import annotations

import pytest

from xref_inspector.core import classifier as c
from xref_inspector.core.iltree import (
    FORM_BIT,
    FORM_CLEAR,
    FORM_PLAIN,
    TIER_BEST,
    TIER_CONSTANT,
    TIER_VALUE,
    ILNode,
    Reference,
    TreeConstant,
    TreeLimits,
    classify_tree,
    find_field_accesses,
    find_references,
    tree_constants,
)
from xref_inspector.core.models import AccessKind

R, W, A, C, U = AccessKind.READ, AccessKind.WRITE, AccessKind.ADDR_TAKEN, AccessKind.CALL, AccessKind.UNKNOWN
T = 0x404000


def leaf(op, value, addr=None, size=None):
    return ILNode(op, (), (("constant", value),), addr, False, None, size)


def node(op, *operands, addr=None, value=None, size=None, label="", ints=()):
    return ILNode(op, tuple(operands), tuple(ints), addr, False, value, size, label)


def var(name="x8", value=None, addr=None, op="MLIL_VAR"):
    return node(op, addr=addr, value=value)


# ------------------------------------------------------------- implicit loads


@pytest.mark.parametrize(
    "tree, expected",
    [
        # call [__imp_CreateFileW]: a read of the import slot, not a call of it
        (node("MLIL_CALL", ("dest", leaf("MLIL_IMPORT", T)), ("params", leaf("MLIL_CONST", 0))), (R,)),
        # mov rsi, [__imp_X]
        (node("MLIL_SET_VAR", ("src", leaf("MLIL_IMPORT", T))), (R,)),
        # the slot's value passed as an argument
        (node("MLIL_CALL", ("dest", leaf("MLIL_CONST_PTR", 0x401500)), ("params", leaf("MLIL_IMPORT", T))), (R,)),
        (node("HLIL_CALL", ("dest", leaf("HLIL_IMPORT", T))), (R,)),
        (node("MLIL_SET_VAR", ("src", leaf("MLIL_CONST_DATA", T))), (R,)),
        # lea rsi, [__imp_X]: the slot's address is taken
        (node("MLIL_SET_VAR", ("src", leaf("MLIL_CONST_PTR", T))), (A,)),
    ],
)
def test_import_and_constant_data_leaves_are_reads(tree, expected):
    assert classify_tree(tree, T, T + 8)[0] == expected


def test_classify_reference_entry_point():
    assert c.classify_reference([("MLIL_CALL", "dest")]) == (C,)
    assert c.classify_reference([("MLIL_CALL", "dest")], leaf_op="mlil_import") == (R,)
    assert c.classify_reference([]) == (U,)
    assert c.classify_reference(None) == (U,)  # type: ignore[arg-type]
    assert c.classify_reference([("MLIL_LOAD", "src")], positions="x", labels=5) == (R,)  # type: ignore[arg-type]


# ----------------------------------------------------------------- intrinsics


@pytest.mark.parametrize(
    "name, index, expected",
    [
        ("__builtin_memcpy", 0, (W,)),
        ("__builtin_memcpy", 1, (R,)),
        ("__builtin_memcpy", 2, (A,)),
        ("__builtin_memmove", 1, (R,)),
        ("__builtin_strcpy", 0, (W,)),
        ("__builtin_strncpy", 1, (R,)),
        ("__builtin_wcscpy", 0, (W,)),
        ("__builtin_wmemcpy", 0, (W,)),
        ("__memcpy_chk", 0, (W,)),
        ("__builtin_strcat", 0, (R, W)),
        ("__builtin_strcat", 1, (R,)),
        ("__builtin_memset", 0, (W,)),
        ("__builtin_memset", 1, (A,)),
        ("__builtin_bzero", 0, (W,)),
        ("__builtin_memcmp", 1, (R,)),
        ("__builtin_strlen", 0, (R,)),
        ("__ldxr", 0, (R,)),
        ("__ldaxr", 0, (R,)),
        ("__ldarb", 0, (R,)),
        ("__stxr", 0, (W,)),
        ("__stxr", 1, (W,)),
        ("__stlxr", 1, (W,)),
        ("__stlr", 0, (W,)),
        ("__ldadd", 1, (R, W)),
        ("__ldaddal", 0, (R, W)),
        ("__ldclrl", 0, (R, W)),
        ("__casal", 2, (R, W)),
        ("__swp", 0, (R, W)),
        ("_InterlockedIncrement", 0, (R, W)),
        ("_InterlockedCompareExchange64", 0, (R, W)),
        ("__sync_fetch_and_add", 0, (R, W)),
        ("__atomic_store_n", 0, (R, W)),
        ("_mm_storeu_si128", 0, (W,)),
        ("_mm256_store_ps", 1, (A,)),
        ("_mm_loadu_si128", 0, (R,)),
        ("_mm_stream_si32", 0, (W,)),
        ("__cpuid", 0, (U,)),
        ("vaddq_f32", 0, (U,)),
        ("", 0, (U,)),
        (None, 0, (U,)),
        ("x" * 200, 0, (U,)),
        ("\u00e9memcpy", 0, (U,)),
        ("__builtin_memcpy", None, (A,)),
        ("__builtin_memcpy", True, (A,)),
    ],
)
def test_classify_intrinsic(name, index, expected):
    assert c.classify_intrinsic(name, index) == expected


def test_intrinsic_parameters_in_trees():
    memcpy = node(
        "MLIL_INTRINSIC",
        ("params", var("rdi")),
        ("params", node("MLIL_ADD", ("left", leaf("MLIL_CONST_PTR", T)), ("right", leaf("MLIL_CONST", 8)))),
        ("params", leaf("MLIL_CONST", 16)),
        label="__builtin_memcpy",
    )
    (ref,) = find_references(memcpy, T, T + 8).references
    assert ref.kinds == (R,) and ref.positions == (0, 1) and ref.labels == ("", "__builtin_memcpy")
    memset = node("MLIL_INTRINSIC", ("params", leaf("MLIL_CONST_PTR", T)), ("params", leaf("MLIL_CONST", 0)), label="__builtin_memset")
    assert classify_tree(memset, T, T + 1)[0] == (W,)
    # LLIL intrinsics wrap their parameters in a CALL_PARAM list
    lse = node(
        "LLIL_INTRINSIC",
        ("param", node("LLIL_CALL_PARAM", ("src", var("w1", op="LLIL_REG")), ("src", leaf("LLIL_CONST_PTR", T)))),
        label="__ldaddal",
    )
    assert classify_tree(lse, T, T + 4)[0] == (R, W)
    unknown = node("MLIL_INTRINSIC", ("params", leaf("MLIL_CONST_PTR", T)), label="__cpuid")
    assert classify_tree(unknown, T, T + 1)[0] == (U,)
    nameless = node("MLIL_MEMORY_INTRINSIC_SSA", ("params", leaf("MLIL_CONST_PTR", T)))
    assert classify_tree(nameless, T, T + 1)[0] == (U,)
    assert c.classify_xref("MLIL_INTRINSIC", "params") is U  # no name, no rule


def test_decisive_step():
    assert c.decisive_step([]) == -1
    assert c.decisive_step([("MLIL_ADD", "left"), ("MLIL_LOAD", "src")]) == 1
    assert c.decisive_step([("MLIL_ADD", "left")]) == 0


# ---------------------------------------------------------------- access sizes


def test_access_sizes():
    load = node("MLIL_SET_VAR", ("src", node("MLIL_LOAD", ("src", leaf("MLIL_CONST_PTR", T)), size=4)), size=0)
    assert find_references(load, T, T + 1).references[0].access_size == 4
    store = node("MLIL_STORE", ("dest", node("MLIL_ADD", ("left", leaf("MLIL_CONST_PTR", T)), ("right", var()))), ("src", leaf("MLIL_CONST", 1)), size=2)
    assert find_references(store, T, T + 1).references[0].access_size == 2
    stored_pointer = node("MLIL_STORE", ("dest", var()), ("src", leaf("MLIL_CONST_PTR", T)), size=8)
    assert find_references(stored_pointer, T, T + 1).references[0].access_size is None  # ADDR_TAKEN: no access
    deref = node("HLIL_ASSIGN", ("dest", node("HLIL_DEREF", ("src", leaf("HLIL_CONST_PTR", T)), size=1)), ("src", leaf("HLIL_CONST", 0)))
    ref = find_references(deref, T, T + 1).references[0]
    assert ref.kinds == (W,) and ref.access_size == 1
    imported = node("MLIL_SET_VAR", ("src", leaf("MLIL_IMPORT", T, size=8)))
    assert find_references(imported, T, T + 1).references[0].access_size == 8
    sizeless = node("MLIL_LOAD", ("src", leaf("MLIL_CONST_PTR", T)), size=0)
    assert find_references(sizeless, T, T + 1).references[0].access_size is None
    assert Reference(T, "MLIL_CONST_PTR", (), None).access_size is None


def test_reference_detail_fields_do_not_affect_equality():
    a = Reference(T, "MLIL_CONST_PTR", (("MLIL_LOAD", "src"),), 0x10, TIER_CONSTANT, (0,), ("",), (4,), 8)
    b = Reference(T, "MLIL_CONST_PTR", (("MLIL_LOAD", "src"),), 0x10)
    assert a == b and a.tier == TIER_CONSTANT
    assert a != Reference(T, "MLIL_CONST_PTR", (("MLIL_LOAD", "src"),), 0x10, TIER_VALUE)


# --------------------------------------------------------- struct offsets


def test_load_struct_base_plus_offset_into_the_target():
    base = 0x403FF0
    tree = node("MLIL_SET_VAR", ("src", node("MLIL_LOAD_STRUCT", ("src", leaf("MLIL_CONST_PTR", base)), ints=(("offset", 0x18),), size=4)))
    (ref,) = find_references(tree, T, T + 0x10).references
    assert ref.value == T + 8 and ref.kinds == (R,) and ref.access_size == 4
    store = node("MLIL_STORE_STRUCT", ("dest", leaf("MLIL_CONST_PTR", base)), ("src", leaf("MLIL_CONST", 1)), ints=(("offset", 0x10),), size=8)
    (ref,) = find_references(store, T, T + 1).references
    assert ref.value == T and ref.kinds == (W,)
    # the struct base inside the target with the field beyond it still counts (the base is the reference)
    beyond = node("MLIL_STORE_STRUCT", ("dest", leaf("MLIL_CONST_PTR", T)), ("src", leaf("MLIL_CONST", 1)), ints=(("offset", 0x40),))
    assert [ref.value for ref in find_references(beyond, T, T + 8).references] == [T]
    # a constant in the stored value is not offset
    value = node("MLIL_STORE_STRUCT", ("dest", var()), ("src", leaf("MLIL_CONST_PTR", T - 0x10)), ints=(("offset", 0x10),))
    assert find_references(value, T, T + 1).references == ()


# ------------------------------------------------------------ value tier


def test_value_tier_resolves_registers_holding_the_address():
    # ARM64 adrp x8, page; add x8, x8, #off; ldr w0, [x8]: MLIL at the ldr is w0 = [x8].d
    ldr = node("MLIL_SET_VAR", ("src", node("MLIL_LOAD", ("src", var("x8", value=T + 4)), size=4)))
    assert find_references(ldr, T, T + 8).references == ()  # no constant
    (ref,) = find_references(ldr, T, T + 8, tier=TIER_VALUE).references
    assert ref.value == T + 4 and ref.kinds == (R,) and ref.tier == TIER_VALUE and ref.leaf_op == "MLIL_VAR" and ref.access_size == 4
    assert find_references(ldr, T, T + 8, tier=TIER_BEST).references == (ref,)
    # MIPS lw v0, off($gp): [gp + off] with gp known
    gp = node("LLIL_SET_REG", ("src", node("LLIL_LOAD", ("src", node("LLIL_ADD", ("left", var("gp", value=T - 0x7FF0, op="LLIL_REG")), ("right", leaf("LLIL_CONST", 0x7FF0)), value=T)), size=4)))
    (ref,) = find_references(gp, T, T + 4, tier=TIER_VALUE).references
    assert ref.leaf_op == "LLIL_ADD" and ref.kinds == (R,)  # the matching sum stops the search: gp itself is not reported
    # a store through a resolved register
    sw = node("MLIL_STORE", ("dest", var("v0", value=T)), ("src", leaf("MLIL_CONST", 0)), size=4)
    assert classify_tree(sw, T, T + 4, tier=TIER_VALUE)[0] == (W,)
    # a loaded value that is the target's address (a GOT slot holding &target) is the address taken
    got = node("MLIL_SET_VAR", ("src", node("MLIL_LOAD", ("src", var("x8")), value=T, size=8)))
    assert classify_tree(got, T, T + 1, tier=TIER_VALUE)[0] == (A,)
    # ... and called through: a call of the target
    call = node("MLIL_CALL", ("dest", node("MLIL_LOAD", ("src", var("x8")), value=T, size=8)))
    assert classify_tree(call, T, T + 1, tier=TIER_VALUE)[0] == (C,)


def test_value_tier_folds_constant_sums_and_struct_offsets():
    # A + 0x20 lands in the next variable B
    folded = node("MLIL_SET_VAR", ("src", node("MLIL_LOAD", ("src", node("MLIL_ADD", ("left", leaf("MLIL_CONST_PTR", T - 0x20)), ("right", leaf("MLIL_CONST", 0x20)))), size=4)))
    assert find_references(folded, T, T + 4).references == ()
    (ref,) = find_references(folded, T, T + 4, tier=TIER_VALUE).references
    assert ref.value == T and ref.kinds == (R,)
    minus = node("MLIL_SET_VAR", ("src", node("MLIL_SUB", ("left", leaf("MLIL_CONST", T + 8)), ("right", leaf("MLIL_CONST", 8)))))
    assert [ref.value for ref in find_references(minus, T, T + 1, tier=TIER_VALUE).references] == [T]
    struct = node("MLIL_SET_VAR", ("src", node("MLIL_LOAD_STRUCT", ("src", var("x8", value=T - 0x100)), ints=(("offset", 0x104),), size=4)))
    (ref,) = find_references(struct, T, T + 8, tier=TIER_VALUE).references
    assert ref.value == T + 4 and ref.kinds == (R,)
    not_folded = node("MLIL_ADD", ("left", leaf("MLIL_CONST_PTR", T)), ("right", var()))
    assert find_references(node("MLIL_SET_VAR", ("src", not_folded)), T, T + 1, tier=TIER_VALUE).references == ()
    three = node("MLIL_ADD", ("left", leaf("MLIL_CONST", 1)), ("right", leaf("MLIL_CONST", 2)), ("x", leaf("MLIL_CONST", 3)))
    assert find_references(node("MLIL_SET_VAR", ("src", three)), 3, 4, tier=TIER_VALUE).references == ()
    imported_sum = node("MLIL_ADD", ("left", leaf("MLIL_IMPORT", T)), ("right", leaf("MLIL_CONST", 0)))
    assert find_references(node("MLIL_SET_VAR", ("src", imported_sum)), T, T + 1, tier=TIER_VALUE).references == ()


def test_value_tier_never_matches_the_root_or_statements_or_constants():
    root = node("MLIL_LOAD", ("src", var()), value=T)
    assert find_references(root, T, T + 1, tier=TIER_VALUE).references == ()  # the root is the statement
    statement = node("MLIL_SET_VAR", ("src", node("MLIL_CALL", ("dest", var()), value=T)))
    assert find_references(statement, T, T + 1, tier=TIER_VALUE).references == ()
    constant = node("MLIL_SET_VAR", ("src", ILNode("MLIL_CONST", (), (("constant", 0),), None, False, T)))
    assert find_references(constant, T, T + 1, tier=TIER_VALUE).references == ()


def test_value_tier_respects_the_site_and_limits():
    tree = node(
        "MLIL_STORE",
        ("dest", var("x8", value=T, addr=0x401008)),
        ("src", node("MLIL_LOAD", ("src", var("x9", value=T, addr=0x401000)), addr=0x401000)),
    )
    assert [ref.addr for ref in find_references(tree, T, T + 1, tier=TIER_VALUE, site=0x401000).references] == [0x401000]
    assert find_references(tree, T, T + 1, tier=TIER_VALUE, site=0x401004, strict_site=True).references == ()
    capped = find_references(tree, T, T + 1, tier=TIER_VALUE, limits=TreeLimits(max_references=1))
    assert len(capped.references) == 1 and capped.truncated
    with pytest.raises(ValueError):
        find_references(tree, T, T + 1, tier="dataflow")


def test_best_tier_prefers_constants():
    tree = node("MLIL_STORE", ("dest", leaf("MLIL_CONST_PTR", T)), ("src", var("x8", value=T)))
    refs = find_references(tree, T, T + 1, tier=TIER_BEST).references
    assert [ref.tier for ref in refs] == [TIER_CONSTANT]
    only_values = node("MLIL_STORE", ("dest", var("x8", value=T)), ("src", leaf("MLIL_CONST", 0)))
    assert [ref.tier for ref in find_references(only_values, T, T + 1, tier=TIER_BEST).references] == [TIER_VALUE]


# --------------------------------------------------------------- ILNode fields


@pytest.mark.parametrize(
    "kwargs, error",
    [
        ({"value": True}, TypeError),
        ({"value": 1 << 64}, ValueError),
        ({"value": -(1 << 63) - 1}, ValueError),
        ({"size": -1}, ValueError),
        ({"size": (1 << 16) + 1}, ValueError),
        ({"size": "4"}, TypeError),
        ({"label": 5}, TypeError),
        ({"label": "x" * 300}, ValueError),
    ],
)
def test_ilnode_validates_value_size_and_label(kwargs, error):
    with pytest.raises(error):
        ILNode("X", **kwargs)


def test_build_tree_keeps_value_size_and_label():
    from xref_inspector.core.iltree import NodeInfo, build_tree

    class Obj:
        def __init__(self, info):
            self.info = info

    leaf_obj = Obj(NodeInfo("MLIL_VAR", (), (), 0x10, T, 8, ""))
    root_obj = Obj(NodeInfo("MLIL_INTRINSIC", (("params", leaf_obj),), (), 0x10, None, 0, "__builtin_memset"))
    tree = build_tree(root_obj, lambda obj: obj.info if isinstance(obj, Obj) else None)
    assert tree.label == "__builtin_memset" and tree.size == 0
    child = tree.operands[0][1]
    assert (child.value, child.size) == (T, 8)

    class Weird:
        op = "MLIL_VAR"
        children = ()
        ints = ()
        addr = None
        value = 1 << 70
        size = -3
        label = "y" * 999

    weird = build_tree("w", lambda obj: Weird())
    assert (weird.value, weird.size, weird.label) == (None, None, "")


# ---------------------------------------------------------------- type fields


def deref_field(offset, src=None, size=4, addr=None):
    return node("HLIL_DEREF_FIELD", ("src", src or var("arg1", op="HLIL_VAR")), ints=(("offset", offset), ("member_index", 1)), size=size, addr=addr)


def test_field_accesses_are_classified_from_their_context():
    write = node("HLIL_ASSIGN", ("dest", deref_field(8)), ("src", leaf("HLIL_CONST", 1)))
    (ref,) = find_field_accesses(write, 8).references
    assert ref.kinds == (W,) and ref.leaf_op == "HLIL_DEREF_FIELD" and ref.value == 8 and ref.access_size == 4
    read = node("HLIL_VAR_INIT", ("src", deref_field(8)))
    assert find_field_accesses(read, 8).references[0].kinds == (R,)
    taken = node("HLIL_CALL", ("params", node("HLIL_ADDRESS_OF", ("src", deref_field(8)))))
    assert find_field_accesses(taken, 8).references[0].kinds == (A,)
    assert find_field_accesses(write, 4).references == ()


def test_nested_struct_fields_use_the_outer_offset():
    # a->inner.x = 1 with inner at 0x10 and x at 4 inside it
    nested = node("HLIL_ASSIGN", ("dest", node("HLIL_STRUCT_FIELD", ("src", deref_field(0x10, size=8)), ints=(("offset", 4),), size=4)), ("src", leaf("HLIL_CONST", 1)))
    outer = find_field_accesses(nested, 0x14).references
    assert [ref.leaf_op for ref in outer] == ["HLIL_STRUCT_FIELD"] and outer[0].kinds == (W,)
    assert [ref.kinds for ref in find_field_accesses(nested, 0x10).references] == [(W,)]  # writing a->inner.x writes a->inner
    assert [ref.leaf_op for ref in find_field_accesses(nested, 4).references] == ["HLIL_STRUCT_FIELD"]  # the inner type's offset
    loose = node("HLIL_STRUCT_FIELD", ("src", var("s", op="HLIL_VAR")), ints=(("offset", 4),))
    assert len(find_field_accesses(loose, 4).references) == 1
    no_offset = node("HLIL_STRUCT_FIELD", ("src", node("HLIL_DEREF_FIELD", ("src", var()))), ints=(("offset", 4),))
    assert len(find_field_accesses(no_offset, 4).references) == 1


def typed_field(op, offset, type_name, src=None, size=4):
    return node(op, ("src", src or var("p", op="HLIL_VAR")), ints=(("offset", offset),), size=size, label=type_name)


def test_field_accesses_of_another_structure_type_are_dropped():
    # a->timeout = b->count with A.timeout and B.count both at offset 4
    both = node("HLIL_ASSIGN", ("dest", typed_field("HLIL_DEREF_FIELD", 4, "A")), ("src", typed_field("HLIL_DEREF_FIELD", 4, "B")))
    assert [ref.kinds for ref in find_field_accesses(both, 4, type_name="A").references] == [(W,)]
    assert [ref.kinds for ref in find_field_accesses(both, 4, type_name="B").references] == [(R,)]
    assert len(find_field_accesses(both, 4).references) == 2  # no type given: every access
    assert len(find_field_accesses(both, 4, type_name="C").references) == 2  # no access names it: keep all
    # an untyped access is kept beside a typed one
    mixed = node("HLIL_ASSIGN", ("dest", typed_field("HLIL_DEREF_FIELD", 4, "A")), ("src", typed_field("HLIL_DEREF_FIELD", 4, "")))
    assert len(find_field_accesses(mixed, 4, type_name="A").references) == 2
    # MLIL [rax+8].q = [rcx+8].q
    store = node(
        "MLIL_STORE_STRUCT",
        ("dest", var("rax")),
        ("src", node("MLIL_LOAD_STRUCT", ("src", var("rcx")), ints=(("offset", 8),), size=8, label="Other")),
        ints=(("offset", 8),),
        size=8,
        label="Config",
    )
    assert [ref.kinds for ref in find_field_accesses(store, 8, type_name="Config").references] == [(W,)]
    with pytest.raises(TypeError):
        find_field_accesses(both, 4, type_name=b"A")  # type: ignore[arg-type]


def test_nested_field_types_use_the_outer_structure_for_the_outer_offset():
    # p->a = p->inner.y with P.a at 4, P.inner at 0x10 and Inner.y at 4: y's own offset is Inner's
    inner_y = typed_field("HLIL_STRUCT_FIELD", 4, "Inner", src=typed_field("HLIL_DEREF_FIELD", 0x10, "P", size=8))
    assign = node("HLIL_ASSIGN", ("dest", typed_field("HLIL_DEREF_FIELD", 4, "P")), ("src", inner_y))
    found = find_field_accesses(assign, 4, type_name="P").references
    assert [(ref.leaf_op, ref.kinds) for ref in found] == [("HLIL_DEREF_FIELD", (W,))]
    found = find_field_accesses(assign, 4, type_name="Inner").references
    assert [(ref.leaf_op, ref.kinds) for ref in found] == [("HLIL_STRUCT_FIELD", (R,))]
    # the outer offset of p->inner.y (0x10 + 4) is in P
    found = find_field_accesses(assign, 0x14, type_name="P").references
    assert [(ref.leaf_op, ref.kinds) for ref in found] == [("HLIL_STRUCT_FIELD", (R,))]


@pytest.mark.parametrize(
    "op, expected",
    [
        ("MLIL_LOAD_STRUCT", R),
        ("MLIL_STORE_STRUCT", W),
        ("MLIL_VAR_FIELD", R),
        ("MLIL_SET_VAR_FIELD", W),
        ("MLIL_ADDRESS_OF_FIELD", A),
    ],
)
def test_mlil_field_operations(op, expected):
    tree = node("MLIL_SET_VAR", ("src", node(op, ("src", var()), ints=(("offset", 0x18),), size=8)))
    (ref,) = find_field_accesses(tree, 0x18).references
    assert ref.kinds == (expected,) and ref.access_size == 8


def test_field_access_site_filter_limits_and_validation():
    tree = node("HLIL_ASSIGN", ("dest", deref_field(8, addr=0x401010)), ("src", deref_field(8, addr=0x401000)))
    assert [ref.addr for ref in find_field_accesses(tree, 8, site=0x401000).references] == [0x401000]
    assert find_field_accesses(tree, 8, site=0x401004, strict_site=True).references == ()
    capped = find_field_accesses(tree, 8, limits=TreeLimits(max_references=1))
    assert len(capped.references) == 1 and capped.truncated
    for bad in (-1, 1 << 64, True, "8"):
        with pytest.raises(ValueError):
            find_field_accesses(tree, bad)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        find_field_accesses(tree, 8, site="x")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        find_field_accesses("tree", 8)  # type: ignore[arg-type]


# ------------------------------------------------------------- enum constants


def test_tree_constants_skip_address_computations():
    tree = node(
        "MLIL_STORE",
        ("dest", node("MLIL_ADD", ("left", var()), ("right", leaf("MLIL_CONST", 8, addr=0x10)))),  # displacement
        ("src", node("MLIL_OR", ("left", leaf("MLIL_CONST", 3, addr=0x10)), ("right", var()))),
    )
    constants, truncated = tree_constants(tree)
    assert constants == (TreeConstant(3, FORM_PLAIN, 0x10),) and not truncated
    load = node("MLIL_SET_VAR", ("src", node("MLIL_LOAD", ("src", leaf("MLIL_CONST_PTR", 0x404000)))))
    assert tree_constants(load)[0] == ()
    deref = node("HLIL_ASSIGN", ("dest", node("HLIL_DEREF", ("src", node("HLIL_ADD", ("left", var()), ("right", leaf("HLIL_CONST", 4)))))), ("src", leaf("HLIL_CONST", 5)))
    assert [constant.value for constant in tree_constants(deref)[0]] == [5]
    struct = node("MLIL_STORE_STRUCT", ("dest", leaf("MLIL_CONST_PTR", 0x404000)), ("src", leaf("MLIL_CONST", 7)), ints=(("offset", 4),))
    assert [constant.value for constant in tree_constants(struct)[0]] == [7]


def test_tree_constants_masks_and_bit_tests():
    clear = node("MLIL_SET_VAR", ("src", node("MLIL_AND", ("left", var()), ("right", leaf("MLIL_CONST", 0xFFFFFFFB)))))
    assert tree_constants(clear)[0] == (TreeConstant(0xFFFFFFFB, FORM_PLAIN, None), TreeConstant(0xFFFFFFFB, FORM_CLEAR, None))
    bit = node("MLIL_IF", ("condition", node("MLIL_TEST_BIT", ("left", var()), ("right", leaf("MLIL_CONST", 2)))))
    assert tree_constants(bit)[0] == (TreeConstant(4, FORM_BIT, None),)
    too_far = node("MLIL_IF", ("condition", node("MLIL_TEST_BIT", ("left", var()), ("right", leaf("MLIL_CONST", 64)))))
    assert tree_constants(too_far)[0] == ()
    case = node("HLIL_SWITCH", ("cases", node("HLIL_CASE", ("values", leaf("HLIL_CONST", 9)), ("values", leaf("HLIL_CONST", 10)))))
    assert [constant.value for constant in tree_constants(case)[0]] == [9, 10]


def test_tree_constants_validation_and_limits():
    with pytest.raises(TypeError):
        tree_constants("tree")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        tree_constants(ILNode("X"), limits=None)  # type: ignore[arg-type]
    wide = node("MLIL_CALL", *[("params", leaf("MLIL_CONST", n)) for n in range(30)])
    constants, truncated = tree_constants(wide, limits=TreeLimits(max_nodes=10))
    assert len(constants) == 9 and truncated
    deep = leaf("MLIL_CONST", 1)
    for _ in range(100):
        deep = node("MLIL_ADD", ("left", deep))
    assert tree_constants(node("MLIL_LOAD", ("src", deep)), limits=TreeLimits(max_depth=200, max_nodes=10_000))[0] == ()



def test_tree_constants_keep_every_and_mask_within_the_node_limit():
    # Each AND(const, const) is 3 nodes but 4 entries (both constants, and the mask again as FORM_CLEAR):
    # 91 nodes give 120 entries, more than max_nodes, and none may be dropped silently.
    masks = [node("MLIL_AND", ("left", leaf("MLIL_CONST", n)), ("right", leaf("MLIL_CONST", 0x100 + n))) for n in range(30)]
    call = node("MLIL_CALL", *[("params", mask) for mask in masks])
    constants, truncated = tree_constants(call, limits=TreeLimits(max_nodes=100, max_children=64))
    assert len(constants) == 120 and not truncated
    assert sum(1 for constant in constants if constant.form == FORM_CLEAR) == 60


def test_value_tier_adds_a_constant_to_a_resolved_register():
    # lw v0, 0x10($gp): BN knows gp but gave the sum no value of its own
    gp = node("LLIL_REG", value=T - 0x10)
    load = node("LLIL_SET_REG", ("src", node("LLIL_LOAD", ("src", node("LLIL_ADD", ("left", gp), ("right", leaf("LLIL_CONST", 0x10)))), size=4)))
    (ref,) = find_references(load, T, T + 4, tier=TIER_VALUE).references
    assert ref.leaf_op == "LLIL_ADD" and ref.value == T and ref.kinds == (R,) and ref.access_size == 4
    unknown = node("LLIL_ADD", ("left", node("LLIL_REG")), ("right", leaf("LLIL_CONST", 0x10)))
    assert find_references(node("LLIL_SET_REG", ("src", unknown)), T, T + 4, tier=TIER_VALUE).references == ()
