"""Bounded IL trees: building from foreign objects and searching for references."""

from __future__ import annotations

import random

import pytest

from xref_inspector.core.classifier import classify_path
from xref_inspector.core.iltree import (
    MAX_INTS_PER_NODE,
    ILNode,
    NodeInfo,
    Reference,
    TreeLimits,
    build_tree,
    classify_tree,
    find_references,
)
from xref_inspector.core.models import AccessKind

T = 0x404000


class Obj:
    """A foreign IL-like object for build_tree tests."""

    def __init__(self, op, children=(), ints=(), addr=None):
        self.op = op
        self.children = list(children)
        self.ints = list(ints)
        self.addr = addr


def describe(obj):
    if not isinstance(obj, Obj):
        return None
    return NodeInfo(obj.op, tuple(obj.children), tuple(obj.ints), obj.addr)


def leaf(op, value, addr=None):
    return ILNode(op, (), (("constant", value),), addr)


def node(op, *operands, addr=None):
    return ILNode(op, tuple(operands), (), addr)


def count_nodes(root):
    total, stack = 0, [root]
    while stack:
        current = stack.pop()
        total += 1
        stack.extend(child for _, child in current.operands)
    return total


def depth_of(root):
    best, stack = 0, [(root, 1)]
    while stack:
        current, depth = stack.pop()
        best = max(best, depth)
        stack.extend((child, depth + 1) for _, child in current.operands)
    return best


# ---------------------------------------------------------------------- ILNode


def test_ilnode_accessors():
    constant = ILNode("MLIL_EXTERN_PTR", (), (("constant", 5), ("offset", 3), ("constant", 9)), 0x10)
    assert constant.int_value("constant") == 5
    assert constant.int_value("offset") == 3
    assert constant.int_value("missing") is None
    assert ILNode("X").operands == () and ILNode("X").addr is None and not ILNode("X").truncated


@pytest.mark.parametrize(
    "kwargs, error",
    [
        ({"op": 5}, TypeError),
        ({"op": "X", "operands": [("src", ILNode("Y"))]}, TypeError),
        ({"op": "X", "operands": (("src", "child"),)}, TypeError),
        ({"op": "X", "operands": ((1, ILNode("Y")),)}, TypeError),
        ({"op": "X", "operands": (("src",),)}, TypeError),
        ({"op": "X", "ints": [("constant", 1)]}, TypeError),
        ({"op": "X", "ints": (("constant", True),)}, TypeError),
        ({"op": "X", "ints": (("constant", 1.5),)}, TypeError),
        ({"op": "X", "ints": ((None, 1),)}, TypeError),
        ({"op": "X", "addr": True}, TypeError),
        ({"op": "X", "addr": "0x10"}, TypeError),
        ({"op": "X", "addr": -1}, ValueError),
        ({"op": "X", "addr": 1 << 64}, ValueError),
        ({"op": "X", "truncated": 1}, TypeError),
    ],
)
def test_ilnode_validation(kwargs, error):
    with pytest.raises(error):
        ILNode(**kwargs)


@pytest.mark.parametrize(
    "field, value",
    [("max_nodes", 0), ("max_depth", -1), ("max_children", True), ("max_references", 1_000_001), ("max_nodes", 2.0)],
)
def test_tree_limits_validation(field, value):
    with pytest.raises(ValueError):
        TreeLimits(**{field: value})


# ------------------------------------------------------------------ build_tree


def test_build_tree_copies_structure():
    source = Obj(
        "MLIL_STORE",
        [("dest", Obj("MLIL_CONST_PTR", ints=[("constant", T)], addr=0x401000)), ("src", Obj("MLIL_CONST", ints=[("constant", 1)]))],
        addr=0x401000,
    )
    tree = build_tree(source, describe)
    assert tree == ILNode(
        "MLIL_STORE",
        (
            ("dest", ILNode("MLIL_CONST_PTR", (), (("constant", T),), 0x401000)),
            ("src", ILNode("MLIL_CONST", (), (("constant", 1),), None)),
        ),
        (),
        0x401000,
    )


def test_build_tree_preserves_operand_order_and_list_roles():
    params = [Obj("MLIL_CONST", ints=[("constant", n)]) for n in range(5)]
    tree = build_tree(Obj("MLIL_CALL", [("dest", Obj("MLIL_CONST_PTR", ints=[("constant", 1)]))] + [("params", p) for p in params]), describe)
    assert [role for role, _ in tree.operands] == ["dest"] + ["params"] * 5
    assert [child.int_value("constant") for _, child in tree.operands[1:]] == [0, 1, 2, 3, 4]


def test_build_tree_handles_unknown_and_failing_objects():
    class Exploding:
        pass

    def flaky(obj):
        if isinstance(obj, Exploding):
            raise RuntimeError("cannot describe")
        return describe(obj)

    tree = build_tree(Obj("MLIL_SET_VAR", [("src", Exploding()), ("other", "not an object")]), flaky)
    (role_a, failed), (role_b, unknown) = tree.operands
    assert (role_a, failed.op, failed.truncated) == ("src", "", True)
    assert (role_b, unknown.op, unknown.truncated) == ("other", "", False)
    assert not tree.truncated


def test_build_tree_sanitizes_descriptions():
    class Weird:
        op = 42
        children = 17  # not iterable
        ints = [("constant", True), ("constant", 7), "junk", ("big", 1 << 80), (3, 4)]
        addr = -5

    def odd(obj):
        return Weird() if obj == "weird" else None

    tree = build_tree("weird", odd)
    assert tree.op == ""
    assert tree.operands == ()
    assert tree.ints == (("constant", 7), ("big", 1 << 80))
    assert tree.addr is None
    assert tree.truncated  # the children could not be read


def test_build_tree_contains_attribute_errors():
    class Hostile:
        @property
        def op(self):
            raise RuntimeError("no op")

    tree = build_tree("x", lambda obj: Hostile())
    assert tree.op == "" and tree.truncated


def test_build_tree_children_iterator_failure_keeps_what_was_read():
    def children():
        yield ("src", Obj("MLIL_CONST", ints=[("constant", 1)]))
        raise RuntimeError("iteration broke")

    class Info:
        op = "MLIL_SET_VAR"
        ints = ()
        addr = 0x10

        def __init__(self):
            self.children = children()

    tree = build_tree("root", lambda obj: Info() if obj == "root" else describe(obj))
    assert tree.truncated
    assert [child.op for _, child in tree.operands] == ["MLIL_CONST"]


def test_build_tree_caps_ints_and_labels():
    obj = Obj("M" * 300, [("r" * 300, Obj("MLIL_CONST"))], ints=[("constant", n) for n in range(40)])
    tree = build_tree(obj, describe)
    assert tree.op == ""
    assert tree.operands[0][0] == ""
    assert len(tree.ints) == MAX_INTS_PER_NODE


def test_build_tree_children_limit():
    obj = Obj("MLIL_CALL", [("params", Obj("MLIL_CONST", ints=[("constant", n)])) for n in range(20)])
    tree = build_tree(obj, describe, TreeLimits(max_children=5))
    assert len(tree.operands) == 5 and tree.truncated


def test_build_tree_depth_limit_without_recursion():
    obj = Obj("MLIL_CONST_PTR", ints=[("constant", T)])
    for _ in range(20000):
        obj = Obj("MLIL_ADD", [("left", obj)])
    tree = build_tree(obj, describe, TreeLimits(max_depth=50, max_nodes=100_000))
    assert depth_of(tree) == 50
    assert tree.truncated is False
    deepest = tree
    while deepest.operands:
        deepest = deepest.operands[0][1]
    assert deepest.truncated


def test_build_tree_node_budget():
    wide = Obj("ROOT", [("c", Obj("MID", [("c", Obj("LEAF")) for _ in range(30)])) for _ in range(30)])
    tree = build_tree(wide, describe, TreeLimits(max_nodes=100))
    assert count_nodes(tree) == 100


def test_build_tree_terminates_on_cycles():
    loop = Obj("MLIL_ADD")
    loop.children = [("left", loop), ("right", loop)]
    tree = build_tree(loop, describe, TreeLimits(max_nodes=500, max_depth=30))
    assert count_nodes(tree) <= 500 and depth_of(tree) <= 30


def test_build_tree_argument_validation():
    with pytest.raises(TypeError):
        build_tree(Obj("X"), "describe")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        build_tree(Obj("X"), describe, limits={"max_nodes": 5})  # type: ignore[arg-type]


# -------------------------------------------------------------- find_references


def test_find_references_basic_store():
    tree = node("MLIL_STORE", ("dest", leaf("MLIL_CONST_PTR", T, 0x401000)), ("src", leaf("MLIL_CONST", 1)))
    result = find_references(tree, T, T + 1)
    assert result.truncated is False
    assert result.references == (Reference(T, "MLIL_CONST_PTR", (("MLIL_STORE", "dest"),), 0x401000),)
    assert result.references[0].access is AccessKind.WRITE


def test_find_references_range_bounds():
    tree = node(
        "MLIL_CALL",
        ("params", leaf("MLIL_CONST_PTR", T - 1)),
        ("params", leaf("MLIL_CONST_PTR", T)),
        ("params", leaf("MLIL_CONST_PTR", T + 7)),
        ("params", leaf("MLIL_CONST_PTR", T + 8)),
    )
    assert [ref.value for ref in find_references(tree, T, T + 8).references] == [T, T + 7]
    assert [ref.value for ref in find_references(tree, 0, 1 << 64).references] == [T - 1, T, T + 7, T + 8]


def test_find_references_preorder_and_paths():
    tree = node(
        "MLIL_STORE",
        ("dest", leaf("MLIL_CONST_PTR", T)),
        ("src", node("MLIL_ADD", ("left", node("MLIL_LOAD", ("src", leaf("MLIL_CONST_PTR", T)))), ("right", leaf("MLIL_CONST", 1)))),
    )
    paths = [ref.path for ref in find_references(tree, T, T + 4).references]
    assert paths == [
        (("MLIL_STORE", "dest"),),
        (("MLIL_LOAD", "src"), ("MLIL_ADD", "left"), ("MLIL_STORE", "src")),
    ]
    assert classify_tree(tree, T, T + 4) == ((AccessKind.WRITE, AccessKind.READ), False)


def test_only_constant_leaves_are_references():
    tree = node(
        "MLIL_SET_VAR",
        ("src", ILNode("MLIL_VAR_FIELD", (), (("offset", T),))),
        ("y", ILNode("MLIL_CONST_PTR", (), (("offset", T),))),
        ("z", ILNode("MLIL_FLOAT_CONST", (), (("constant", T),))),
    )
    assert find_references(tree, T, T + 1).references == ()


def test_constant_data_is_an_implicit_read_of_its_address():
    tree = node("MLIL_SET_VAR", ("src", ILNode("MLIL_CONST_DATA", (), (("constant", T),), None, False, None, 4)))
    (ref,) = find_references(tree, T, T + 1).references
    assert ref.leaf_op == "MLIL_CONST_DATA" and ref.kinds == (AccessKind.READ,) and ref.access_size == 4


def test_reference_leaves_at_every_level():
    for op in ("MLIL_CONST", "MLIL_CONST_PTR", "MLIL_IMPORT", "LLIL_CONST_PTR", "LLIL_CONST", "HLIL_IMPORT", "hlil_const_ptr"):
        tree = node("MLIL_LOAD", ("src", leaf(op, T)))
        (ref,) = find_references(tree, T, T + 1).references
        assert ref.leaf_op == op.upper()


def test_extern_pointer_offsets():
    plain = ILNode("MLIL_EXTERN_PTR", (), (("constant", T), ("offset", 0)))
    shifted = ILNode("MLIL_EXTERN_PTR", (), (("constant", T - 0x10), ("offset", 0x10)))
    outside = ILNode("LLIL_EXTERN_PTR", (), (("constant", T - 0x10), ("offset", 0x20)))
    tree = node("MLIL_CALL", ("dest", plain), ("params", shifted), ("params", outside))
    assert [ref.value for ref in find_references(tree, T, T + 1).references] == [T, T]


def test_negative_and_sign_extended_constants():
    high = 0x80001000
    tree = node(
        "LLIL_LOAD",
        ("src", leaf("LLIL_CONST_PTR", high - (1 << 32))),
    )
    assert find_references(tree, high, high + 1, address_bits=32).references[0].value == high
    sign_extended = node("LLIL_LOAD", ("src", leaf("LLIL_CONST_PTR", (1 << 64) - (1 << 32) + high)))
    assert find_references(sign_extended, high, high + 1, address_bits=32).references[0].value == high
    assert find_references(sign_extended, high, high + 1, address_bits=64).references == ()
    too_big = node("LLIL_LOAD", ("src", leaf("LLIL_CONST_PTR", high + (1 << 32))))
    assert find_references(too_big, high, high + 1, address_bits=32).references == ()


def test_site_filter_prefers_constants_from_the_site():
    tree = node(
        "MLIL_STORE",
        ("dest", leaf("MLIL_CONST_PTR", T, 0x401008)),
        ("src", node("MLIL_ADD", ("left", node("MLIL_LOAD", ("src", leaf("MLIL_CONST_PTR", T, 0x401000)))))),
    )
    at_load = find_references(tree, T, T + 1, site=0x401000).references
    assert [ref.path[0] for ref in at_load] == [("MLIL_LOAD", "src")]
    at_store = find_references(tree, T, T + 1, site=0x401008).references
    assert [ref.path[0] for ref in at_store] == [("MLIL_STORE", "dest")]
    elsewhere = find_references(tree, T, T + 1, site=0x409999).references
    assert len(elsewhere) == 2


def test_strict_site_filter_never_borrows_other_instructions():
    here, elsewhere, unknown = (
        ("dest", leaf("MLIL_CONST_PTR", T, 0x401000)),
        ("src", node("MLIL_LOAD", ("src", leaf("MLIL_CONST_PTR", T, 0x401008)))),
        ("params", leaf("MLIL_CONST_PTR", T)),
    )

    def addresses(tree, **kwargs):
        return [ref.addr for ref in find_references(tree, T, T + 1, **kwargs).references]

    everything = node("MLIL_STORE", here, elsewhere, unknown)
    assert addresses(everything, site=0x401000, strict_site=True) == [0x401000]
    assert addresses(everything, site=0x401000) == [0x401000]
    foreign_and_unknown = node("MLIL_STORE", elsewhere, unknown)
    assert addresses(foreign_and_unknown, site=0x401000, strict_site=True) == [None]
    assert addresses(foreign_and_unknown, site=0x401000) == [0x401008, None]
    only_foreign = node("MLIL_STORE", elsewhere)
    assert addresses(only_foreign, site=0x401000, strict_site=True) == []
    assert addresses(only_foreign, site=0x401000) == [0x401008]
    assert addresses(only_foreign, strict_site=True) == [0x401008]  # no site: nothing to filter
    assert classify_tree(only_foreign, T, T + 1, site=0x401000, strict_site=True) == ((), False)
    with pytest.raises(TypeError):
        find_references(only_foreign, T, T + 1, site=0x401000, strict_site=1)  # type: ignore[arg-type]


def test_reference_limit():
    tree = node("MLIL_CALL", *[("params", leaf("MLIL_CONST_PTR", T)) for _ in range(10)])
    result = find_references(tree, T, T + 1, limits=TreeLimits(max_references=3))
    assert len(result.references) == 3 and result.truncated
    exact = find_references(node("MLIL_CALL", *[("params", leaf("MLIL_CONST_PTR", T)) for _ in range(3)]), T, T + 1, limits=TreeLimits(max_references=3))
    assert len(exact.references) == 3 and not exact.truncated


def test_search_limits_on_directly_built_trees():
    deep = leaf("MLIL_CONST_PTR", T)
    for _ in range(10000):
        deep = node("MLIL_ADD", ("left", deep))
    result = find_references(deep, T, T + 1, limits=TreeLimits(max_depth=64))
    assert result.references == () and result.truncated
    wide = node("MLIL_CALL", *[("params", leaf("MLIL_CONST", 0)) for _ in range(500)], ("params", leaf("MLIL_CONST_PTR", T)))
    narrow = find_references(wide, T, T + 1, limits=TreeLimits(max_children=100))
    assert narrow.references == () and narrow.truncated
    budget = find_references(wide, T, T + 1, limits=TreeLimits(max_nodes=50, max_children=1000))
    assert budget.references == () and budget.truncated
    roomy = find_references(wide, T, T + 1, limits=TreeLimits(max_children=1000))
    assert roomy.references[0].value == T and not roomy.truncated
    assert find_references(wide, T, T + 1).truncated  # the default allows 256 operands per node


def test_truncated_trees_are_reported():
    tree = ILNode("MLIL_STORE", (("dest", leaf("MLIL_CONST_PTR", T)),), (), None, True)
    result = find_references(tree, T, T + 1)
    assert result.truncated and len(result.references) == 1


@pytest.mark.parametrize(
    "args, kwargs, error",
    [
        (("tree", 0, 1), {}, TypeError),
        ((None, 0, 1), {}, TypeError),
        ((ILNode("X"), 1, 1), {}, ValueError),
        ((ILNode("X"), 2, 1), {}, ValueError),
        ((ILNode("X"), -1, 1), {}, ValueError),
        ((ILNode("X"), 0, (1 << 64) + 1), {}, ValueError),
        ((ILNode("X"), 0.0, 1), {}, TypeError),
        ((ILNode("X"), 0, True), {}, TypeError),
        ((ILNode("X"), 0, 1), {"address_bits": 0}, ValueError),
        ((ILNode("X"), 0, 1), {"address_bits": 65}, ValueError),
        ((ILNode("X"), 0, 1), {"site": "0x10"}, TypeError),
        ((ILNode("X"), 0, 1), {"limits": None}, TypeError),
    ],
)
def test_find_references_validation(args, kwargs, error):
    with pytest.raises(error):
        find_references(*args, **kwargs)


def test_full_address_space_range():
    tree = node("MLIL_LOAD", ("src", leaf("MLIL_CONST_PTR", (1 << 64) - 1)))
    assert find_references(tree, (1 << 64) - 1, 1 << 64).references[0].value == (1 << 64) - 1


def test_classify_tree_unique_kinds_in_first_seen_order():
    tree = node(
        "MLIL_CALL",
        ("dest", leaf("MLIL_CONST_PTR", T)),
        ("params", leaf("MLIL_CONST_PTR", T)),
        ("params", node("MLIL_LOAD", ("src", leaf("MLIL_CONST_PTR", T)))),
        ("params", leaf("MLIL_CONST_PTR", T)),
    )
    assert classify_tree(tree, T, T + 1) == ((AccessKind.CALL, AccessKind.ADDR_TAKEN, AccessKind.READ), False)
    assert classify_tree(tree, T + 1, T + 2) == ((), False)


# --------------------------------------------------------------------- fuzzing

_OPS = [
    "MLIL_LOAD",
    "MLIL_STORE",
    "MLIL_SET_VAR",
    "MLIL_ADD",
    "MLIL_SUB",
    "MLIL_CALL",
    "MLIL_CMP_E",
    "HLIL_DEREF",
    "HLIL_ASSIGN",
    "LLIL_PUSH",
    "JUNK",
    "",
]
_LEAVES = ["MLIL_CONST_PTR", "MLIL_CONST", "MLIL_IMPORT", "LLIL_CONST_PTR", "MLIL_CONST_DATA", "MLIL_VAR"]
_ROLES = ["src", "dest", "left", "right", "params", "index", ""]


def _random_tree(rng: random.Random, depth: int) -> ILNode:
    if depth <= 0 or rng.random() < 0.3:
        value = rng.choice([T, T + 1, T + 3, T - 1, 0, 1, -1, (1 << 64) - 1, rng.getrandbits(64)])
        ints = (("constant", value),) if rng.random() < 0.9 else (("offset", value),)
        return ILNode(rng.choice(_LEAVES), (), ints, rng.choice([None, 0x401000, 0x401004]))
    operands = tuple((rng.choice(_ROLES), _random_tree(rng, depth - 1)) for _ in range(rng.randrange(0, 4)))
    return ILNode(rng.choice(_OPS), operands, (), rng.choice([None, 0x401000, 0x401004]), rng.random() < 0.05)


def _oracle(tree: ILNode, lo: int, hi: int) -> list[tuple[int, tuple[tuple[str, str], ...], str]]:
    found = []

    def visit(current: ILNode, path: tuple[tuple[str, str], ...]) -> None:
        op = current.op.upper()
        if op in {"MLIL_CONST_PTR", "MLIL_CONST", "MLIL_IMPORT", "LLIL_CONST_PTR", "MLIL_CONST_DATA"}:
            value = current.int_value("constant")
            if value is not None:
                address = value % (1 << 64) if -(1 << 63) <= value < (1 << 64) else None
                if address is not None and lo <= address < hi:
                    found.append((address, path, op))
        for role, child in current.operands:
            visit(child, ((current.op, role),) + path)

    visit(tree, ())
    return found


def test_fuzz_find_references_matches_a_recursive_oracle():
    rng = random.Random(42)
    for _ in range(2500):
        tree = _random_tree(rng, rng.randrange(0, 6))
        lo = rng.choice([T, T - 1, 0])
        hi = lo + rng.choice([1, 2, 4, 8])
        result = find_references(tree, lo, hi)
        assert [(ref.value, ref.path, ref.leaf_op) for ref in result.references] == _oracle(tree, lo, hi)
        kinds, _ = classify_tree(tree, lo, hi)
        expected = []
        for _, path, op in _oracle(tree, lo, hi):
            kind = AccessKind.READ if op in {"MLIL_IMPORT", "MLIL_CONST_DATA"} else classify_path(path)
            if kind not in expected:
                expected.append(kind)
        assert list(kinds) == expected


def test_fuzz_build_tree_with_hostile_describers():
    rng = random.Random(42)
    for _ in range(2000):
        pool = [Obj(rng.choice(_OPS + _LEAVES), ints=[("constant", rng.choice([T, 0, -1, True, "x"]))]) for _ in range(12)]
        for obj in pool:
            obj.children = [(rng.choice(_ROLES + [None, 5]), rng.choice(pool + ["junk", None, 3])) for _ in range(rng.randrange(0, 5))]
        mode = rng.randrange(4)

        def hostile(obj, mode=mode):
            if mode == 1 and rng.random() < 0.2:
                raise RuntimeError("random failure")
            if mode == 2 and rng.random() < 0.2:
                return object()
            if not isinstance(obj, Obj):
                return None
            return NodeInfo(obj.op, tuple(obj.children), tuple(obj.ints), obj.addr)

        limits = TreeLimits(max_nodes=rng.randrange(1, 300), max_depth=rng.randrange(1, 20), max_children=rng.randrange(1, 6))
        tree = build_tree(rng.choice(pool), hostile, limits)
        assert count_nodes(tree) <= limits.max_nodes
        assert depth_of(tree) <= limits.max_depth
        result = find_references(tree, T, T + 1, limits=limits)
        assert len(result.references) <= limits.max_references
