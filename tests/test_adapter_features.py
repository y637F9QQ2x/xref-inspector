"""bn_adapter: data-flow resolution, imports, intrinsics, fields, targets, type fields, provenance, IL enum scan."""

from __future__ import annotations

import hashlib

import binaryninja as bn
import pytest

from xref_inspector import bn_adapter as adapter
from xref_inspector.core.enum_xref import EnumMatcher, scan_enum_constants
from xref_inspector.core.export import Target
from xref_inspector.core.iltree import TreeLimits
from xref_inspector.core.ledger import HighlightEntry, HighlightLedger
from xref_inspector.core.models import NO_FUNCTION, AccessKind, XrefResult

R, W, A, C, U = AccessKind.READ, AccessKind.WRITE, AccessKind.ADDR_TAKEN, AccessKind.CALL, AccessKind.UNKNOWN
T = 0x404000
TARGET = Target(T, T + 1, "data_404000")
RED = "RedHighlightColor"


def ptr(address, value=T, level="MLIL"):
    return bn.const_ptr(value, level=level, address=address)


def site(view, func, address, root=None, *, target=T, **kwargs):
    func.add_instruction(address, mlil=root, **kwargs)
    view.add_code_ref(target, func, address)


def rows(collection):
    return [(r.addr, r.access, r.offset, r.size, r.field, r.il_level) for r in collection.results]


# ------------------------------------------------------------------ describe_il


def test_describe_il_records_values_only_when_asked():
    x8 = bn.il("MLIL_VAR", ("src", bn.Variable("x8")), value=T, size=8)
    assert adapter.describe_il(x8).value is None and x8.value_reads == 0
    info = adapter.describe_il_values(x8)
    assert info.value == T and info.size == 8 and x8.value_reads == 1
    statement = bn.il("MLIL_SET_VAR", ("src", x8), value=T)
    assert adapter.describe_il_values(statement).value is None and statement.value_reads == 0  # statements are not values
    external = bn.il("MLIL_VAR", value=bn.RegisterValue(T - 8, bn.RegisterValueType.ExternalPointerValue, 8))
    assert adapter.describe_il_values(external).value == T
    possible = bn.il("MLIL_VAR", possible=bn.RegisterValue(T, bn.RegisterValueType.ConstantValue))
    assert adapter.describe_il_values(possible).value == T
    frame = bn.il("MLIL_VAR", value=bn.RegisterValue(-8, bn.RegisterValueType.StackFrameOffset))
    assert adapter.describe_il_values(frame).value is None
    huge = bn.il("MLIL_VAR", value=bn.RegisterValue(1 << 70, bn.RegisterValueType.ConstantValue))
    assert adapter.describe_il_values(huge).value is None
    odd = bn.il("MLIL_VAR", value=bn.RegisterValue("x", bn.RegisterValueType.ConstantValue))  # type: ignore[arg-type]
    assert adapter.describe_il_values(odd).value is None


def test_describe_il_reads_intrinsic_names_sizes_and_constant_data():
    intrinsic = bn.il("MLIL_INTRINSIC", ("output", []), ("params", [ptr(0x10)]), intrinsic="__builtin_memset")
    assert adapter.describe_il(intrinsic).label == "__builtin_memset"
    assert adapter.describe_il(bn.il("MLIL_INTRINSIC")).label == ""  # no intrinsic attribute
    data = bn.il("MLIL_CONST_DATA", ("constant", object()), constant_data=bn.RegisterValue(T, bn.RegisterValueType.ConstantDataValue), size=4)
    assert adapter.describe_il(data).ints == (("constant", T),) and adapter.describe_il(data).size == 4
    inline = bn.il("MLIL_CONST_DATA", constant_data=bn.RegisterValue(7, bn.RegisterValueType.ConstantDataZeroExtendValue))
    assert adapter.describe_il(inline).ints == ()  # the value itself, not an address
    assert adapter.describe_il(bn.il("MLIL_CONST_DATA")).ints == ()
    assert adapter.describe_il(bn.il("MLIL_NOP", size=-1)).size is None


def test_describe_il_skips_nested_hlil_statements():
    body = bn.il("HLIL_ASSIGN", ("dest", bn.var("x", level="HLIL")), ("src", ptr(0x10, level="HLIL")))
    branch = bn.il("HLIL_IF", ("condition", bn.var("c", level="HLIL")), ("true", body), ("false", body))
    assert [role for role, _ in adapter.describe_il(branch).children] == ["condition"]
    block = bn.il("HLIL_BLOCK", ("body", [body, body]))
    assert adapter.describe_il(block).children == ()


# --------------------------------------------------------------- classification


def test_calls_and_loads_through_the_import_table_are_reads(view):
    main = view.add_function(0x401000, "main")
    call = bn.il("MLIL_CALL", ("output", []), ("dest", bn.il("MLIL_IMPORT", ("constant", T), address=0x401010, size=8)), ("params", []), address=0x401010, text="CreateFileW()")
    site(view, main, 0x401010, call)
    load = bn.il("MLIL_SET_VAR", ("dest", bn.Variable("rsi")), ("src", bn.il("MLIL_IMPORT", ("constant", T), address=0x401020, size=8)), address=0x401020, text="rsi = __imp_X")
    site(view, main, 0x401020, load)
    assert rows(adapter.collect_xrefs(view, TARGET)) == [(0x401010, R, 0, 8, "", "MLIL"), (0x401020, R, 0, 8, "", "MLIL")]


def test_arm64_adrp_add_ldr_is_resolved_through_data_flow(view):
    main = view.add_function(0x401000, "main")
    x8 = bn.il("MLIL_VAR", ("src", bn.Variable("x8")), address=0x401008, value=T + 0x20)
    ldr = bn.il("MLIL_SET_VAR", ("dest", bn.Variable("w0")), ("src", bn.il("MLIL_LOAD", ("src", x8), address=0x401008, size=4)), address=0x401008, text="w0 = [x8].d")
    view.define_data_var(T, 0x40, "table")
    site(view, main, 0x401008, ldr, target=T + 0x20)
    target = adapter.resolve_target(view, T)
    collection = adapter.collect_xrefs(view, target)
    assert rows(collection) == [(0x401008, R, 0x20, 4, "", "MLIL data flow")]
    assert collection.data_flow_sites == 1 and collection.unresolved == 0
    off = adapter.collect_xrefs(view, target, data_flow=False)
    assert rows(off) == [(0x401008, U, None, None, "", "disassembly")] and off.unresolved == 1 and not off.data_flow


def test_llil_data_flow_when_mlil_has_no_value(view):
    main = view.add_function(0x401000, "main")
    # MIPS lw v0, 0x10($gp) with $gp known: only the LLIL carries the value
    gp = bn.il("LLIL_REG", ("src", bn.Variable("gp")), address=0x401010, value=T - 0x10)
    llil = bn.il("LLIL_SET_REG", ("dest", bn.Variable("v0")), ("src", bn.il("LLIL_LOAD", ("src", bn.il("LLIL_ADD", ("left", gp), ("right", bn.const(0x10, level="LLIL")), address=0x401010)), address=0x401010, size=4)), address=0x401010, text="v0 = [gp + 0x10].d")
    mlil = bn.il("MLIL_SET_VAR", ("dest", bn.Variable("v0")), ("src", bn.var("unknown")), address=0x401010)
    site(view, main, 0x401010, mlil, llil=llil)
    assert rows(adapter.collect_xrefs(view, TARGET)) == [(0x401010, R, 0, 4, "", "LLIL data flow")]


def test_memcpy_intrinsic_reads_and_writes_different_parts(view):
    main = view.add_function(0x401000, "main")
    view.define_data_var(T, 0x20, "buffers")
    params = [ptr(0x401010, T), ptr(0x401010, T + 0x10), bn.const(0x10, address=0x401010)]
    copy = bn.il("MLIL_INTRINSIC", ("output", []), ("intrinsic", bn.ILIntrinsic("__builtin_memcpy")), ("params", params), address=0x401010, intrinsic="__builtin_memcpy", text="__builtin_memcpy(&a, &b, 0x10)")
    site(view, main, 0x401010, copy)
    view.add_code_ref(T + 0x10, main, 0x401010)
    collection = adapter.collect_xrefs(view, adapter.resolve_target(view, T))
    assert [(r.access, r.offset) for r in collection.results] == [(W, 0), (R, 0x10)]
    lock = bn.il("MLIL_INTRINSIC", ("params", [bn.var("w1"), ptr(0x401020, T)]), address=0x401020, intrinsic="__ldaddal")
    site(view, main, 0x401020, lock)
    collection = adapter.collect_xrefs(view, adapter.resolve_target(view, T))
    assert [(r.addr, r.access) for r in collection.results if r.addr == 0x401020] == [(0x401020, R), (0x401020, W)]


def test_struct_offsets_fields_and_two_offsets_in_one_instruction(view):
    inner = bn.FakeStructureType([("x", 0, bn.int_type(4)), ("y", 4, bn.int_type(4))])
    view.define_type("Pair", inner)
    view.define_data_var(T, 8, "pair", type=bn.FakeNamedTypeReference("Pair", 8))
    main = view.add_function(0x401000, "main")
    load_struct = bn.il("MLIL_LOAD_STRUCT", ("src", ptr(0x401010, T - 0x100)), ("offset", 0x104), address=0x401010, size=4)
    site(view, main, 0x401010, bn.il("MLIL_SET_VAR", ("src", load_struct), address=0x401010, text="eax = [&pair - 0x100 + 0x104]"), target=T + 4)
    both = bn.il(
        "MLIL_SET_VAR",
        ("src", bn.il("MLIL_ADD", ("left", bn.il("MLIL_LOAD", ("src", ptr(0x401020, T)), size=4)), ("right", bn.il("MLIL_LOAD", ("src", ptr(0x401020, T + 4)), size=4)))),
        address=0x401020,
        text="eax = pair.x + pair.y",
    )
    site(view, main, 0x401020, both)
    view.add_code_ref(T + 4, main, 0x401020)
    collection = adapter.collect_xrefs(view, adapter.resolve_target(view, T))
    assert rows(collection) == [  # the site listed first (a reference to pair.x) gives both of its rows
        (0x401020, R, 0, 4, "x", "MLIL"),
        (0x401020, R, 4, 4, "y", "MLIL"),
        (0x401010, R, 4, 4, "y", "MLIL"),
    ]


def test_data_pointers_record_the_offset_they_point_to(view):
    view.define_type("Pair", bn.FakeStructureType([("x", 0, bn.int_type(4)), ("y", 4, bn.int_type(4))]))
    view.define_data_var(T, 8, "pair", type=bn.FakeNamedTypeReference("Pair", 8))
    view.define_data_var(0x405000, 8, "slot")
    view._data[0x5000:0x5008] = (T + 4).to_bytes(8, "little")
    view.add_data_ref(T + 4, 0x405000)
    collection = adapter.collect_xrefs(view, adapter.resolve_target(view, T))
    assert collection.results == [XrefResult(0x405000, NO_FUNCTION, A, "pointer in data: slot", 4, None, "y", "data")]


def test_pruned_trees_are_counted(view, monkeypatch):
    main = view.add_function(0x401000, "main")
    params = [bn.const(n) for n in range(40)] + [ptr(0x401010)]
    site(view, main, 0x401010, bn.il("MLIL_CALL", ("output", []), ("dest", bn.var()), ("params", params), address=0x401010))
    monkeypatch.setattr(adapter, "TREE_LIMITS", TreeLimits(max_children=8))
    collection = adapter.collect_xrefs(view, TARGET)
    assert collection.pruned == 1 and collection.unresolved == 1


def test_search_info_summarizes_a_collection(view):
    main = view.add_function(0x401000, "main")
    site(view, main, 0x401010, bn.il("MLIL_STORE", ("dest", ptr(0x401010)), ("src", bn.const(1)), address=0x401010))
    collection = adapter.collect_xrefs(view, TARGET, max_refs=7, include_data=False)
    info = adapter.search_info(collection, ("Access kinds shown: WRITE",))
    assert info.complete and info.code_sites == 1 and info.max_references == 7 and not info.include_data
    assert info.count_map[W] == 1 and info.filter == ("Access kinds shown: WRITE",)


# ----------------------------------------------------------------------- targets


def test_resolve_finds_the_containing_variable_by_its_start(view):
    view.data_var_exact = True  # get_data_var_at only finds a variable by its start
    view.define_data_var(T, 16, "table")
    assert adapter.resolve_target(view, T + 9) == Target(T, T + 16, "table")
    view.define_data_var(0x405000, 4, "small")
    assert adapter.resolve_target(view, 0x405008) == Target(0x405008, 0x405009, "0x405008")  # beyond its end


def test_resolve_offers_the_field_under_the_cursor(view):
    point = bn.FakeStructureType([("x", 0, bn.int_type(4)), ("y", 4, bn.int_type(4)), ("tags", 8, bn.FakeArrayType(bn.int_type(2), 4))])
    view.define_type("Point", point)
    view.define_data_var(T, 16, "origin", type=bn.FakeNamedTypeReference("Point", 16))
    resolution = adapter.resolve(view, T + 4)
    assert resolution.target == resolution.variable == Target(T, T + 16, "origin")
    assert resolution.field == Target(T + 4, T + 8, "origin.y")
    assert adapter.resolve(view, T + 10).field == Target(T + 10, T + 12, "origin.tags[1]")
    assert adapter.resolve(view, T).field is None  # at the start: the whole variable
    view.define_data_var(0x405000, 8, "plain")
    assert adapter.resolve(view, 0x405004).field is None  # no structure


def test_resolve_large_variables_and_code(view, monkeypatch):
    monkeypatch.setattr(adapter, "MAX_TARGET_LENGTH", 32)
    view.define_data_var(T, 64, "big")
    resolution = adapter.resolve(view, T + 8)
    assert resolution.target == Target(T + 8, T + 9, "0x404008") and "big is 64 bytes" in resolution.notes[0]
    main = view.add_function(0x401000, "main")
    main.add_instruction(0x401010, mlil=bn.il("MLIL_STORE", ("dest", ptr(0x401010)), ("src", bn.const(1)), address=0x401010))
    view.add_code_ref(T, main, 0x401010)
    view.add_code_ref(0x401000, main, 0x401010)  # it also references its own function
    code = adapter.resolve(view, 0x401010)
    assert code.instruction == Target(0x401010, 0x401011, "0x401010")
    assert [target.name for target in code.referenced] == ["big", "main"]
    assert code.referenced[0] == Target(T, T + 1, "big")  # too big to take whole: its first byte
    assert not code.instruction_has_refs
    view.add_code_ref(0x401010, main, 0x401020)  # a jump to the instruction
    assert adapter.resolve(view, 0x401010).instruction_has_refs
    start = adapter.resolve(view, 0x401000)
    assert start.instruction is None and start.target == Target(0x401000, 0x401001, "main")
    with pytest.raises(ValueError):
        adapter.resolve(view, -1)


def test_has_references_survives_old_and_broken_apis(view, monkeypatch):
    monkeypatch.setattr(view, "get_code_refs", lambda addr, length=None: iter([object()]))
    assert adapter._has_references(view, 0x10)
    monkeypatch.setattr(view, "get_code_refs", lambda *args: (_ for _ in ()).throw(RuntimeError("gone")))
    assert not adapter._has_references(view, 0x10)

    def no_args(*args):
        raise TypeError("signature")

    monkeypatch.setattr(view, "get_code_refs", no_args)
    assert not adapter._has_references(view, 0x10)


def test_range_targets(view):
    view.define_data_var(T, 8, "data_404000")
    assert adapter.range_target(view, T, 1) == Target(T, T + 1, "data_404000")
    assert adapter.range_target(view, T, 0x10) == Target(T, T + 0x10, "data_404000 (0x404000-0x40400f)")
    assert adapter.range_target(view, (1 << 64) - 2, 8).end == 1 << 64
    for start, length in ((T, 0), (T, -1), (-1, 4), (T, True), (T, (1 << 32) + 1)):
        with pytest.raises(ValueError):
            adapter.range_target(view, start, length)


def test_type_layouts(view):
    view.define_type("Inner", bn.FakeStructureType([("a", 0, bn.int_type(2)), ("b", 2, bn.int_type(2))]))
    outer = bn.FakeStructureType([("first", 0, bn.FakeNamedTypeReference("Inner", 4)), ("list", 4, bn.FakeArrayType(bn.int_type(4), 3))])
    layout = adapter.type_layout(view, outer)
    assert [member.name for member in layout.members] == ["first", "list"]
    assert layout.members[0].layout.members[1].name == "b" and layout.members[1].layout.count == 3
    assert adapter.type_layout(view, bn.int_type(4)) is None
    assert adapter.type_layout(view, None) is None
    assert adapter.type_layout(view, bn.FakeNamedTypeReference("Missing", 4)) is None
    view.define_type("Loop", bn.FakeNamedTypeReference("Loop", 4))
    assert adapter.type_layout(view, bn.FakeNamedTypeReference("Loop", 4)) is None

    bad = bn.StructureMember(bn.int_type(4), "bad", -1)
    odd = bn.FakeStructureType([bad, bn.StructureMember(bn.int_type(4), "ok\n", 4)], 8)
    assert [member.name for member in adapter.type_layout(view, odd).members] == ["ok"]
    assert adapter.type_layout(view, bn.FakeStructureType([bad], 4)) is None


# ------------------------------------------------------------------- type fields


@pytest.fixture
def field_view(view):
    view.define_type("Config", bn.FakeStructureType([("magic", 0, bn.int_type(4)), ("timeout", 8, bn.int_type(8))]))
    view.define_type("Plain", bn.int_type(4))
    return view


def test_list_structures(field_view):
    field_view.define_type("alpha", bn.FakeStructureType([("x", 0, bn.int_type(1)), ("", 1, bn.int_type(1))]))
    infos = adapter.list_structures(field_view)
    assert [info.name for info in infos] == ["alpha", "Config"]
    assert infos[1].members == (("magic", 0, 4), ("timeout", 8, 8)) and infos[1].width == 16
    assert infos[0].members == (("x", 0, 1),)  # unnamed members cannot be chosen
    assert adapter.list_structures(field_view, limit=1)[0].name == "alpha"


def test_collect_type_field_xrefs(field_view):
    main = field_view.add_function(0x401000, "main")
    hlil = bn.il("HLIL_ASSIGN", ("dest", bn.il("HLIL_DEREF_FIELD", ("src", bn.var("p", level="HLIL")), ("offset", 8), address=0x401010, size=8)), ("src", bn.const(1, level="HLIL")), address=0x401010, text="p->timeout = 1")
    main.add_instruction(0x401010, hlil=hlil)
    mlil = bn.il("MLIL_SET_VAR", ("src", bn.il("MLIL_LOAD_STRUCT", ("src", bn.var("rcx")), ("offset", 8), address=0x401020, size=8)), address=0x401020, text="rax = [rcx + 8].q")
    main.add_instruction(0x401020, mlil=mlil)
    main.add_instruction(0x401030, text="call qword [rcx+8]")
    for address in (0x401010, 0x401020, 0x401030, 0x401030):
        field_view.add_type_field_ref("Config", 8, main, address, 8)
    field_view.add_type_field_ref("Config", 8, None, -1)
    collection = adapter.collect_type_field_xrefs(field_view, "Config", "timeout", 8, 8)
    assert collection.target == Target(8, 16, "Config.timeout", "type-field")
    assert rows(collection) == [
        (0x401010, W, 0, 8, "timeout", "HLIL"),
        (0x401020, R, 0, 8, "timeout", "MLIL"),
        (0x401030, U, 0, 8, "timeout", "disassembly"),
    ]
    assert (collection.code_sites, collection.unresolved, collection.errors) == (3, 1, 1)
    assert collection.names == {0x401000: "main"} and (0x401000, 0x401010) in collection.archs
    capped = adapter.collect_type_field_xrefs(field_view, "Config", "timeout", 8, 8, max_refs=1)
    assert capped.truncated and len(capped.results) == 1
    with pytest.raises(ValueError):
        adapter.collect_type_field_xrefs(field_view, "Config", "timeout", -1, 8)


def test_type_field_xrefs_ignore_other_structures_at_the_same_offset(field_view):
    # a->timeout = b->count with Config.timeout and Other.count both at offset 8
    main = field_view.add_function(0x401000, "main")
    config = bn.FakePointerType(bn.FakeNamedTypeReference("Config"))
    other = bn.FakePointerType(bn.FakeNamedTypeReference("Other"))
    dest = bn.il("HLIL_DEREF_FIELD", ("src", bn.il("HLIL_VAR", ("src", bn.Variable("a")), expr_type=config)), ("offset", 8), address=0x401010, size=8)
    src = bn.il("HLIL_DEREF_FIELD", ("src", bn.il("HLIL_VAR", ("src", bn.Variable("b")), expr_type=other)), ("offset", 8), address=0x401010, size=8)
    main.add_instruction(0x401010, hlil=bn.il("HLIL_ASSIGN", ("dest", dest), ("src", src), address=0x401010, text="a->timeout = b->count"))
    # MLIL [rax+8].q = [rcx+8].q with a registered structure type and a named reference
    registered = bn.FakeStructureType([("timeout", 8, bn.int_type(8))])
    registered.registered_name = bn.FakeNamedTypeReference("Config")
    load = bn.il("MLIL_LOAD_STRUCT", ("src", bn.il("MLIL_VAR", ("src", bn.Variable("rcx")), expr_type=other)), ("offset", 8), address=0x401020, size=8)
    store = bn.il("MLIL_STORE_STRUCT", ("dest", bn.il("MLIL_VAR", ("src", bn.Variable("rax")), expr_type=bn.FakePointerType(registered))), ("offset", 8), ("src", load), address=0x401020, size=8, text="[rax+8].q = [rcx+8].q")
    main.add_instruction(0x401020, mlil=store)
    for address in (0x401010, 0x401020):
        field_view.add_type_field_ref("Config", 8, main, address, 8)
    collection = adapter.collect_type_field_xrefs(field_view, "Config", "timeout", 8, 8)
    assert rows(collection) == [(0x401010, W, 0, 8, "timeout", "HLIL"), (0x401020, W, 0, 8, "timeout", "MLIL")]
    # the structure itself (b.inner.count) names its type too, without a pointer
    struct_field = bn.il("HLIL_STRUCT_FIELD", ("src", bn.il("HLIL_VAR", ("src", bn.Variable("s")), expr_type=bn.FakeNamedTypeReference("Other"))), ("offset", 8))
    assert adapter.describe_il(struct_field).label == "Other"
    assert adapter.describe_il(store).label == "Config" and adapter.describe_il(load).label == "Other"
    untyped = bn.il("MLIL_LOAD_STRUCT", ("src", bn.il("MLIL_VAR", ("src", bn.Variable("rdx")), expr_type=bn.FakePointerType(bn.int_type(8)))), ("offset", 8))
    assert adapter.describe_il(untyped).label == ""  # not a structure: kept as an unknown type
    assert adapter.describe_il(bn.il("HLIL_DEREF_FIELD", ("src", bn.var("p", level="HLIL")), ("offset", 8))).label == ""


def test_collect_type_field_xrefs_with_older_or_broken_apis(field_view, monkeypatch):
    main = field_view.add_function(0x401000, "main")
    main.add_instruction(0x401010, text="mov eax, [rcx]")
    ref = bn.TypeFieldReference(None, None, 0x401010, 4)
    ref.function = main  # an API that names it "function"
    monkeypatch.setattr(field_view, "get_code_refs_for_type_field", lambda name, offset: iter([ref]))
    collection = adapter.collect_type_field_xrefs(field_view, "Config", "magic", 0, 4)
    assert rows(collection) == [(0x401010, U, 0, 4, "magic", "disassembly")]
    monkeypatch.setattr(adapter, "_classify_field_site", lambda *args: (_ for _ in ()).throw(RuntimeError("bug")))
    assert adapter.collect_type_field_xrefs(field_view, "Config", "magic", 0, 4).errors == 1
    cancelled = adapter.collect_type_field_xrefs(field_view, "Config", "magic", 0, 4, cancelled=lambda: True)
    assert cancelled.cancelled and not cancelled.results


# -------------------------------------------------------------------- highlights


def test_highlights_use_the_site_architecture(view):
    thumb = bn.Architecture("thumb2", 4)
    arm = view.add_function(0x401000, "arm_version")
    other = view.add_function(0x401000, "thumb_version", arch=thumb)
    results = [XrefResult(0x401010, 0x401000, W, "")]
    outcome = adapter.apply_highlights(view, results, HighlightLedger(), {(0x401000, 0x401010): thumb})
    assert outcome.applied == 1 and other.highlight_archs == [thumb] and not arm.highlight_calls
    assert outcome.ledger.entries == (HighlightEntry(0x401000, 0x401010, RED, "thumb2"),)
    assert (0x401010, thumb) in other.highlight_reads
    cleared = adapter.clear_highlights(view, outcome.ledger)
    assert cleared.cleared == 1 and other.highlight_archs[-1] is thumb  # bn.Architecture[...] fails: the function's arch
    # without architecture information the recorded one decides
    again = adapter.apply_highlights(view, results, HighlightLedger.of([HighlightEntry(0x401000, 0x401010, RED, "thumb2")]))
    assert again.applied == 1 and len(other.highlight_calls) == 3


def test_clear_highlights_of_some_sites_only(view):
    main = view.add_function(0x401000, "main")
    results = [XrefResult(0x401010, 0x401000, W, ""), XrefResult(0x401020, 0x401000, R, "")]
    ledger = adapter.apply_highlights(view, results, HighlightLedger()).ledger
    outcome = adapter.clear_highlights(view, ledger, {(0x401000, 0x401020)})
    assert (outcome.cleared, outcome.skipped) == (1, 1)
    assert [entry.addr for entry in outcome.ledger.entries] == [0x401010]
    assert adapter._standard_color_name(main.get_instr_highlight(0x401010)) == RED


def test_function_lookup_falls_back(view, monkeypatch):
    main = view.add_function(0x401000, "main")
    assert adapter._function_for(view, 0x401000, "mips") is main
    monkeypatch.setattr(view, "get_functions_at", lambda addr: (_ for _ in ()).throw(RuntimeError("old API")))
    assert adapter._function_for(view, 0x401000, "") is main


# -------------------------------------------------------------------- provenance


def test_binary_info(view, tmp_path):
    path = tmp_path / "sample.exe"
    path.write_bytes(b"MZ" + bytes(100))
    view.file.original_filename = str(path)
    view.view_type = "PE"
    view.platform = bn.Symbol(bn.SymbolType.DataSymbol, 0, "windows-x86_64")  # anything with a name
    info = adapter.binary_info(view)
    assert info.file == "sample.exe" and info.sha256 == hashlib.sha256(path.read_bytes()).hexdigest()
    assert (info.view_type, info.arch, info.platform) == ("PE", "x86_64", "windows-x86_64")
    assert adapter.binary_info(view, hash_file=False).sha256 == ""
    view.file.original_filename = str(tmp_path / "gone.exe")
    assert adapter.binary_info(view).sha256 == "" and adapter.binary_info(view).file == "gone.exe"
    view.file.original_filename = None
    view.file.filename = 5
    assert adapter.binary_info(view).file == ""


def test_file_hash_limits(tmp_path, monkeypatch):
    path = tmp_path / "big.bin"
    path.write_bytes(bytes(10))
    monkeypatch.setattr(adapter, "MAX_HASH_BYTES", 5)
    assert adapter._file_sha256(str(path)) == ""
    assert adapter._file_sha256(str(tmp_path)) == ""  # a directory


def test_network_and_device_paths_are_never_opened(view, monkeypatch):
    # A database names its file; a UNC name must not make an export connect to that host (SMB/NTLM).
    def refuse(*args, **kwargs):
        raise AssertionError("the path was touched")

    monkeypatch.setattr(adapter.os.path, "isfile", refuse)
    monkeypatch.setattr(adapter.os.path, "getsize", refuse)
    for path in (r"\\host\share\x.exe", "//host/share/x.exe", r"\\?\C:\x.exe", r"\\.\PhysicalDrive0", "\\/host/x.exe"):
        assert adapter._file_sha256(path) == "", path
    view.file.original_filename = r"\\host\share\x.exe"
    info = adapter.binary_info(view)
    assert info.sha256 == "" and info.file == "x.exe"


@pytest.mark.parametrize("path", ["D:\\cases\\x\\a.exe", "/srv/cases/x/a.exe", "rel\\dir/a.exe", "dir/sub\\a.exe", "a.exe"])
def test_binary_info_file_name_is_split_on_every_os(view, path):
    # On Linux and macOS os.path.basename keeps a Windows path whole (folder names included).
    view.file.original_filename = path
    assert adapter.binary_info(view, hash_file=False).file == "a.exe"


# ------------------------------------------------------------------ enum IL scan

FLAGS = {"FLAG_A": 1, "FLAG_B": 2, "FLAG_C": 4}


class _NoAddress(bn.FakeILInstruction):
    @property
    def address(self):
        raise RuntimeError("no address")


def test_enum_scan_reads_mlil_constants_masks_and_bit_tests(view):
    main = view.add_function(0x401000, "main")
    # movz w8, #0x5; movk ...: only the MLIL holds the whole constant
    main.mlil.append(bn.il("MLIL_SET_VAR", ("src", bn.const(5, address=0x401000)), address=0x401000))
    main.mlil.append(bn.il("MLIL_SET_VAR", ("src", bn.il("MLIL_AND", ("left", bn.var()), ("right", bn.const(-2, address=0x401004)))), address=0x401004))
    main.mlil.append(bn.il("MLIL_IF", ("condition", bn.il("MLIL_TEST_BIT", ("left", bn.var()), ("right", bn.const(0, address=0x401008)))), address=0x401008))
    load = bn.il("MLIL_LOAD", ("src", bn.il("MLIL_ADD", ("left", bn.var()), ("right", bn.const(1, address=0x40100C)))))
    main.mlil.append(bn.il("MLIL_SET_VAR", ("src", load), address=0x40100C))  # a displacement, not a use
    unplaced = bn.const(1)
    unplaced.__class__ = _NoAddress  # an expression whose address cannot be read: the instruction's is used
    main.mlil.append(bn.il("MLIL_SET_VAR", ("src", unplaced), address=0x401010))
    matcher = EnumMatcher(1, FLAGS, width=4, enum_name="Flags")
    collection = adapter.collect_enum_constants(view, matcher, max_instructions=100, use_il=True)
    assert collection.constants == [(0x401000, 5, ""), (0x401004, -2, "clear"), (0x401008, 1, "bit"), (0x401010, 1, "")]
    assert collection.il_instructions == 5 and collection.functions[0x401004] == 0x401000
    scan = scan_enum_constants(1, FLAGS, collection.constants, width=4)
    assert [(m.addr, m.label, m.form) for m in scan.matches] == [
        (0x401000, "FLAG_A|FLAG_C", ""),
        (0x401004, "~(FLAG_A)", "clear"),
        (0x401008, "FLAG_A", "bit"),
        (0x401010, "FLAG_A", ""),
    ]
    assert adapter.collect_enum_constants(view, matcher, max_instructions=100).constants == []  # IL off
    capped = adapter.collect_enum_constants(view, matcher, max_instructions=2, use_il=True)
    assert capped.truncated and capped.il_instructions == 2
    main.il_available = False
    assert adapter.collect_enum_constants(view, matcher, max_instructions=100, use_il=True).constants == []


def test_enum_scan_reads_switch_case_values(view):
    main = view.add_function(0x401000, "main")
    case = bn.il("HLIL_CASE", ("values", [bn.const(4, level="HLIL", address=0x401020)]), ("body", bn.il("HLIL_NOP")))
    other = bn.il("HLIL_CASE", ("values", [bn.const(9, level="HLIL", address=0x401020)]), ("body", bn.il("HLIL_RET", ("src", [bn.const(4, level="HLIL", address=0x401030)]))))
    switch = bn.il("HLIL_SWITCH", ("condition", bn.var("x", level="HLIL")), ("default", bn.il("HLIL_NOP")), ("cases", [case, other]), address=0x401020)
    main.hlil.root = bn.il("HLIL_BLOCK", ("body", [switch]), address=0x401000)
    collection = adapter.collect_enum_constants(view, EnumMatcher(4, FLAGS, width=4), max_instructions=100, use_il=True)
    assert collection.constants == [(0x401020, 4, "")]  # the case value; the returned 4 is not read from HLIL


def test_enum_scan_contains_il_failures(view, monkeypatch):
    main = view.add_function(0x401000, "main")

    class Broken:
        @property
        def instructions(self):
            yield bn.il("MLIL_NOP")
            raise RuntimeError("MLIL went away")

    class Exploding:
        @property
        def root(self):
            raise RuntimeError("no HLIL")

    monkeypatch.setattr(bn.FakeFunction, "mlil_if_available", property(lambda self: Broken()))
    collection = adapter.collect_enum_constants(view, EnumMatcher(1, FLAGS), max_instructions=10, use_il=True)
    assert collection.errors == 1
    monkeypatch.setattr(adapter, "tree_constants", lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("bug")))
    main.hlil.root = bn.il("HLIL_BLOCK")
    monkeypatch.setattr(bn.FakeFunction, "mlil_if_available", property(lambda self: None))
    assert adapter.collect_enum_constants(view, EnumMatcher(1, FLAGS), max_instructions=10, use_il=True).errors == 1
    monkeypatch.setattr(bn.FakeFunction, "hlil_if_available", property(lambda self: Exploding()))
    assert adapter.collect_enum_constants(view, EnumMatcher(1, FLAGS), max_instructions=10, use_il=True).errors == 0


def test_enum_scan_reads_enum_typed_data(view):
    view.define_enum("Flags", [(name, value) for name, value in FLAGS.items()], width=4)
    flags = bn.FakeNamedTypeReference("Flags", 4)
    view.define_type("Entry", bn.FakeStructureType([("mode", 0, flags), ("count", 4, bn.int_type(4))]))
    view.define_data_var(0x405000, 16, "entries", type=bn.FakeArrayType(bn.FakeNamedTypeReference("Entry", 8), 2))
    view.define_data_var(0x405100, 4, "mode", type=flags)
    view.define_data_var(0x405200, 4, "count", type=bn.int_type(4))
    for address, value in ((0x405000, 3), (0x405004, 1), (0x405008, 4), (0x405100, 1), (0x405200, 1)):
        view._data[address - 0x400000 : address - 0x400000 + 4] = value.to_bytes(4, "little")
    matcher = EnumMatcher(1, FLAGS, width=4, enum_name="Flags")
    collection = adapter.collect_enum_constants(view, matcher, max_instructions=10, scan_data=True, enum_name="Flags")
    assert collection.constants == [(0x405000, 3, ""), (0x405100, 1, "")]
    assert collection.data_addresses == {0x405000, 0x405100} and collection.data_variables == 3
    assert adapter.collect_enum_constants(view, matcher, max_instructions=10, scan_data=True).constants == []  # no name
    view.endianness = bn.Endianness.BigEndian
    view._data[0x5100:0x5104] = (1).to_bytes(4, "big")
    big = adapter.collect_enum_constants(view, matcher, max_instructions=10, scan_data=True, enum_name="Flags")
    assert (0x405100, 1, "") in big.constants


def test_enum_scan_skips_scalar_arrays(view, monkeypatch):
    view.define_enum("Flags", [(name, value) for name, value in FLAGS.items()], width=4)
    view.define_data_var(0x405000, 0x1000, "text", type=bn.FakeArrayType(bn.int_type(1), 0x1000))  # a char[0x1000] string
    view._data[0x5000:0x5004] = (1).to_bytes(4, "little")
    calls = []
    original = adapter._type_enum_name

    def counting(bv, typ):
        calls.append(typ)
        return original(bv, typ)

    monkeypatch.setattr(adapter, "_type_enum_name", counting)
    matcher = EnumMatcher(1, FLAGS, width=4, enum_name="Flags")
    collection = adapter.collect_enum_constants(view, matcher, max_instructions=10, scan_data=True, enum_name="Flags")
    assert collection.constants == [] and collection.data_variables == 1 and not collection.errors
    assert len(calls) < 16  # the array and its element type, not each of the 4096 bytes
    # an array of the enumeration itself is still read element by element
    flags = bn.FakeNamedTypeReference("Flags", 4)
    view.define_data_var(0x404100, 12, "modes", type=bn.FakeArrayType(flags, 3))
    for index, value in enumerate((1, 2, 5)):
        view._data[0x4100 + 4 * index : 0x4104 + 4 * index] = value.to_bytes(4, "little")
    collection = adapter.collect_enum_constants(view, matcher, max_instructions=10, scan_data=True, enum_name="Flags")
    assert sorted(collection.constants) == [(0x404100, 1, ""), (0x404108, 5, "")]


def test_enum_data_scan_polls_cancel_per_variable(view):
    view.define_enum("Flags", [(name, value) for name, value in FLAGS.items()], width=4)
    flags = bn.FakeNamedTypeReference("Flags", 4)
    view.define_data_var(0x405000, 4, "first", type=flags)
    view.define_data_var(0x405100, 4, "second", type=flags)
    view._data[0x5000:0x5004] = (1).to_bytes(4, "little")
    view._data[0x5100:0x5104] = (1).to_bytes(4, "little")
    polls = []

    def cancel_on_second_poll():
        polls.append(1)
        return len(polls) >= 2

    matcher = EnumMatcher(1, FLAGS, width=4, enum_name="Flags")
    collection = adapter.collect_enum_constants(
        view, matcher, max_instructions=10, scan_data=True, enum_name="Flags", cancelled=cancel_on_second_poll
    )
    assert collection.cancelled and len(polls) == 2
    assert collection.data_variables == 1 and collection.constants == [(0x405000, 1, "")]  # the second was not read
    complete = adapter.collect_enum_constants(view, matcher, max_instructions=10, scan_data=True, enum_name="Flags", cancelled=lambda: False)
    assert not complete.cancelled and complete.data_variables == 2


def test_enum_slots_stop_when_cancelled(view):
    view.define_enum("Flags", [(name, value) for name, value in FLAGS.items()], width=4)
    big = bn.FakeArrayType(bn.FakeNamedTypeReference("Flags", 4), 2000)
    assert len(adapter._enum_slots(view, big, "Flags", 0x404000, 65_536)) == 2000
    stopped = adapter._enum_slots(view, big, "Flags", 0x404000, 65_536, lambda: True)
    assert 0 < len(stopped) < 2000  # polled every 1024 steps
    view.define_data_var(0x404000, 4 * 2000, "table", type=big)
    polls = []

    def cancel_inside_the_last_variable():
        polls.append(1)
        return len(polls) >= 2  # the first poll is before the variable; the second inside it

    matcher = EnumMatcher(1, FLAGS, width=4, enum_name="Flags")
    cut = adapter.collect_enum_constants(
        view, matcher, max_instructions=10, scan_data=True, enum_name="Flags", cancelled=cancel_inside_the_last_variable
    )
    assert cut.cancelled  # a variable cut short is never reported as complete


def test_enum_scan_of_data_survives_odd_types(view, monkeypatch):
    enum_type = bn.FakeEnumerationType([("A", 1)], 4)
    enum_type.registered_name = bn.FakeNamedTypeReference("E", 4)
    view.define_type("E", enum_type)
    view.define_data_var(0x405000, 4, "direct", type=enum_type)
    view._data[0x5000:0x5004] = (1).to_bytes(4, "little")
    view.define_data_var(0x405010, 4, "untyped")
    view._data_vars[0x405010].type = None
    matcher = EnumMatcher(1, {"A": 1}, width=4, enum_name="E")
    collection = adapter.collect_enum_constants(view, matcher, max_instructions=10, scan_data=True, enum_name="E")
    assert collection.constants == [(0x405000, 1, "")]
    monkeypatch.setattr(adapter, "_enum_slots", lambda *args: (_ for _ in ()).throw(RuntimeError("bad type")))
    assert adapter.collect_enum_constants(view, matcher, max_instructions=10, scan_data=True, enum_name="E").errors == 1
    monkeypatch.setattr(adapter, "MAX_DATA_VARS", 0)
    assert adapter.collect_enum_constants(view, matcher, max_instructions=10, scan_data=True, enum_name="E").truncated


def test_type_and_function_listings_can_be_cancelled(field_view, monkeypatch):
    # Regression: the listings behind the type and function pickers ignored Cancel.
    from xref_inspector.core.filters import parse_function_filter

    for index in range(5):
        field_view.define_type(f"S{index}", bn.FakeStructureType([("x", 0, bn.int_type(4))]))
        field_view.define_enum(f"E{index}", [("A", 1)], width=4)
        field_view.add_function(0x500000 + index * 0x100, f"f{index}")
    monkeypatch.setattr(adapter, "CANCEL_POLL", 2)
    polls = []

    def cancel_on_second_poll():
        polls.append(1)
        return len(polls) >= 2

    with pytest.raises(adapter.ListingCancelled):
        adapter.list_structures(field_view, cancelled=cancel_on_second_poll)
    assert len(polls) == 2
    with pytest.raises(adapter.ListingCancelled):
        adapter.list_enums(field_view, cancelled=lambda: True)
    with pytest.raises(adapter.ListingCancelled):
        adapter.resolve_function_filter(field_view, parse_function_filter("no_such_function"), cancelled=lambda: True)
    # not cancelled: complete results, as without the callback
    assert adapter.list_structures(field_view, cancelled=lambda: False) == adapter.list_structures(field_view)
    assert adapter.list_enums(field_view, cancelled=lambda: False) == adapter.list_enums(field_view)
    spec = parse_function_filter("no_such_function")
    assert adapter.resolve_function_filter(field_view, spec, cancelled=lambda: False) == (set(), ["no_such_function"])


# ------------------------------------------------- progress and cancellation


def test_file_hash_reports_progress_and_stops_when_cancelled(tmp_path, monkeypatch):
    path = tmp_path / "image.bin"
    data = bytes(range(256)) * 40  # 10240 bytes
    path.write_bytes(data)
    monkeypatch.setattr(adapter, "HASH_CHUNK", 1024)
    monkeypatch.setattr(adapter, "HASH_PROGRESS_CHUNKS", 4)
    progress = []
    assert adapter._file_sha256(str(path), progress.append) == hashlib.sha256(data).hexdigest()
    assert len(progress) == 2 and all(text.startswith("Xref Inspector: hashing image.bin (") for text in progress)
    assert progress[0].endswith("MiB of 1 MiB)")
    calls = []

    def cancel_on_third_poll():
        calls.append(1)
        return len(calls) >= 3

    assert adapter._file_sha256(str(path), progress.append, cancel_on_third_poll) is None
    assert len(calls) == 3
    assert adapter._file_sha256(str(path), None, lambda: False) == hashlib.sha256(data).hexdigest()


def test_describe_binary_tells_when_hashing_was_cancelled(view, tmp_path):
    path = tmp_path / "sample.exe"
    path.write_bytes(b"MZ" + bytes(100))
    view.file.original_filename = str(path)
    info, stopped = adapter.describe_binary(view, cancelled=lambda: True)
    assert stopped and info.sha256 == "" and info.file == "sample.exe"
    assert bn.find_logs("warn", "hashing was cancelled")
    info, stopped = adapter.describe_binary(view, cancelled=lambda: False)
    assert not stopped and info.sha256 == hashlib.sha256(path.read_bytes()).hexdigest()
    assert adapter.describe_binary(view, hash_file=False, cancelled=lambda: True) == (adapter.binary_info(view, hash_file=False), False)


def _switch_function(view, cases=40):
    main = view.add_function(0x401000, "main")
    items = [bn.il("HLIL_CASE", ("values", [bn.const(4, level="HLIL", address=0x401020 + index)]), ("body", bn.il("HLIL_NOP"))) for index in range(cases)]
    switch = bn.il("HLIL_SWITCH", ("condition", bn.var("x", level="HLIL")), ("default", bn.il("HLIL_NOP")), ("cases", items), address=0x401020)
    main.hlil.root = bn.il("HLIL_BLOCK", ("body", [switch]), address=0x401000)
    return main


def test_switch_case_walk_stops_when_cancelled(view, monkeypatch):
    _switch_function(view)
    monkeypatch.setattr(adapter, "CASE_WALK_POLL", 8)
    matcher = EnumMatcher(4, FLAGS, width=4)
    complete = adapter.collect_enum_constants(view, matcher, max_instructions=100, use_il=True, cancelled=lambda: False)
    assert len(complete.constants) == 40 and not complete.cancelled
    polls = []

    def cancel_inside_the_walk():
        polls.append(1)
        return len(polls) >= 4  # the function loop and the HLIL step poll first, then the walk

    walked = []
    original = adapter._describe_cases
    monkeypatch.setattr(adapter, "_describe_cases", lambda obj: walked.append(obj) or original(obj))
    stopped = adapter.collect_enum_constants(view, matcher, max_instructions=100, use_il=True, cancelled=cancel_inside_the_walk)
    assert stopped.cancelled and stopped.constants == []
    assert len(walked) < 40  # the walk ended early instead of describing every case
    walked.clear()
    before = adapter.collect_enum_constants(view, matcher, max_instructions=100, use_il=True, cancelled=lambda: True)
    assert before.cancelled and walked == []


def test_case_walk_without_cancel_callback_describes_everything():
    walk = adapter._CaseWalk(None)
    assert walk.describe(bn.il("HLIL_NOP")) is not None and not walk.stopped


def test_case_walk_poll_before_hlil_step(view, monkeypatch):
    _switch_function(view, cases=2)
    answers = iter([False, True])  # the function loop says go on, the HLIL step sees the cancel

    stopped = adapter.collect_enum_constants(
        view, EnumMatcher(4, FLAGS, width=4), max_instructions=100, use_il=True, cancelled=lambda: next(answers, True)
    )
    assert stopped.cancelled and stopped.constants == []


def test_enum_collection_counts_functions_and_names_where_the_limit_stopped(view):
    first = view.add_function(0x401000, "first")
    second = view.add_function(0x402000, "second")
    view.add_function(0x403000, "third")
    for func, base in ((first, 0x401000), (second, 0x402000)):
        for index in range(3):
            func.set_tokens(base + index * 4, [bn.token("IntegerToken", "1", 1, 1)])
    matcher = EnumMatcher(1, FLAGS)
    capped = adapter.collect_enum_constants(view, matcher, max_instructions=4)
    assert capped.truncated and capped.function_total == 3
    assert (capped.stopped_at, capped.stopped_in) == (2, "second")
    chosen = adapter.collect_enum_constants(view, matcher, max_instructions=100, functions=frozenset({0x402000, 0x403000}))
    assert chosen.function_total == 2 and not chosen.truncated and chosen.stopped_at == 0
    il_capped = adapter.collect_enum_constants(view, matcher, max_instructions=3, use_il=True)
    assert il_capped.truncated and il_capped.stopped_at >= 1 and il_capped.stopped_in


def test_enum_progress_detail_names_the_function_position(view):
    main = view.add_function(0x401000, "main")
    view.add_function(0x402000, "helper")
    for index in range(4096):
        main.set_tokens(0x410000 + index * 4, [bn.token("IntegerToken", "9", 9, 1)])
    progress = []
    adapter.collect_enum_constants(view, EnumMatcher(1, FLAGS), max_instructions=100_000, progress=progress.append, progress_detail=True)
    assert progress == ["Xref Inspector: 4096 instructions scanned (function 1 of 2)"]
    progress.clear()
    adapter.collect_enum_constants(view, EnumMatcher(1, FLAGS), max_instructions=100_000, progress=progress.append)
    assert progress == ["Xref Inspector: 4096 instructions scanned"]


def test_data_references_skipped_after_an_early_stop_are_flagged(view):
    view.define_data_var(0x404000, 8, "g")
    main = view.add_function(0x401000, "main")
    for address in (0x401010, 0x401020):
        main.add_instruction(address, mlil=bn.il("MLIL_SET_VAR", ("dest", bn.Variable("rcx")), ("src", bn.const_ptr(0x404000, address=address)), address=address, text="rcx = &g"))
        view.add_code_ref(0x404000, main, address)
    view.define_data_var(0x405000, 8, "table")
    view.add_data_ref(0x404000, 0x405000)
    target = adapter.resolve_target(view, 0x404000)
    full = adapter.collect_xrefs(view, target)
    assert not full.data_skipped and full.data_sites == 1
    cut = adapter.collect_xrefs(view, target, max_refs=1)
    assert cut.truncated and cut.data_skipped and cut.data_sites == 0
    off = adapter.collect_xrefs(view, target, max_refs=1, include_data=False)
    assert off.truncated and not off.data_skipped
    cancelled = adapter.collect_xrefs(view, target, cancelled=lambda: True)
    assert cancelled.cancelled and cancelled.data_skipped


def test_file_hash_keeps_a_fully_read_file_when_cancelled_at_the_end(tmp_path, monkeypatch):
    # Regression: the cancel poll before the end-of-file read dropped a complete digest.
    path = tmp_path / "one.bin"
    data = bytes(range(200))
    path.write_bytes(data)
    monkeypatch.setattr(adapter, "HASH_CHUNK", 1024)
    calls = []

    def cancel_on_second_poll():
        calls.append(1)
        return len(calls) >= 2

    assert adapter._file_sha256(str(path), None, cancel_on_second_poll) == hashlib.sha256(data).hexdigest()
    assert len(calls) == 1
    empty = tmp_path / "empty.bin"
    empty.write_bytes(b"")
    assert adapter._file_sha256(str(empty), None, lambda: True) == hashlib.sha256(b"").hexdigest()


def test_file_hash_never_reads_past_the_starting_size_of_a_growing_file(tmp_path, monkeypatch):
    # Regression: once the starting size was read, hashing went on to EOF without polling cancel,
    # so a file that kept growing could be read without bound and the cancel was ignored.
    path = tmp_path / "growing.bin"
    data = bytes(range(256)) * 40  # 10240 bytes on disk
    path.write_bytes(data)
    monkeypatch.setattr(adapter, "HASH_CHUNK", 256)
    real_getsize = adapter.os.path.getsize
    monkeypatch.setattr(adapter.os.path, "getsize", lambda p: 1024 if p == str(path) else real_getsize(p))  # size at stat time
    reads = []
    real_open = open

    class CountingHandle:
        def __init__(self, handle):
            self._handle = handle

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            self._handle.close()

        def read(self, size=-1):
            chunk = self._handle.read(size)
            reads.append(len(chunk))
            return chunk

    monkeypatch.setattr(adapter, "open", lambda p, mode="r": CountingHandle(real_open(p, mode)), raising=False)
    polls = []
    assert adapter._file_sha256(str(path), None, lambda: polls.append(1) or False) == ""
    assert sum(reads) <= 1024 + 1  # the starting size plus one probe byte, never to EOF
    assert len(polls) == 4  # every chunk that was read was preceded by a cancel poll
    monkeypatch.setattr(adapter.os.path, "getsize", real_getsize)
    assert adapter._file_sha256(str(path), None, lambda: False) == hashlib.sha256(data).hexdigest()
