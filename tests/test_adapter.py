"""bn_adapter against the fake Binary Ninja API."""

from __future__ import annotations

import binaryninja as bn
import pytest

from xref_inspector import bn_adapter as adapter
from xref_inspector.core.enum_xref import DisplayKind, DisplayOverride, EnumMatcher, scan_enum_constants
from xref_inspector.core.export import Target
from xref_inspector.core.filters import FunctionFilter
from xref_inspector.core.iltree import build_tree
from xref_inspector.core.ledger import HighlightEntry, HighlightLedger
from xref_inspector.core.models import NO_FUNCTION, AccessKind, XrefResult

READ, WRITE, ADDR, CALL, DEREF = (
    AccessKind.READ,
    AccessKind.WRITE,
    AccessKind.ADDR_TAKEN,
    AccessKind.CALL,
    AccessKind.DEREF,
)
T = 0x404000
TARGET = Target(T, T + 1, "data_404000")
RED, GREEN, BLUE = "RedHighlightColor", "GreenHighlightColor", "BlueHighlightColor"


def ptr(address, value=T, level="MLIL"):
    return bn.const_ptr(value, level=level, address=address)


def store(address, value=T, text=None):
    return bn.il("MLIL_STORE", ("dest", ptr(address, value)), ("src", bn.const(1)), address=address, text=text)


def load(address, value=T, text=None):
    inner = bn.il("MLIL_LOAD", ("src", ptr(address, value)), address=address)
    return bn.il("MLIL_SET_VAR", ("dest", bn.Variable("eax")), ("src", inner), address=address, text=text)


def site(view, func, address, root=None, *, target=T, **kwargs):
    func.add_instruction(address, mlil=root, **kwargs)
    view.add_code_ref(target, func, address)


def kinds_at(collection):
    return [(result.addr, result.access) for result in collection.results]


def M(addr, func, kind, text, offset=0, size=None, field="", level="MLIL"):
    """A result classified from an MLIL constant."""
    return XrefResult(addr, func, kind, text, offset, size, field, level)


def L(addr, func, kind, text, offset=0, size=None, field=""):
    """A result classified from an LLIL constant."""
    return XrefResult(addr, func, kind, text, offset, size, field, "LLIL")


def U(addr, func, text):
    """A code reference whose IL had nothing that matched."""
    return XrefResult(addr, func, DEREF, text, il_level="disassembly")


def D(addr, text, offset=None, field=""):
    """A pointer in data."""
    return XrefResult(addr, NO_FUNCTION, ADDR, text, offset, None, field, "data")


# --------------------------------------------------------------------- targets


def test_resolve_target_uses_the_containing_data_variable(view):
    view.define_data_var(T, 8, "data_404000")
    assert adapter.resolve_target(view, T + 5) == Target(T, T + 8, "data_404000")
    assert adapter.resolve_target(view, T) == Target(T, T + 8, "data_404000")


def test_resolve_target_falls_back_to_one_address(view):
    assert adapter.resolve_target(view, T) == Target(T, T + 1, "0x404000")
    func = view.add_function(0x401000, "main")
    assert adapter.resolve_target(view, 0x401000) == Target(0x401000, 0x401001, "main")
    func.name = "renamed"
    view._symbols.clear()
    assert adapter.resolve_target(view, 0x401000).name == "renamed"
    view.define_data_var(0x405000, adapter.MAX_TARGET_LENGTH + 1, "huge")
    assert adapter.resolve_target(view, 0x405010) == Target(0x405010, 0x405011, "0x405010")
    assert adapter.resolve_target(view, 0x405000).name == "huge"


def test_resolve_target_survives_broken_views(view, monkeypatch):
    class BrokenVar:
        address = T

        def __len__(self):
            raise RuntimeError("incomplete type")

    monkeypatch.setattr(view, "get_data_var_at", lambda addr: BrokenVar())
    monkeypatch.setattr(view, "get_symbol_at", lambda addr: (_ for _ in ()).throw(RuntimeError("no symbols")))
    assert adapter.resolve_target(view, T) == Target(T, T + 1, "0x404000")
    monkeypatch.setattr(view, "get_data_var_at", lambda addr: (_ for _ in ()).throw(RuntimeError("boom")))
    assert adapter.resolve_target(view, T).start == T
    with pytest.raises(ValueError):
        adapter.resolve_target(view, -1)
    with pytest.raises(ValueError):
        adapter.resolve_target(view, True)  # type: ignore[arg-type]


def test_names_are_cleaned(view):
    view.define_user_symbol(bn.Symbol(bn.SymbolType.DataSymbol, T, "evil\u202ename\n"))
    assert adapter.symbol_name(view, T) == "evil\ufffdname"
    func = view.add_function(0x401000, "\x00")
    assert adapter.function_name(func) == "\ufffd"
    func._name = ""
    assert adapter.function_name(func) == "0x401000"
    assert adapter.function_name(None) == "?"


def test_address_bits(view):
    assert adapter.address_bits(view) == 64
    view.address_size = 4
    assert adapter.address_bits(view) == 32
    view.address_size = None
    assert adapter.address_bits(view) == 64


# ------------------------------------------------------------------ describe_il


def test_describe_il_reads_operands():
    params = [bn.const(1), bn.const(2)]
    output = bn.il("MLIL_STORE_OUTPUT", ("dest", ptr(0x10)))
    call = bn.il(
        "MLIL_CALL",
        ("output", [bn.Variable("rax")]),
        ("dest", ptr(0x10)),
        ("params", params),
        ("flag", True),
        ("offset", 8),
        address=0x10,
        outputs=[output],
    )
    info = adapter.describe_il(call)
    assert info.op == "MLIL_CALL" and info.addr == 0x10
    assert [role for role, _ in info.children] == ["dest", "params", "params", "output"]
    assert info.ints == (("offset", 8),)
    tree = build_tree(call, adapter.describe_il)
    assert [child.op for _, child in tree.operands] == ["MLIL_CONST_PTR", "MLIL_CONST", "MLIL_CONST", "MLIL_STORE_OUTPUT"]


def test_describe_il_rejects_and_contains_failures():
    assert adapter.describe_il("text") is None
    assert adapter.describe_il(bn.Variable("x")) is None

    class NoOperation(bn.FakeILInstruction):
        @property
        def operation(self):
            raise RuntimeError("bad handle")

    assert adapter.describe_il(NoOperation("MLIL_NOP")) is None

    class BadOperands(bn.FakeILInstruction):
        @property
        def detailed_operands(self):
            raise RuntimeError("bad operands")

    info = adapter.describe_il(BadOperands("MLIL_NOP", address=-5))
    assert info.op == "MLIL_NOP" and info.children == () and info.addr is None

    class Malformed(bn.FakeILInstruction):
        @property
        def detailed_operands(self):
            return ["junk", (5, bn.const(1)), ("ok",), ("src", bn.const(2), "MediumLevelILInstruction")]

    info = adapter.describe_il(Malformed("MLIL_SET_VAR"))
    assert [role for role, _ in info.children] == ["src"]


def test_unknown_operations_are_described_by_name():
    info = adapter.describe_il(bn.il("MLIL_FROM_THE_FUTURE", ("src", ptr(0))))
    assert info.op == "MLIL_FROM_THE_FUTURE" and len(info.children) == 1


# --------------------------------------------------------------- collect_xrefs


def test_basic_access_kinds(view):
    main = view.add_function(0x401000, "main")
    site(view, main, 0x401010, store(0x401010, text="[data_404000].d = 1"))
    site(view, main, 0x401020, load(0x401020, text="eax = [data_404000].d"))
    call = bn.il("MLIL_CALL", ("output", []), ("dest", ptr(0x401030)), ("params", [bn.const(5)]), address=0x401030, text="data_404000(5)")
    site(view, main, 0x401030, call)
    passed = bn.il("MLIL_CALL", ("output", []), ("dest", ptr(0x401040, 0x401500)), ("params", [ptr(0x401040)]), address=0x401040, text="sub_401500(&data_404000)")
    site(view, main, 0x401040, passed)
    taken = bn.il("MLIL_SET_VAR", ("dest", bn.Variable("rcx")), ("src", ptr(0x401050)), address=0x401050, text="rcx = &data_404000")
    site(view, main, 0x401050, taken)
    collection = adapter.collect_xrefs(view, TARGET)
    assert collection.results == [
        M(0x401010, 0x401000, WRITE, "[data_404000].d = 1"),
        M(0x401020, 0x401000, READ, "eax = [data_404000].d"),
        M(0x401030, 0x401000, CALL, "data_404000(5)"),
        M(0x401040, 0x401000, ADDR, "sub_401500(&data_404000)"),
        M(0x401050, 0x401000, ADDR, "rcx = &data_404000"),
    ]
    assert collection.names == {0x401000: "main"}
    assert (collection.code_sites, collection.data_sites, collection.unresolved, collection.errors) == (5, 0, 0, 0)
    assert not collection.truncated and not collection.cancelled
    assert view.code_ref_queries == [(T, None, 2 * 10_000 + 1)]


def test_read_modify_write_gives_two_kinds(view):
    main = view.add_function(0x401000, "main")
    loaded = bn.il("MLIL_LOAD", ("src", ptr(0x401010)), address=0x401010)
    root = bn.il(
        "MLIL_STORE",
        ("dest", ptr(0x401010)),
        ("src", bn.il("MLIL_ADD", ("left", loaded), ("right", bn.const(1)), address=0x401010)),
        address=0x401010,
        text="[data_404000].d = [data_404000].d + 1",
    )
    site(view, main, 0x401010, root)
    assert kinds_at(adapter.collect_xrefs(view, TARGET)) == [(0x401010, WRITE), (0x401010, READ)]


def test_folded_instructions_keep_each_site_separate(view):
    main = view.add_function(0x401000, "main")
    loaded = bn.il("MLIL_LOAD", ("src", ptr(0x401000)), address=0x401000)
    combined = bn.il(
        "MLIL_STORE",
        ("dest", ptr(0x401008)),
        ("src", bn.il("MLIL_ADD", ("left", loaded), ("right", bn.const(1)), address=0x401004)),
        address=0x401008,
        text="[data_404000].d = [data_404000].d + 1",
    )
    main.add_instruction(0x401008, mlil=combined)
    main.add_instruction(0x401000, mapped=[loaded])  # mov eax, [T]: maps into the combined instruction
    main.add_instruction(0x401004, mapped=[combined.operands[1]])  # add eax, 1: no reference of its own
    for address in (0x401000, 0x401008):
        view.add_code_ref(T, main, address)
    collection = adapter.collect_xrefs(view, TARGET)
    assert collection.results == [
        M(0x401000, 0x401000, READ, "[data_404000].d = [data_404000].d + 1"),
        M(0x401008, 0x401000, WRITE, "[data_404000].d = [data_404000].d + 1"),
    ]


def test_pushed_argument_maps_to_the_call(view):
    main = view.add_function(0x401000, "main")
    argument = ptr(0x401000)
    call = bn.il("MLIL_CALL", ("output", []), ("dest", ptr(0x401005, 0x401500)), ("params", [argument]), address=0x401005, text="sub_401500(&data_404000)")
    main.add_instruction(0x401005, mlil=call)
    push = bn.il("LLIL_PUSH", ("src", ptr(0x401000, level="LLIL")), address=0x401000, text="push(0x404000)")
    main.add_instruction(0x401000, llil=push, mapped=[argument])
    view.add_code_ref(T, main, 0x401000)
    assert adapter.collect_xrefs(view, TARGET).results == [M(0x401000, 0x401000, ADDR, "sub_401500(&data_404000)")]


def test_pushed_argument_attributed_to_the_call_falls_back_to_the_push(view):
    main = view.add_function(0x401000, "main")
    argument = ptr(0x401005)  # the folded argument carries the address of the call
    call = bn.il("MLIL_CALL", ("output", []), ("dest", ptr(0x401005, 0x401500)), ("params", [argument]), address=0x401005, text="sub_401500(&data_404000)")
    main.add_instruction(0x401005, mlil=call)
    push = bn.il("LLIL_PUSH", ("src", ptr(0x401000, level="LLIL")), address=0x401000, text="push(0x404000)")
    main.add_instruction(0x401000, llil=push, mapped=[argument])
    view.add_code_ref(T, main, 0x401000)
    assert adapter.collect_xrefs(view, TARGET).results == [L(0x401000, 0x401000, ADDR, "push(0x404000)")]


def test_constants_of_other_instructions_are_not_attributed(view):
    main = view.add_function(0x401000, "main")
    # MLIL folded "mov eax, [T]" (0x401000) into the store at 0x401008, and the folded
    # load kept the store's address: the LLIL of 0x401000 decides
    loaded = bn.il("MLIL_LOAD", ("src", ptr(0x401008)), address=0x401008)
    combined = bn.il("MLIL_STORE", ("dest", ptr(0x401008)), ("src", loaded), address=0x401008, text="[data_404000].d = [data_404000].d")
    main.add_instruction(0x401008, mlil=combined)
    llil_load = bn.il(
        "LLIL_SET_REG",
        ("dest", bn.Variable("eax")),
        ("src", bn.il("LLIL_LOAD", ("src", ptr(0x401000, level="LLIL")), address=0x401000)),
        address=0x401000,
        text="eax = [0x404000].d",
    )
    main.add_instruction(0x401000, llil=llil_load, mapped=[loaded])
    # a site whose MLIL only holds other instructions' constants and whose LLIL has none
    main.add_instruction(0x401010, mapped=[loaded], text="mov ecx, eax")
    for address in (0x401000, 0x401008, 0x401010):
        view.add_code_ref(T, main, address)
    collection = adapter.collect_xrefs(view, TARGET)
    assert collection.results == [
        L(0x401000, 0x401000, READ, "eax = [0x404000].d"),
        M(0x401008, 0x401000, WRITE, "[data_404000].d = [data_404000].d"),
        M(0x401008, 0x401000, READ, "[data_404000].d = [data_404000].d"),
        U(0x401010, 0x401000, "mov ecx, eax"),
    ]
    assert collection.unresolved == 1


def test_llil_fallback_when_mlil_has_no_match(view):
    main = view.add_function(0x401000, "main")
    push = bn.il("LLIL_PUSH", ("src", ptr(0x401010, level="LLIL")), address=0x401010, text="push(0x404000)")
    unrelated = bn.il("MLIL_SET_VAR", ("dest", bn.Variable("eax")), ("src", bn.const(7)), address=0x401010)
    site(view, main, 0x401010, unrelated, llil=push)
    jump = bn.il("LLIL_JUMP", ("dest", ptr(0x401020, level="LLIL")), address=0x401020, text="jump(0x404000)")
    site(view, main, 0x401020, None, llil=jump)
    stored = bn.il("LLIL_STORE", ("dest", bn.il("LLIL_ADD", ("left", ptr(0x401030, level="LLIL")), ("right", bn.var("rax", level="LLIL")))), ("src", bn.const(0, level="LLIL")), address=0x401030, text="[0x404000 + rax].b = 0")
    site(view, main, 0x401030, None, llil=stored)
    assert adapter.collect_xrefs(view, TARGET).results == [
        L(0x401010, 0x401000, ADDR, "push(0x404000)"),
        L(0x401020, 0x401000, CALL, "jump(0x404000)"),
        L(0x401030, 0x401000, WRITE, "[0x404000 + rax].b = 0"),
    ]


def test_unmatched_sites_are_reported_as_deref(view):
    main = view.add_function(0x401000, "main")
    register_only = bn.il("MLIL_SET_VAR", ("dest", bn.Variable("eax")), ("src", bn.var("ebx")), address=0x401010)
    site(view, main, 0x401010, register_only, text="mov eax, dword [ebx+0x404000]")
    site(view, main, 0x401020, None, text="lea ecx, [rel data_404000]")  # no MLIL mapping, LLIL_NOP
    view.add_code_ref(T, main, 0x401030)  # no IL at all, no disassembly
    view.add_code_ref(T, None, 0x401040)  # not in a function
    view.disassembly[0x401040] = "jmp 0x404000"
    collection = adapter.collect_xrefs(view, TARGET)
    assert collection.results == [
        U(0x401010, 0x401000, "mov eax, dword [ebx+0x404000]"),
        U(0x401020, 0x401000, "lea ecx, [rel data_404000]"),
        U(0x401030, 0x401000, ""),
        U(0x401040, NO_FUNCTION, "jmp 0x404000"),
    ]
    assert collection.unresolved == 4 and collection.errors == 0


def test_ranges_and_sign_extended_constants(view):
    view.define_data_var(T, 16, "table")
    main = view.add_function(0x401000, "main")
    site(view, main, 0x401010, load(0x401010, T + 8), target=T + 8)
    site(view, main, 0x401020, store(0x401020, T + 16), target=T + 16)  # one past the end
    target = adapter.resolve_target(view, T)
    collection = adapter.collect_xrefs(view, target)
    assert kinds_at(collection) == [(0x401010, READ)]
    assert view.code_ref_queries[-1][:2] == (T, 16)

    small = bn.FakeBinaryView(bytes(16), start=0x80000000, address_size=4)
    func = small.add_function(0x80000000, "f")
    signed = bn.il("MLIL_LOAD", ("src", bn.const_ptr(0x80001000 - (1 << 32), address=0x80000004)), address=0x80000004)
    func.add_instruction(0x80000004, mlil=bn.il("MLIL_SET_VAR", ("dest", bn.Variable("eax")), ("src", signed), address=0x80000004))
    small.add_code_ref(0x80001000, func, 0x80000004)
    result = adapter.collect_xrefs(small, Target(0x80001000, 0x80001001))
    assert kinds_at(result) == [(0x80000004, READ)]


def test_containing_instruction_lookup_failure_uses_the_expression(view):
    main = view.add_function(0x401000, "main")
    orphan = bn.il("MLIL_LOAD", ("src", ptr(0x401010)), address=0x401010, text="[data_404000].d")
    main.add_instruction(0x401010, mapped=[orphan])  # never placed in an IL function
    view.add_code_ref(T, main, 0x401010)
    assert adapter.collect_xrefs(view, TARGET).results == [M(0x401010, 0x401000, READ, "[data_404000].d")]


def test_data_references(view):
    view.define_data_var(0x405000, 16, "vtable")
    view.add_data_ref(T, 0x405000)
    view.add_data_ref(T, 0x405008)
    view.add_data_ref(T, 0x405008)  # listed twice: one result
    view.add_data_ref(T, 0x406000)
    view.add_data_ref(T, -4)  # garbage from the API is counted as an error
    collection = adapter.collect_xrefs(view, TARGET)
    assert collection.results == [
        D(0x405000, "pointer in data: vtable"),
        D(0x405008, "pointer in data: vtable+0x8"),
        D(0x406000, "pointer in data"),
    ]
    assert collection.data_sites == 3 and collection.errors == 1
    assert adapter.collect_xrefs(view, TARGET, include_data=False).results == []


def test_duplicate_sites_are_examined_once(view):
    main = view.add_function(0x401000, "main")
    root = bn.il("MLIL_CALL", ("output", []), ("dest", ptr(0x401010, T)), ("params", [ptr(0x401010, T + 4)]), address=0x401010)
    main.add_instruction(0x401010, mlil=root)
    view.add_code_ref(T, main, 0x401010)
    view.add_code_ref(T + 4, main, 0x401010)
    collection = adapter.collect_xrefs(view, Target(T, T + 8))
    assert kinds_at(collection) == [(0x401010, CALL), (0x401010, ADDR)]
    assert collection.code_sites == 1


def test_reference_limits(view):
    main = view.add_function(0x401000, "main", size=0x1000)
    for index in range(10):
        site(view, main, 0x401000 + index * 8, store(0x401000 + index * 8))
    capped = adapter.collect_xrefs(view, TARGET, max_refs=4)
    assert len(capped.results) == 4 and capped.truncated and capped.code_sites == 4
    exact = adapter.collect_xrefs(view, TARGET, max_refs=10)
    assert len(exact.results) == 10 and not exact.truncated
    view.add_data_ref(T, 0x405000)
    full = adapter.collect_xrefs(view, TARGET, max_refs=10)
    assert full.truncated and full.data_sites == 0
    with pytest.raises(ValueError):
        adapter.collect_xrefs(view, TARGET, max_refs=0)


def test_raw_reference_bound_is_reported(view, monkeypatch):
    main = view.add_function(0x401000, "main")
    site(view, main, 0x401010, store(0x401010))
    many = [bn.ReferenceSource(main, main.arch, 0x401010)] * 50  # the same site over and over

    def get_code_refs(addr, length=None):  # an API without max_items
        yield from many

    monkeypatch.setattr(view, "get_code_refs", get_code_refs)
    collection = adapter.collect_xrefs(view, TARGET, max_refs=3)
    assert collection.truncated and kinds_at(collection) == [(0x401010, WRITE)]


def test_progress_and_cancellation(view):
    main = view.add_function(0x401000, "main", size=0x10000)
    for index in range(600):
        site(view, main, 0x401000 + index * 4, store(0x401000 + index * 4))
    messages = []
    collection = adapter.collect_xrefs(view, TARGET, progress=messages.append)
    assert messages == ["Xref Inspector: 256 references examined", "Xref Inspector: 512 references examined"]
    assert len(collection.results) == 600
    calls = []

    def cancel_after_five():
        calls.append(1)
        return len(calls) > 5

    stopped = adapter.collect_xrefs(view, TARGET, cancelled=cancel_after_five)
    assert stopped.cancelled and len(stopped.results) == 5
    broken = adapter.collect_xrefs(view, TARGET, progress=lambda text: 1 / 0, cancelled=lambda: 1 / 0)
    assert len(broken.results) == 600 and not broken.cancelled


def test_api_failures_are_counted(view, monkeypatch):
    main = view.add_function(0x401000, "main")
    site(view, main, 0x401010, store(0x401010))
    site(view, main, 0x401020, store(0x401020))
    view.fail_code_refs_after = 1
    collection = adapter.collect_xrefs(view, TARGET)
    assert kinds_at(collection) == [(0x401010, WRITE)] and collection.errors == 1
    view.fail_code_refs_after = None
    view.add_data_ref(T, 0x405000)
    view.add_data_ref(T, 0x405008)
    view.fail_data_refs_after = 1
    assert adapter.collect_xrefs(view, TARGET).data_sites == 1

    class BadRef:
        @property
        def address(self):
            raise RuntimeError("stale reference")

    monkeypatch.setattr(view, "get_code_refs", lambda *args: iter([BadRef(), bn.ReferenceSource(main, main.arch, 0x401020)]))
    collection = adapter.collect_xrefs(view, TARGET, include_data=False)
    assert kinds_at(collection) == [(0x401020, WRITE)] and collection.errors == 1
    monkeypatch.setattr(view, "get_code_refs", lambda *args: (_ for _ in ()).throw(RuntimeError("no refs")))
    assert adapter.collect_xrefs(view, TARGET, include_data=False).errors == 1


def test_classification_failures_degrade_to_deref(view, monkeypatch):
    main = view.add_function(0x401000, "main")
    site(view, main, 0x401010, store(0x401010), text="mov [0x404000], 1")
    monkeypatch.setattr(adapter, "classify_site", lambda *args: (_ for _ in ()).throw(RuntimeError("bug")))
    collection = adapter.collect_xrefs(view, TARGET)
    assert collection.results == [U(0x401010, 0x401000, "")]
    assert collection.errors == 1 and collection.unresolved == 1


def test_broken_il_objects_are_contained(view, monkeypatch):
    main = view.add_function(0x401000, "main")

    class Unprintable(bn.FakeILInstruction):
        def __str__(self):
            raise RuntimeError("cannot render")

    root = Unprintable("MLIL_STORE", [("dest", ptr(0x401010)), ("src", bn.const(1))], address=0x401010)
    site(view, main, 0x401010, root)
    assert adapter.collect_xrefs(view, TARGET).results == [M(0x401010, 0x401000, WRITE, "")]
    monkeypatch.setattr(main, "get_llils_at", lambda *args: (_ for _ in ()).throw(RuntimeError("no LLIL")))
    monkeypatch.setattr(main, "get_llil_at", lambda *args: (_ for _ in ()).throw(RuntimeError("no LLIL")))
    collection = adapter.collect_xrefs(view, TARGET)
    assert kinds_at(collection) == [(0x401010, DEREF)] and collection.unresolved == 1


def test_older_api_shapes(view, monkeypatch):
    main = view.add_function(0x401000, "main")
    root = load(0x401010)
    main.mlil.append(root)

    class OldLowLevel(bn.FakeLowLevelILInstruction):
        @property
        def mlils(self):
            raise AttributeError("mlils")

    old = OldLowLevel("LLIL_NOP", address=0x401010)
    old._mlils = [root]
    main._llils[0x401010] = [old]
    view.add_code_ref(T, main, 0x401010)
    monkeypatch.setattr(main, "get_llils_at", None)
    original = view.get_code_refs
    monkeypatch.setattr(view, "get_code_refs", lambda addr, length=None: original(addr, length))
    assert kinds_at(adapter.collect_xrefs(view, TARGET)) == [(0x401010, READ)]


# -------------------------------------------------------------- function filter


def test_resolve_function_filter(view, monkeypatch):
    main = view.add_function(0x401000, "main", size=0x100)
    helper = view.add_function(0x402000, "helper", size=0x100)
    view.add_function(0x403000, "operator new(unsigned long)")
    starts, unresolved = adapter.resolve_function_filter(
        view, FunctionFilter((0x401010, 0x402000, 0x409000), ("helper", "operator new(unsigned long)", "missing"))
    )
    assert starts == {0x401000, 0x402000, 0x403000}
    assert unresolved == ["0x409000", "missing"]
    # names found only by scanning the functions (no symbol lookup)
    monkeypatch.setattr(view, "get_functions_by_name", lambda name: [])
    helper.symbol = bn.Symbol(bn.SymbolType.FunctionSymbol, 0x402000, "helper", "ns::helper", "_ZN2ns6helperEv")
    starts, unresolved = adapter.resolve_function_filter(view, FunctionFilter((), ("ns::helper", "_ZN2ns6helperEv", "main")))
    assert starts == {0x401000, 0x402000} and unresolved == []
    # addresses resolved by start when nothing "contains" them
    monkeypatch.setattr(view, "get_functions_containing", lambda addr: (_ for _ in ()).throw(RuntimeError("no")))
    starts, unresolved = adapter.resolve_function_filter(view, FunctionFilter((0x401000, 0x401004), ()))
    assert starts == {main.start} and unresolved == ["0x401004"]


# ------------------------------------------------------------------ highlights


def _results():
    return [
        XrefResult(0x401010, 0x401000, WRITE, ""),
        XrefResult(0x401020, 0x401000, READ, ""),
        XrefResult(0x401030, 0x401000, CALL, ""),
        XrefResult(0x401040, 0x401000, READ, ""),
        XrefResult(0x401040, 0x401000, WRITE, ""),
        XrefResult(0x405000, NO_FUNCTION, ADDR, "pointer in data"),
    ]


def _color(func, address):
    return adapter._standard_color_name(func.get_instr_highlight(address))


def test_apply_highlights(view):
    main = view.add_function(0x401000, "main")
    outcome = adapter.apply_highlights(view, _results(), HighlightLedger())
    assert (outcome.applied, outcome.foreign, outcome.failed, outcome.over_limit) == (4, 0, 0, 0)
    assert [_color(main, a) for a in (0x401010, 0x401020, 0x401030, 0x401040)] == [RED, GREEN, BLUE, RED]
    assert outcome.ledger.entries == (
        HighlightEntry(0x401000, 0x401010, RED, "x86_64"),
        HighlightEntry(0x401000, 0x401020, GREEN, "x86_64"),
        HighlightEntry(0x401000, 0x401030, BLUE, "x86_64"),
        HighlightEntry(0x401000, 0x401040, RED, "x86_64"),
    )
    assert outcome.applied_by_kind == {WRITE: 2, READ: 1, CALL: 1, ADDR: 0, DEREF: 0}
    assert outcome.data_pointers == 1
    assert view.file.events == [("begin", 1), ("commit", 1)]
    assert {transaction for transaction, kind, _ in view.file.changes if kind == "highlight"} == {1}


def test_apply_highlights_respects_other_highlights(view, monkeypatch):
    main = view.add_function(0x401000, "main")
    main.set_user_instr_highlight(0x401020, bn.HighlightStandardColor.OrangeHighlightColor)
    main.set_user_instr_highlight(0x401030, bn.HighlightColor(red=1, green=2, blue=3))
    main.set_user_instr_highlight(0x401040, bn.HighlightStandardColor.GreenHighlightColor)
    previous = HighlightLedger.of([HighlightEntry(0x401000, 0x401040, GREEN)])
    results = _results() + [XrefResult(0x409010, 0x409000, READ, "")]
    original = main.set_user_instr_highlight

    def flaky(addr, color, arch=None):
        if addr == 0x401010:
            raise RuntimeError("cannot highlight")
        original(addr, color, arch)

    monkeypatch.setattr(main, "set_user_instr_highlight", flaky)
    outcome = adapter.apply_highlights(view, results, previous)
    assert (outcome.applied, outcome.foreign, outcome.failed) == (1, 2, 2)
    assert _color(main, 0x401020) == "OrangeHighlightColor"
    assert _color(main, 0x401030) is None  # custom color untouched
    assert _color(main, 0x401040) == RED  # ours: recolored
    assert outcome.ledger.entries == (HighlightEntry(0x401000, 0x401040, RED, "x86_64"),)


class _Transaction:
    def __init__(self, fail_enter=False, fail_exit=False):
        self.fail_enter, self.fail_exit = fail_enter, fail_exit
        self.exits = []

    def __enter__(self):
        if self.fail_enter:
            raise RuntimeError("cannot begin")
        return self

    def __exit__(self, *exc_info):
        self.exits.append(exc_info[0])
        if self.fail_exit:
            raise RuntimeError("cannot commit")
        return False


@pytest.mark.parametrize("mode", ["factory raises", "enter raises", "exit raises", "missing"])
def test_highlights_survive_undo_transaction_failures(view, monkeypatch, mode):
    main = view.add_function(0x401000, "main")
    transaction = _Transaction(fail_enter=mode == "enter raises", fail_exit=mode == "exit raises")
    if mode == "factory raises":
        monkeypatch.setattr(view, "undoable_transaction", lambda: (_ for _ in ()).throw(RuntimeError("no undo")))
    elif mode == "missing":
        monkeypatch.setattr(view, "undoable_transaction", None)
    else:
        monkeypatch.setattr(view, "undoable_transaction", lambda: transaction)
    outcome = adapter.apply_highlights(view, _results(), HighlightLedger())
    assert outcome.applied == 4 and len(outcome.ledger) == 4
    assert _color(main, 0x401010) == RED
    if mode == "exit raises":
        assert transaction.exits == [None] and bn.find_logs("warn", "undo transaction")
    cleared = adapter.clear_highlights(view, outcome.ledger)
    assert cleared.cleared == 4


def test_unexpected_errors_inside_a_transaction_are_reverted_and_raised(view, monkeypatch):
    view.add_function(0x401000, "main")
    transaction = _Transaction()
    monkeypatch.setattr(view, "undoable_transaction", lambda: transaction)
    monkeypatch.setattr(adapter, "COLOR_BY_KIND", {})  # a programming error inside the work
    with pytest.raises(KeyError):
        adapter.apply_highlights(view, _results(), HighlightLedger())
    assert transaction.exits == [KeyError]


def test_apply_highlights_record_limit(view, monkeypatch):
    view.add_function(0x401000, "main")
    monkeypatch.setattr(adapter, "MAX_LEDGER_ENTRIES", 2)
    outcome = adapter.apply_highlights(view, _results(), HighlightLedger())
    assert outcome.applied == 2 and outcome.over_limit == 2 and len(outcome.ledger) == 2


def test_clear_highlights(view, monkeypatch):
    main = view.add_function(0x401000, "main")
    ledger = adapter.apply_highlights(view, _results(), HighlightLedger()).ledger
    main.set_user_instr_highlight(0x401020, bn.HighlightStandardColor.BlueHighlightColor)  # changed by the user
    ledger = ledger.merged([HighlightEntry(0x409000, 0x409010, RED)])  # function deleted since
    original = main.set_user_instr_highlight

    def flaky(addr, color, arch=None):
        if addr == 0x401030:
            raise RuntimeError("busy")
        original(addr, color, arch)

    monkeypatch.setattr(main, "set_user_instr_highlight", flaky)
    outcome = adapter.clear_highlights(view, ledger)
    assert (outcome.cleared, outcome.changed, outcome.missing, outcome.failed) == (2, 1, 1, 1)
    assert _color(main, 0x401010) == "NoHighlightColor"
    assert _color(main, 0x401020) == BLUE
    assert outcome.ledger.entries == (HighlightEntry(0x401000, 0x401030, BLUE, "x86_64"),)


def test_standard_color_name_variants():
    assert adapter._standard_color_name(None) is None
    assert adapter._standard_color_name(bn.HighlightColor(color=4)) == RED
    assert adapter._standard_color_name(bn.HighlightColor(bn.HighlightStandardColor.CyanHighlightColor)) == "CyanHighlightColor"
    assert adapter._standard_color_name(bn.HighlightColor(color=1, mix_color=2, mix=100)) is None
    assert adapter._standard_color_name(bn.HighlightColor(color=99)) is None

    class IntStyle:
        style = 0
        color = 2

    class NoStyle:
        color = bn.HighlightStandardColor.RedHighlightColor

    assert adapter._standard_color_name(IntStyle()) == GREEN
    assert adapter._standard_color_name(NoStyle()) == RED


def test_ledger_metadata_round_trip(view):
    assert adapter.load_ledger(view) == (HighlightLedger(), None)
    ledger = HighlightLedger.of([HighlightEntry(0x401000, 0x401010, RED)])
    adapter.save_ledger(view, ledger)
    assert isinstance(view.metadata_store[adapter.LEDGER_KEY], str)
    assert adapter.load_ledger(view) == (ledger, None)
    view.metadata_store[adapter.LEDGER_KEY] = view.metadata_store[adapter.LEDGER_KEY].encode()
    assert adapter.load_ledger(view) == (ledger, None)
    adapter.save_ledger(view, HighlightLedger())
    assert adapter.LEDGER_KEY not in view.metadata_store
    adapter.save_ledger(view, HighlightLedger())  # removing twice is fine


@pytest.mark.parametrize("stored", ["{broken", '{"format": "other", "version": 1, "entries": []}', 17, ["list"]])
def test_damaged_ledgers_are_ignored_with_a_warning(view, stored):
    view.metadata_store[adapter.LEDGER_KEY] = stored
    ledger, warning = adapter.load_ledger(view)
    assert ledger == HighlightLedger() and warning


def test_unreadable_ledger(view, monkeypatch):
    monkeypatch.setattr(view, "query_metadata", lambda key: (_ for _ in ()).throw(RuntimeError("database closed")))
    ledger, warning = adapter.load_ledger(view)
    assert ledger == HighlightLedger() and "RuntimeError" in warning


def test_save_ledger_without_remove_metadata(view, monkeypatch):
    monkeypatch.setattr(view, "remove_metadata", None)
    adapter.save_ledger(view, HighlightLedger())

    def missing(key):
        raise KeyError(key)

    monkeypatch.setattr(view, "remove_metadata", missing)
    adapter.save_ledger(view, HighlightLedger())


def test_state_key_follows_the_package_name():
    assert adapter.LEDGER_KEY == "xref_inspector.state"
    assert adapter.LEGACY_LEDGER_KEY == "xref_inspector.highlights"  # the key of earlier versions


def test_ledger_of_an_earlier_version_is_read_and_moved(view):
    old = HighlightLedger.of([HighlightEntry(0x401000, 0x401010, RED), HighlightEntry(0x401000, 0x401020, GREEN)])
    view.metadata_store[adapter.LEGACY_LEDGER_KEY] = old.to_json()
    assert adapter.load_ledger(view) == (old, None)
    assert adapter.LEGACY_LEDGER_KEY in view.metadata_store  # reading changes nothing
    adapter.save_ledger(view, old)
    assert view.metadata_store[adapter.LEDGER_KEY] == old.to_json()
    assert adapter.LEGACY_LEDGER_KEY not in view.metadata_store
    assert adapter.load_ledger(view) == (old, None)


def test_both_records_are_merged_and_the_current_one_wins(view):
    current = HighlightLedger.of([HighlightEntry(0x401000, 0x401010, GREEN, "x86_64")])
    legacy = HighlightLedger.of([HighlightEntry(0x401000, 0x401010, RED), HighlightEntry(0x402000, 0x402010, RED)])
    view.metadata_store[adapter.LEDGER_KEY] = current.to_json()
    view.metadata_store[adapter.LEGACY_LEDGER_KEY] = legacy.to_json()
    ledger, warning = adapter.load_ledger(view)
    assert warning is None
    assert ledger.entries == (HighlightEntry(0x401000, 0x401010, GREEN, "x86_64"), HighlightEntry(0x402000, 0x402010, RED))


def test_merge_beyond_the_record_limit_is_reported(view, monkeypatch):
    monkeypatch.setattr(adapter, "MAX_LEDGER_ENTRIES", 2)
    current = HighlightLedger.of([HighlightEntry(0x401000, 0x401010, GREEN)])
    legacy = HighlightLedger.of([HighlightEntry(0x402000, 0x402000 + index, RED) for index in range(3)])
    view.metadata_store[adapter.LEDGER_KEY] = current.to_json()
    view.metadata_store[adapter.LEGACY_LEDGER_KEY] = legacy.to_json()
    ledger, warning = adapter.load_ledger(view)
    assert [entry.addr for entry in ledger.entries] == [0x401010, 0x402000]
    assert "2 highlights of the record of an earlier version could not be carried over" in warning


def test_damaged_record_of_an_earlier_version_is_reported(view):
    ledger = HighlightLedger.of([HighlightEntry(0x401000, 0x401010, RED)])
    view.metadata_store[adapter.LEDGER_KEY] = ledger.to_json()
    view.metadata_store[adapter.LEGACY_LEDGER_KEY] = "{broken"
    loaded, warning = adapter.load_ledger(view)
    assert loaded == ledger and "earlier version" in warning and "damaged" in warning


def test_newer_record_under_either_key_is_read_only(view):
    newer = '{"format":"xref-inspector-highlights","version":3,"entries":[]}'
    for key in (adapter.LEDGER_KEY, adapter.LEGACY_LEDGER_KEY):
        view.metadata_store.clear()
        view.metadata_store[key] = newer
        with pytest.raises(adapter.LedgerReadOnly):
            adapter.load_ledger(view)


def test_earlier_record_is_kept_when_the_new_one_cannot_be_stored(view, monkeypatch):
    legacy = HighlightLedger.of([HighlightEntry(0x401000, 0x401010, RED)])
    view.metadata_store[adapter.LEGACY_LEDGER_KEY] = legacy.to_json()
    monkeypatch.setattr(view, "store_metadata", lambda key, value: (_ for _ in ()).throw(RuntimeError("read-only")))
    with pytest.raises(RuntimeError):
        adapter.save_ledger(view, legacy)
    assert view.metadata_store[adapter.LEGACY_LEDGER_KEY] == legacy.to_json()


def test_earlier_record_that_cannot_be_removed_is_logged(view, monkeypatch):
    legacy = HighlightLedger.of([HighlightEntry(0x401000, 0x401010, RED)])
    view.metadata_store[adapter.LEGACY_LEDGER_KEY] = legacy.to_json()
    monkeypatch.setattr(view, "remove_metadata", lambda key: (_ for _ in ()).throw(RuntimeError("locked")))
    adapter.save_ledger(view, legacy)
    assert view.metadata_store[adapter.LEDGER_KEY] == legacy.to_json()
    assert bn.find_logs("warn", "could not remove the highlight record of an earlier version")
    view.metadata_store.pop(adapter.LEGACY_LEDGER_KEY)
    calls = []
    monkeypatch.setattr(view, "remove_metadata", calls.append)
    adapter.save_ledger(view, legacy)
    assert calls == []  # nothing to move: the earlier key is not touched


def test_unreadable_earlier_record_is_still_removed_after_a_save(view, monkeypatch):
    real_query = view.query_metadata
    view.metadata_store[adapter.LEGACY_LEDGER_KEY] = "{}"

    def query(key):
        if key == adapter.LEGACY_LEDGER_KEY:
            raise RuntimeError("unreadable")
        return real_query(key)

    monkeypatch.setattr(view, "query_metadata", query)
    ledger, warning = adapter.load_ledger(view)
    assert ledger == HighlightLedger() and "RuntimeError" in warning
    adapter.save_ledger(view, HighlightLedger.of([HighlightEntry(0x401000, 0x401010, RED)]))
    assert adapter.LEGACY_LEDGER_KEY not in view.metadata_store


# ----------------------------------------------------------------------- enums


def test_list_enums(view):
    view.define_enum("Flags", [("FLAG_A", 1), ("FLAG_B", 2), ("FLAG_C", 4)], width=4)
    view.define_enum("Color", [("RED", None), ("GREEN", None), ("BLUE", 7), ("PINK", None)], width=1)
    view.define_type("Plain", bn.FakeType(bn.TypeClass.IntegerTypeClass, 4))
    view.define_type("ns::Huge", bn.FakeEnumerationType([("X", 1)], width=16))
    view.define_enum("ns::Empty", [], width=4)
    infos = adapter.list_enums(view)
    assert [info.name for info in infos] == ["Color", "Flags", "ns::Empty"]
    assert infos[0].members == (("RED", 0), ("GREEN", 1), ("BLUE", 7), ("PINK", 8)) and infos[0].width == 1
    assert infos[1].members == (("FLAG_A", 1), ("FLAG_B", 2), ("FLAG_C", 4))
    assert infos[2].members == ()
    assert [info.name for info in adapter.list_enums(view, limit=1)] == ["Color"]


def test_list_enums_survives_broken_types(view, monkeypatch):
    class BrokenMembers(bn.FakeEnumerationType):
        @property
        def members(self):
            raise RuntimeError("bad enum")

    class BrokenMember:
        @property
        def name(self):
            raise RuntimeError("bad member")

        value = 3

    class IntTypeClass:
        type_class = 5  # a plain int, like an older API
        width = 4
        members = [bn.EnumerationMember("A", 1)]

    view.define_type("Broken", BrokenMembers([], 4))
    view.define_type("OddMember", bn.FakeEnumerationType([BrokenMember(), bn.EnumerationMember("OK", 2)], 4))
    view.define_type("IntClass", IntTypeClass())
    view.types["\x00"] = bn.FakeEnumerationType([("Z", 1)], 4)
    view.types[None] = None
    infos = {info.name: info.members for info in adapter.list_enums(view)}
    assert infos == {"Broken": (), "IntClass": (("A", 1),), "OddMember": (("OK", 2),), "\ufffd": (("Z", 1),)}
    monkeypatch.setattr(view, "types", None)
    assert adapter.list_enums(view) == []



def test_list_enums_never_numbers_a_member_whose_value_could_not_be_read(view):
    class BrokenValue:
        name = "BROKEN"

        @property
        def value(self):
            raise RuntimeError("bad value")

    members = [bn.EnumerationMember("A", 4), BrokenValue(), bn.EnumerationMember("AUTO", None), bn.EnumerationMember("B", 9)]
    view.define_type("Odd", bn.FakeEnumerationType(members, 4))
    view.define_enum("Clean", [("X", 1)], width=4)
    infos = {info.name: info for info in adapter.list_enums(view)}
    # neither BROKEN (5 would be made up) nor AUTO (which follows it) gets a value
    assert infos["Odd"].members == (("A", 4), ("B", 9)) and infos["Odd"].dropped == 2
    assert infos["Clean"].dropped == 0
    assert bn.find_logs("warn", "Odd: at least 2 members")


def test_list_enums_counts_members_beyond_the_cap(view, monkeypatch):
    monkeypatch.setattr(adapter, "MAX_MEMBERS", 3)
    view.define_enum("Many", [(f"M{index}", index) for index in range(5)], width=4)
    (info,) = adapter.list_enums(view)
    assert len(info.members) == 3 and info.dropped == 2
    assert bn.find_logs("warn", "Many: at least 2 members")


def test_collect_enum_constants_counts_instructions_past_the_token_cap(view):
    main = view.add_function(0x401000, "main")
    main.set_tokens(0x401000, _mov(1))
    long_text = [bn.token("TextToken", " ") for _ in range(adapter.MAX_TOKENS)] + [bn.token("IntegerToken", "0x1", 1, 1)]
    main.set_tokens(0x401004, long_text)
    collection = adapter.collect_enum_constants(view, EnumMatcher(1, {"A": 1}), max_instructions=100)
    assert collection.constants == [(0x401000, 1, "")] and collection.token_truncated == 1
    assert bn.find_logs("warn", "1 instructions had more than")


def _mov(value, operand=1):
    return [
        bn.token("InstructionToken", "mov"),
        bn.token("TextToken", " "),
        bn.token("RegisterToken", "eax"),
        bn.token("OperandSeparatorToken", ", "),
        bn.token("IntegerToken", hex(value), value, operand),
    ]


def _flags_view(view):
    flags_id = view.define_enum("Flags", [("FLAG_A", 1), ("FLAG_B", 2), ("FLAG_C", 4)], width=4)
    color_id = view.define_enum("Color", [("RED", 0), ("GREEN", 1)], width=4)
    main = view.add_function(0x401000, "main")
    helper = view.add_function(0x402000, "helper")
    main.set_tokens(0x401000, _mov(3))
    main.set_tokens(
        0x401005,
        [
            bn.token("InstructionToken", "mov"),
            bn.token("BeginMemoryOperandToken", "["),
            bn.token("RegisterToken", "rbp"),
            bn.token("IntegerToken", "-0x1", 1, 0),
            bn.token("EndMemoryOperandToken", "]"),
            bn.token("OperandSeparatorToken", ", "),
            bn.token("IntegerToken", "0x1", 1, 1),
        ],
    )
    main.set_tokens(0x40100A, _mov(1))
    main.set_int_display_type(0x40100A, 1, 1, bn.IntegerDisplayType.CharacterConstantDisplayType)
    main.set_tokens(0x40100F, _mov(3))
    main.set_int_display_type(0x40100F, 3, 1, bn.IntegerDisplayType.EnumerationDisplayType, enum_display_typeid=flags_id)
    main.set_tokens(0x401014, _mov(3))
    main.set_int_display_type(0x401014, 3, 1, "EnumerationDisplayType", enum_display_typeid=color_id)
    main.set_tokens(0x401019, _mov(3, 0) + [bn.token("OperandSeparatorToken", ", "), bn.token("IntegerToken", "3", 3, 1)])
    main.set_int_display_type(0x401019, 3, 0, bn.IntegerDisplayType.PointerDisplayType)
    main.set_int_display_type(0x401019, 3, 1, bn.IntegerDisplayType.UnsignedDecimalDisplayType)
    helper.set_tokens(0x402000, _mov(7) + [bn.token("CodeSymbolToken", "sub_1", 1, 2)])
    helper.set_tokens(0x402004, _mov(8))
    return main, helper


def test_collect_enum_constants_and_scan(view):
    _flags_view(view)
    members = {"FLAG_A": 1, "FLAG_B": 2, "FLAG_C": 4}
    matcher = EnumMatcher(1, members, enum_name="Flags")
    collection = adapter.collect_enum_constants(view, matcher, max_instructions=1000)
    assert collection.constants == [
        (0x401000, 3, ""),
        (0x401005, 1, ""),
        (0x40100A, 1, ""),
        (0x40100F, 3, ""),
        (0x401014, 3, ""),
        (0x401019, 3, ""),
        (0x402000, 7, ""),
    ]
    assert collection.overrides[(0x40100A, 1)] == DisplayOverride(DisplayKind.OTHER)
    assert collection.overrides[(0x40100F, 3)] == DisplayOverride(DisplayKind.ENUM, "Flags")
    assert collection.overrides[(0x401014, 3)] == DisplayOverride(DisplayKind.ENUM, "Color")
    assert collection.overrides[(0x401019, 3)] == DisplayOverride(DisplayKind.NUMERIC)
    assert collection.overrides[(0x401000, 3)] == DisplayOverride(DisplayKind.DEFAULT)
    assert collection.functions[0x402000] == 0x402000 and collection.names == {0x401000: "main", 0x402000: "helper"}
    assert (collection.instructions, collection.function_count, collection.errors) == (8, 2, 0)
    scan = scan_enum_constants(1, members, collection.constants, enum_name="Flags", overrides=collection.overrides)
    assert [(match.addr, match.label, match.display) for match in scan.matches] == [
        (0x401000, "FLAG_A|FLAG_B", DisplayKind.DEFAULT),
        (0x401005, "FLAG_A", DisplayKind.DEFAULT),
        (0x40100F, "FLAG_A|FLAG_B", DisplayKind.ENUM),
        (0x401019, "FLAG_A|FLAG_B", DisplayKind.NUMERIC),
        (0x402000, "FLAG_A|FLAG_B|FLAG_C", DisplayKind.DEFAULT),
    ]


def test_collect_enum_constants_limits_and_cancellation(view):
    main, _ = _flags_view(view)
    matcher = EnumMatcher(1, {"FLAG_A": 1, "FLAG_B": 2, "FLAG_C": 4})
    capped = adapter.collect_enum_constants(view, matcher, max_instructions=3)
    assert capped.truncated and capped.instructions == 3 and len(capped.constants) == 3
    assert adapter.collect_enum_constants(view, matcher, max_instructions=1000, cancelled=lambda: True).cancelled
    for index in range(5000):
        main.set_tokens(0x410000 + index * 4, _mov(9))
    progress = []
    calls = []

    def cancel_on_second_check():
        calls.append(1)
        return len(calls) >= 2

    stopped = adapter.collect_enum_constants(view, matcher, max_instructions=100_000, progress=progress.append, cancelled=cancel_on_second_check)
    assert stopped.cancelled and progress == ["Xref Inspector: 4096 instructions scanned"]


def test_collect_enum_constants_contains_failures(view, monkeypatch):
    main, helper = _flags_view(view)

    class Broken(bn.FakeFunction):
        @property
        def instructions(self):
            raise RuntimeError("no disassembly")

    class Midway(bn.FakeFunction):
        @property
        def instructions(self):
            yield _mov(1), 0x403000
            yield "not a pair"
            yield _mov(1), -1
            raise RuntimeError("stopped")

    view._functions.append(Broken(view, 0x403000, "broken"))
    view._functions.append(Midway(view, 0x404000, "midway"))
    view._functions.append(bn.FakeFunction(view, -1, "negative"))
    monkeypatch.setattr(main, "get_int_display_type", lambda *args: (_ for _ in ()).throw(OverflowError("value")))
    matcher = EnumMatcher(1, {"FLAG_A": 1, "FLAG_B": 2, "FLAG_C": 4}, enum_name="Flags")
    collection = adapter.collect_enum_constants(view, matcher, max_instructions=1000)
    assert collection.errors == 4  # broken, the bad item, the failing iterator, the function without a start
    assert (0x403000, 1, "") in collection.constants
    assert (0x401000, 3) not in collection.overrides  # display type unknown: no override recorded


def test_display_types_given_as_ints(view, monkeypatch):
    main = view.add_function(0x401000, "main")
    main.set_tokens(0x401000, _mov(3))
    monkeypatch.setattr(main, "get_int_display_type", lambda *args: 8)  # CharacterConstantDisplayType as an int
    matcher = EnumMatcher(1, {"FLAG_A": 1, "FLAG_B": 2, "FLAG_C": 4})
    collection = adapter.collect_enum_constants(view, matcher, max_instructions=10)
    assert collection.overrides[(0x401000, 3)] == DisplayOverride(DisplayKind.OTHER)


def test_token_type_names(monkeypatch):
    assert adapter._token_type_name(bn.token("IntegerToken", "1", 1)) == "IntegerToken"
    assert adapter._token_type_name(bn.InstructionTextToken(4, "1", 1)) == "IntegerToken"
    assert adapter._token_type_name(bn.InstructionTextToken(999, "?")) == ""
    assert adapter._token_type_name(object()) == ""


def test_log_helpers_survive_old_logging_signatures(monkeypatch):
    adapter.log_info("hello")
    assert bn.log_messages[-1] == ("info", "Xref Inspector", "hello")
    seen = []
    monkeypatch.setattr(bn, "log_warn", lambda message: seen.append(message))
    adapter.log_warn("old signature")
    assert seen == ["old signature"]
    monkeypatch.setattr(bn, "log_error", lambda *args: 1 / 0)
    adapter.log_error("ignored")
    monkeypatch.delattr(bn, "log_info")
    adapter.log_info("nowhere to go")


def test_collect_enum_constants_polls_cancellation_often_when_slow(view, monkeypatch):
    # Regression: with a slow matcher, cancellation was polled only every 4096 instructions.
    main, _ = _flags_view(view)
    matcher = EnumMatcher(1, {"FLAG_A": 1, "FLAG_B": 2, "FLAG_C": 4})
    for index in range(5000):
        main.set_tokens(0x410000 + index * 4, _mov(9))
    monkeypatch.setattr(adapter, "ENUM_CANCEL_SECONDS", 0.0)
    calls = []

    def cancel_after_the_function_check():
        calls.append(1)
        return len(calls) >= 2

    stopped = adapter.collect_enum_constants(view, matcher, max_instructions=100_000, cancelled=cancel_after_the_function_check)
    assert stopped.cancelled and stopped.instructions == adapter.ENUM_CANCEL_POLL
    poll = adapter._CancelPoll(None)
    assert not poll.stop(4096)
