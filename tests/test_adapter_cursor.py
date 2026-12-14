"""bn_adapter: what the cursor stands for at a function start, field tokens, and the function-limited enum scan."""

from __future__ import annotations

import binaryninja as bn
import pytest

from xref_inspector import bn_adapter as adapter
from xref_inspector.core.enum_xref import EnumMatcher
from xref_inspector.core.export import Target

T = 0x404000


def _view_with_config(view):
    inner = bn.FakeStructureType([("x", 0, bn.int_type(2)), ("y", 2, bn.int_type(2))])
    view.define_type("Inner", inner)
    config = bn.FakeStructureType(
        [("magic", 0, bn.int_type(4)), ("inner", 4, bn.FakeNamedTypeReference("Inner", 4)), ("timeout", 8, bn.int_type(8))]
    )
    view.define_type("Config", config)
    main = view.add_function(0x401000, "main")
    return main


# ------------------------------------------------------------ function start


def test_function_start_keeps_what_the_first_instruction_references(view):
    view.define_data_var(T, 8, "data_404000")
    main = view.add_function(0x401000, "main")
    main.add_instruction(0x401000, text="mov eax, [rip+data_404000]")
    view.add_code_ref(T, main, 0x401000)
    resolution = adapter.resolve(view, 0x401000)
    assert resolution.target == resolution.function == Target(0x401000, 0x401001, "main")
    assert resolution.instruction is None
    assert resolution.referenced == (Target(T, T + 8, "data_404000"),)
    leaf = view.add_function(0x402000, "leaf")
    leaf.add_instruction(0x402000, text="ret")
    assert adapter.resolve(view, 0x402000).referenced == ()
    assert adapter.resolve(view, 0x402000).function == Target(0x402000, 0x402001, "leaf")
    assert adapter.resolve(view, 0x403000).function is None  # not code at all


# -------------------------------------------------------------- field tokens


def test_field_token_resolves_to_the_recorded_type_field(view):
    main = _view_with_config(view)
    view.add_type_field_ref("Config", 8, main, 0x401010, 8)
    found = adapter.cursor_type_fields(view, 0x401010, ["Config", "timeout"], 8, "timeout")
    assert found == [adapter.TypeField("Config", "timeout", 8, 8)]
    assert str(found[0].query) == "Config"
    assert found[0].target == Target(8, 16, "Config.timeout", "type-field")
    # without typeNames the member name still selects the recorded field
    assert adapter.cursor_type_fields(view, 0x401010, None, 8, "timeout") == [adapter.TypeField("Config", "timeout", 8, 8)]
    assert adapter.cursor_type_fields(view, 0x401010, [], 8, "magic") == []  # not what the instruction accesses


def test_nested_field_tokens(view):
    main = _view_with_config(view)
    view.add_type_field_ref("Config", 6, main, 0x401020, 2)
    view.add_type_field_ref("Inner", 2, main, 0x401020, 2)
    both = adapter.cursor_type_fields(view, 0x401020, ["y"], 2, "y")
    assert both == [adapter.TypeField("Config", "inner.y", 6, 2), adapter.TypeField("Inner", "y", 2, 2)]
    # the token's own path (outer type, then members) picks the matching record
    assert adapter.cursor_type_fields(view, 0x401020, ["Config", "inner", "y"], 2, "y") == [adapter.TypeField("Config", "inner.y", 6, 2)]


def test_field_token_without_records_uses_its_type_names(view):
    _view_with_config(view)
    assert adapter.cursor_type_fields(view, 0x900000, ["Config", "inner", "y"], 2, "y") == [adapter.TypeField("Config", "inner.y", 6, 2)]
    assert adapter.cursor_type_fields(view, 0x401030, [b"Config", b"timeout"], 8, "timeout") == [adapter.TypeField("Config", "timeout", 8, 8)]
    # a namespaced type: the longest prefix of the names that is a type
    view.define_type("ns::Opts", bn.FakeStructureType([("level", 0, bn.int_type(4))]))
    assert adapter.cursor_type_fields(view, 0x401030, ["ns", "Opts", "level"], 0, "level") == [adapter.TypeField("ns::Opts", "level", 0, 4)]
    assert adapter.cursor_type_fields(view, 0x401030, ["Config", "nope"], 0, "nope") == []
    assert adapter.cursor_type_fields(view, 0x401030, ["Unknown", "timeout"], 8, "timeout") == []
    assert adapter.cursor_type_fields(view, 0x401030, ["Config", 5], 8, "timeout") == []  # unusable names
    assert adapter.cursor_type_fields(view, 0x401030, "Config", 8, "timeout") == []  # a type name alone names no member
    assert adapter.cursor_type_fields(view, -1, ["Config", "timeout"], 8, None) == [adapter.TypeField("Config", "timeout", 8, 8)]


def test_struct_offset_tokens(view):
    main = _view_with_config(view)
    # p->.__offset(0xc).d: inside timeout
    found = adapter.cursor_type_fields(view, 0x900000, ["Config", ".__offset(0xc).d"], 0xC, ".__offset(0xc).d", offset_token=True, size=4)
    assert found == [adapter.TypeField("Config", "timeout+0x4", 0xC, 4)]
    # past every member: named by its offset; no usable size: one byte
    past = adapter.cursor_type_fields(view, 0x900000, ["Config", ".__offset(0x40)"], 0x40, "", offset_token=True)
    assert past == [adapter.TypeField("Config", "+0x40", 0x40, 1)]
    # through a member path
    inner = adapter.cursor_type_fields(view, 0x900000, ["Config", "inner", ".d"], 0, ".d", offset_token=True, size=2)
    assert inner == [adapter.TypeField("Config", "inner.x", 4, 2)]
    assert adapter.cursor_type_fields(view, 0x900000, ["Config", "nope", ".d"], 0, ".d", offset_token=True) == []
    assert adapter.cursor_type_fields(view, 0x900000, ["Config", ".d"], -4, ".d", offset_token=True) == []
    # recorded fields match an offset token by its offset
    view.add_type_field_ref("Config", 8, main, 0x401040, 8)
    assert adapter.cursor_type_fields(view, 0x401040, [], 8, ".q", offset_token=True, size=8) == [adapter.TypeField("Config", "timeout", 8, 8)]
    assert adapter.cursor_type_fields(view, 0x401040, [], 4, ".d", offset_token=True) == []
    assert adapter.cursor_type_fields(view, 0x401040, ["Config", ".q"], 8, ".q", offset_token=True, size=8) == [
        adapter.TypeField("Config", "timeout", 8, 8)
    ]


def test_field_tokens_survive_missing_and_broken_apis(view, monkeypatch):
    main = _view_with_config(view)
    view.add_type_field_ref("Config", 8, main, 0x401010, 8)
    view.add_type_field_ref("Gone", 8, main, 0x401010, 8)  # a record of a type that no longer exists
    assert adapter.cursor_type_fields(view, 0x401010, [], 8, "timeout") == [adapter.TypeField("Config", "timeout", 8, 8)]
    monkeypatch.setattr(view, "get_code_refs_for_type_fields_from", lambda addr: (_ for _ in ()).throw(RuntimeError("gone")))
    assert adapter.cursor_type_fields(view, 0x401010, ["Config", "timeout"], 8, "timeout") == [adapter.TypeField("Config", "timeout", 8, 8)]
    monkeypatch.setattr(view, "get_code_refs_for_type_fields_from", None)
    assert adapter.cursor_type_fields(view, 0x401010, [], 8, "timeout") == []
    monkeypatch.setattr(view, "get_code_refs_for_type_fields_from", lambda addr: [bn.TypeReferenceSource(None, 8), bn.TypeReferenceSource("Config", -1)])
    assert adapter.cursor_type_fields(view, 0x401010, [], 8, "timeout") == []
    view.define_type("Number", bn.int_type(4))
    assert adapter.cursor_type_fields(view, 0x900000, ["Number", "x"], 0, "x") == []  # not a structure
    monkeypatch.setattr(bn, "QualifiedName", lambda parts: (_ for _ in ()).throw(TypeError("old API")))  # the joined name is used
    assert adapter.cursor_type_fields(view, 0x900000, ["Config", "timeout"], 8, "timeout") == [adapter.TypeField("Config", "timeout", 8, 8)]


def test_type_field_collection_uses_the_type_field_target(view):
    main = _view_with_config(view)
    view.add_type_field_ref("Config", 8, main, 0x401030, 8)
    main.add_instruction(0x401030, text="mov rax, [rcx+8]")
    field = adapter.cursor_type_fields(view, 0x401030, ["Config", "timeout"], 8, "timeout")[0]
    collection = adapter.collect_type_field_xrefs(view, field.type_name, field.member, field.offset, field.width, type_key=field.type_key)
    assert collection.target == field.target and [result.addr for result in collection.results] == [0x401030]
    assert adapter.TypeField("Config", "", 0, 0).target == Target(0, 1, "Config", "type-field")


# ----------------------------------------------------- function-limited enum scan


def test_enum_scan_reads_only_the_chosen_functions(view):
    main = view.add_function(0x401000, "main")
    helper = view.add_function(0x402000, "helper")
    main.set_tokens(0x401000, [bn.token("IntegerToken", "1", 1, 1)])
    helper.set_tokens(0x402000, [bn.token("IntegerToken", "1", 1, 1)])
    matcher = EnumMatcher(1, {"A": 1, "B": 2}, width=4)
    everything = adapter.collect_enum_constants(view, matcher, max_instructions=100)
    assert {addr for addr, _, _ in everything.constants} == {0x401000, 0x402000} and everything.function_count == 2
    only = adapter.collect_enum_constants(view, matcher, max_instructions=100, functions=frozenset({0x402000}))
    assert [addr for addr, _, _ in only.constants] == [0x402000]
    assert only.function_count == 1 and only.instructions == 1 and only.errors == 0
    none = adapter.collect_enum_constants(view, matcher, max_instructions=100, functions=frozenset())
    assert none.constants == [] and none.function_count == 0


@pytest.mark.parametrize("names", [None, (), [None], ["", "x"]])
def test_name_parts_reject_unusable_names(names):
    assert adapter._name_parts(names) == []


def test_struct_offset_tokens_near_the_top_of_the_address_space(view):
    # Regression: a negative offset in two's complement built a TypeField whose target raised ValueError.
    main = _view_with_config(view)
    top = adapter.MAX_ADDRESS - 7  # 0xfffffffffffffff8
    found = adapter.cursor_type_fields(view, 0x900000, ["Config", ".__offset(-0x8)"], top, "", offset_token=True, size=16)
    assert found == []
    fits = adapter.cursor_type_fields(view, 0x900000, ["Config", ".__offset(-0x8)"], top, "", offset_token=True, size=8)
    assert [item.target.end for item in fits] == [adapter.MAX_ADDRESS + 1]
    view.add_type_field_ref("Config", top, main, 0x401050, 16)
    assert adapter.cursor_type_fields(view, 0x401050, [], top, ".o", offset_token=True, size=16) == []
    recorded = adapter.cursor_type_fields(view, 0x401050, [], top, ".q", offset_token=True, size=8)
    assert [item.target.end for item in recorded] == [adapter.MAX_ADDRESS + 1]
