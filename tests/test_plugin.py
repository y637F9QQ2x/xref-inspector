"""The plugin commands end to end against the fake API (prompts, reports, files, highlights)."""

from __future__ import annotations

import hashlib
import json
import os
import sys
import types

import binaryninja as bn
import pytest

from xref_inspector import plugin
from xref_inspector.bn_adapter import LEDGER_KEY, LEGACY_LEDGER_KEY
from xref_inspector.core.enum_export import loads_enum_csv, loads_enum_json
from xref_inspector.core.export import loads_csv, loads_csv_metadata, loads_json
from xref_inspector.core.ledger import HighlightEntry, HighlightLedger
from xref_inspector.core.models import ACCESS_KINDS, AccessKind

T = 0x404000
CJK = chr(0x65E5) + chr(0x672C)


def ptr(address, value=T):
    return bn.const_ptr(value, address=address)


@pytest.fixture
def program(view):
    """main writes, reads and calls through data_404000; helper takes its address; a vtable points to it."""
    view.define_data_var(T, 8, "data_404000")
    main = view.add_function(0x401000, "main")
    helper = view.add_function(0x402000, "helper")
    main.add_instruction(0x401010, mlil=bn.il("MLIL_STORE", ("dest", ptr(0x401010)), ("src", bn.const(1)), address=0x401010, text="[data_404000].d = 1", size=4))
    main.add_instruction(
        0x401020,
        mlil=bn.il("MLIL_SET_VAR", ("dest", bn.Variable("eax")), ("src", bn.il("MLIL_LOAD", ("src", ptr(0x401020)), size=4)), address=0x401020, text="eax = [data_404000].d"),
    )
    main.add_instruction(
        0x401030,
        mlil=bn.il("MLIL_CALL", ("output", []), ("dest", bn.il("MLIL_LOAD", ("src", ptr(0x401030, T + 4)), size=8)), ("params", []), address=0x401030, text="[data_404000+4].q()"),
    )
    helper.add_instruction(0x402010, mlil=bn.il("MLIL_SET_VAR", ("dest", bn.Variable("rcx")), ("src", ptr(0x402010)), address=0x402010, text="rcx = &data_404000"))
    for func, address, target in ((main, 0x401010, T), (main, 0x401020, T), (main, 0x401030, T + 4), (helper, 0x402010, T)):
        view.add_code_ref(target, func, address)
    view.define_data_var(0x405000, 8, "vtable")
    view.add_data_ref(T, 0x405000)
    return view


ROWS = {
    "write": "| [0x401010](binaryninja://?expr=0x401010) | main | WRITE | 0x0 | 4 |  | MLIL | `[data_404000].d = 1` |",
    "read": "| [0x401020](binaryninja://?expr=0x401020) | main | READ | 0x0 | 4 |  | MLIL | `eax = [data_404000].d` |",
    "call": "| [0x401030](binaryninja://?expr=0x401030) | main | READ | 0x4 | 8 |  | MLIL | `[data_404000+4].q()` |",
    "taken": "| [0x402010](binaryninja://?expr=0x402010) | helper | ADDR_TAKEN | 0x0 |  |  | MLIL | `rcx = &data_404000` |",
    "data": "| [0x405000](binaryninja://?expr=0x405000) | (no function) | ADDR_TAKEN |  |  |  | data | `pointer in data: vtable` |",
}


def _register_settings():
    plugin._register_settings()


def _last_report():
    assert bn.reports, "no report was shown"
    return bn.reports[-1]


def _rows(markdown):
    return [line for line in markdown.splitlines() if line.startswith("| [0x")]


def _form(kinds=None, functions="", offsets="", text="", unresolved=False, output=0):
    chosen = set(ACCESS_KINDS if kinds is None else kinds)
    return [kind in chosen for kind in ACCESS_KINDS] + [functions, offsets, text, unresolved, output]


def _ref(key):
    return plugin._setting_ref(key).replace("_", "\\_").replace(">", "\\>")


def _started_texts():
    """The initial text of every background task started so far."""
    return [task.progress_history[0] for task in bn.BackgroundTaskThread.started]


def _running_texts():
    """The initial text of every background task that is running right now."""
    return [task.progress_history[0] for task in bn.BackgroundTaskThread.started if not task.finished]


# --------------------------------------------------------------------- options


def test_options_without_registered_settings_are_the_defaults():
    assert plugin.read_options() == plugin.Options()


def test_registered_settings_are_valid_and_give_the_defaults():
    _register_settings()
    assert set(bn.Settings.schema) == {key for key, _ in plugin.SETTINGS}
    assert bn.Settings.groups == {"xref_inspector": "Xref Inspector"}
    assert plugin.read_options() == plugin.Options()
    _register_settings()  # registering again changes nothing
    assert len(bn.Settings.schema) == len(plugin.SETTINGS)


def test_user_settings_are_read():
    _register_settings()
    settings = bn.Settings()
    assert settings.set_string_list(plugin.KEY_KINDS, ["WRITE", "CALL"])
    assert settings.set_string(plugin.KEY_SORT, "access")
    assert settings.set_bool(plugin.KEY_INCLUDE_DATA, False)
    assert settings.set_integer(plugin.KEY_MAX_REFS, 50)
    assert settings.set_string(plugin.KEY_FLAGS, "never")
    assert settings.set_integer(plugin.KEY_MAX_INSTRUCTIONS, 5000)
    assert plugin.read_options() == plugin.Options(frozenset({AccessKind.WRITE, AccessKind.CALL}), "access", False, 50, False, 5000)
    settings.set_string(plugin.KEY_FLAGS, "always")
    assert plugin.read_options().flags is True
    for key in (plugin.KEY_DATA_FLOW, plugin.KEY_ENUM_IL, plugin.KEY_ENUM_DATA, plugin.KEY_ENUM_COMPOSITES):
        assert settings.set_bool(key, False)
    options = plugin.read_options()
    assert (options.data_flow, options.enum_il, options.enum_data, options.enum_composites) == (False, False, False, False)


def test_old_deref_setting_values_are_still_understood():
    _register_settings()
    bn.Settings.values[plugin.KEY_KINDS] = ["READ", "DEREF"]  # the pre-release name of UNKNOWN
    assert plugin.read_options().kinds == frozenset({AccessKind.READ, AccessKind.UNKNOWN})
    assert not bn.find_logs("warn")


def test_invalid_setting_values_fall_back(monkeypatch):
    _register_settings()
    bn.Settings.values[plugin.KEY_KINDS] = ["READ", "bogus"]
    bn.Settings.values[plugin.KEY_SORT] = "size"
    bn.Settings.values[plugin.KEY_MAX_REFS] = 0
    bn.Settings.values[plugin.KEY_MAX_INSTRUCTIONS] = 10**12
    bn.Settings.values[plugin.KEY_FLAGS] = "sometimes"
    options = plugin.read_options()
    assert options == plugin.Options(frozenset({AccessKind.READ}), "address", True, plugin.DEFAULT_MAX_REFS, None, plugin.MAX_MAX_INSTRUCTIONS)
    assert bn.find_logs("warn", "bogus") and bn.find_logs("warn", "sort order")
    monkeypatch.setattr(bn, "Settings", lambda: (_ for _ in ()).throw(RuntimeError("no settings")))
    assert plugin.read_options() == plugin.Options()


def test_settings_schema_matches_the_code():
    schema = dict(plugin.SETTINGS)
    assert schema[plugin.KEY_KINDS]["enum"] == [kind.value for kind in ACCESS_KINDS] == ["READ", "WRITE", "ADDR_TAKEN", "CALL", "UNKNOWN"]
    assert schema[plugin.KEY_SORT]["enum"] == ["address", "function", "access", "text"]
    assert schema[plugin.KEY_FLAGS]["enum"] == list(plugin.FLAG_MODES)
    assert schema[plugin.KEY_MAX_REFS]["maxValue"] == plugin.MAX_MAX_REFS
    for _, properties in plugin.SETTINGS:
        assert properties["title"] and properties["description"]
        json.dumps(properties)
    assert plugin._setting_ref(plugin.KEY_MAX_REFS) == "Settings > Xref Inspector > Maximum References (xref_inspector.maxReferences)"
    assert plugin._setting_ref("other.key") == "Settings > Xref Inspector > other.key (other.key)"


# ------------------------------------------------------------- show references


def test_show_references_report(program):
    plugin.show_references(program, T + 2)
    report = _last_report()
    assert report["view"] is program and report["title"] == "Xref Inspector: data_404000"
    markdown = report["contents"]
    assert "# References to data\\_404000" in markdown
    assert "Target: [0x404000](binaryninja://?expr=0x404000) (8 bytes)" in markdown
    assert _rows(markdown) == [ROWS["write"], ROWS["read"], ROWS["call"], ROWS["taken"], ROWS["data"]]
    assert "| **All** | 5 | 5 |" in markdown
    assert "5 referencing sites: 4 instructions and 1 pointer in data." in markdown
    assert "UNKNOWN: the use could not be classified." in markdown
    assert "| main | 2 | 1 | 0 | 0 | 0 | 3 |" in markdown  # accesses per function
    assert report["plaintext"].startswith("References to data_404000 at 0x404000 (8 bytes)")
    assert len(bn.BackgroundTaskThread.started) == 1 and bn.BackgroundTaskThread.started[0].finished


def test_show_references_uses_the_settings(program):
    _register_settings()
    settings = bn.Settings()
    settings.set_string_list(plugin.KEY_KINDS, ["READ", "ADDR_TAKEN"])
    settings.set_string(plugin.KEY_SORT, "function")
    settings.set_bool(plugin.KEY_INCLUDE_DATA, False)
    settings.set_integer(plugin.KEY_MAX_REFS, 3)
    plugin.show_references(program, T)
    markdown = _last_report()["contents"]
    # the first three sites (refs to 0x404000 come before refs to 0x404004) are examined; helper sorts before main
    assert [row.split("|")[1].strip()[1:9] for row in _rows(markdown)] == ["0x402010", "0x401020"]
    assert "Access kinds shown: READ, ADDR\\_TAKEN" in markdown
    assert f"The search stopped after 3 reference sites ({_ref(plugin.KEY_MAX_REFS)})." in markdown
    assert f"Data references are not included ({_ref(plugin.KEY_INCLUDE_DATA)})." in markdown


def test_show_references_headless_logs_the_text_report(program):
    bn.set_ui_enabled(False)
    plugin.show_references(program, T)
    assert not bn.reports
    assert bn.find_logs("info", "References to data_404000 at 0x404000 (8 bytes)")


def test_show_references_falls_back_to_the_global_report(program, monkeypatch):
    monkeypatch.setattr(program, "show_markdown_report", None)
    plugin.show_references(program, T)
    assert _last_report()["view"] is None


def test_unresolved_and_cancelled_searches_are_noted(program):
    main = program.get_function_at(0x401000)
    main.add_instruction(0x401040, text="mov eax, [ebx+0x404000]")
    program.add_code_ref(T, main, 0x401040)
    bn.BackgroundTaskThread.cancel_immediately = True
    plugin.show_references(program, T)
    assert "The search was cancelled; the results are incomplete." in _last_report()["contents"]
    bn.BackgroundTaskThread.cancel_immediately = False
    plugin.show_references(program, T)
    markdown = _last_report()["contents"]
    assert "UNKNOWN rows include 1 code reference whose IL had nothing that matched the target; they show the disassembly." in markdown
    assert "| UNKNOWN |  |  |  | disassembly | `mov eax, [ebx+0x404000]` |" in markdown
    _register_settings()
    bn.Settings().set_bool(plugin.KEY_DATA_FLOW, False)
    plugin.show_references(program, T)
    assert f"Turning on {_ref(plugin.KEY_DATA_FLOW)} may resolve them." in _last_report()["contents"]


def test_data_flow_resolution_is_noted(program):
    # ARM64: adrp x8, page; add x8, x8, #off; ldr w0, [x8] - the load site only sees x8
    main = program.get_function_at(0x401000)
    x8 = bn.il("MLIL_VAR", ("src", bn.Variable("x8")), address=0x401050, value=T)
    load = bn.il("MLIL_SET_VAR", ("dest", bn.Variable("w0")), ("src", bn.il("MLIL_LOAD", ("src", x8), address=0x401050, size=4)), address=0x401050, text="w0 = [x8].d")
    main.add_instruction(0x401050, mlil=load)
    program.add_code_ref(T, main, 0x401050)
    plugin.show_references(program, T)
    markdown = _last_report()["contents"]
    assert "| [0x401050](binaryninja://?expr=0x401050) | main | READ | 0x0 | 4 |  | MLIL data flow | `w0 = [x8].d` |" in markdown
    assert "1 reference was resolved through data flow" in markdown


# ----------------------------------------------------------- target choice


def test_cursor_on_an_instruction_shows_what_it_references(program):
    plugin.show_references(program, 0x401020)  # the load of data_404000 in main
    report = _last_report()
    assert report["title"] == "Xref Inspector: data_404000"
    assert "showing the references to data\\_404000, which it references." in report["contents"]


def test_cursor_on_an_instruction_with_several_targets_asks(program):
    main = program.get_function_at(0x401000)
    program.define_data_var(0x404100, 4, "other")
    main.add_instruction(0x401060, mlil=bn.il("MLIL_STORE", ("dest", ptr(0x401060)), ("src", ptr(0x401060, 0x404100)), address=0x401060))
    program.add_code_ref(T, main, 0x401060)
    program.add_code_ref(0x404100, main, 0x401060)
    bn.queue_answers("get_choice_input", 1)
    plugin.show_references(program, 0x401060)
    prompt, _, labels = bn.interaction_calls[-1][1]
    assert "references other items" in prompt
    assert labels == [
        "References to data_404000 (0x404000, 8 bytes)",
        "References to other (0x404100, 4 bytes)",
        "References to this instruction (0x401060)",
    ]
    assert _last_report()["title"] == "Xref Inspector: other"
    bn.queue_answers("get_choice_input", 2)
    plugin.show_references(program, 0x401060)
    markdown = _last_report()["contents"]
    assert "No references found." in markdown and "The target is the instruction at 0x401060 in main" in markdown
    bn.queue_answers("get_choice_input", None)
    count = len(bn.reports)
    plugin.show_references(program, 0x401060)
    assert len(bn.reports) == count  # cancelled
    bn.set_ui_enabled(False)
    plugin.show_references(program, 0x401060)
    assert bn.find_logs("info", "The instruction also references data_404000, other.")


def test_cursor_on_an_instruction_without_references_explains_the_empty_result(program):
    main = program.get_function_at(0x401000)
    main.add_instruction(0x401070, text="nop")
    plugin.show_references(program, 0x401070)
    markdown = _last_report()["contents"]
    assert "No references found." in markdown
    assert "nothing references it. To list the references to a variable or function, put the cursor on it" in markdown
    plugin.highlight_references(program, 0x401070)
    assert bn.message_boxes[-1]["text"].startswith("No references to 0x401070 were found; nothing was highlighted.")


def test_operand_token_under_the_cursor_is_preferred(program, monkeypatch):
    main = program.get_function_at(0x401000)
    program.define_data_var(0x404100, 4, "other")
    main.add_instruction(0x401060, mlil=bn.il("MLIL_STORE", ("dest", ptr(0x401060)), ("src", ptr(0x401060, 0x404100)), address=0x401060))
    program.add_code_ref(T, main, 0x401060)
    program.add_code_ref(0x404100, main, 0x401060)
    monkeypatch.setattr(plugin, "_cursor_address", lambda bv, here: 0x404100)
    plugin.show_references(program, 0x401060)
    assert _last_report()["title"] == "Xref Inspector: other"
    assert not [call for call in bn.interaction_calls if call[0] == "get_choice_input"]


class _Token:
    def __init__(self, kind, value):
        self.type = bn.InstructionTextTokenType[kind]
        self.value = value


class _State:
    def __init__(self, token, addr=None):
        self.valid = True
        self.addrValid = addr is not None
        self.addr = addr
        self.token = token


def _fake_ui(monkeypatch, state):
    module = types.ModuleType("binaryninjaui")

    class Handler:
        def actionContext(self):
            return types.SimpleNamespace(token=state)

    class Context:
        def contentActionHandler(self):
            return Handler()

    module.UIContext = types.SimpleNamespace(activeContext=lambda: Context())
    monkeypatch.setitem(sys.modules, "binaryninjaui", module)


def test_cursor_address_reads_the_ui_token(program, monkeypatch):
    _fake_ui(monkeypatch, _State(_Token("DataSymbolToken", T)))
    assert plugin._cursor_address(program, 0x401020) == T
    _fake_ui(monkeypatch, _State(_Token("TextToken", 0), addr=T + 4))
    assert plugin._cursor_address(program, 0x401020) == T + 4
    _fake_ui(monkeypatch, _State(_Token("RegisterToken", 7)))
    assert plugin._cursor_address(program, 0x401020) is None
    _fake_ui(monkeypatch, _State(_Token("DataSymbolToken", 0x401020)))
    assert plugin._cursor_address(program, 0x401020) is None  # the token is the address itself
    _fake_ui(monkeypatch, _State(_Token("DataSymbolToken", 0x900000)))
    assert plugin._cursor_address(program, 0x401020) is None  # not in the view
    invalid = _State(_Token("DataSymbolToken", T))
    invalid.valid = False
    _fake_ui(monkeypatch, invalid)
    assert plugin._cursor_address(program, 0x401020) is None
    bn.set_ui_enabled(False)
    assert plugin._cursor_address(program, 0x401020) is None
    bn.set_ui_enabled(True)
    monkeypatch.setitem(sys.modules, "binaryninjaui", None)  # not importable
    assert plugin._cursor_address(program, 0x401020) is None


def _struct_program(view):
    inner = bn.FakeStructureType([("x", 0, bn.int_type(2)), ("y", 2, bn.int_type(2))])
    config = bn.FakeStructureType([("magic", 0, bn.int_type(4)), ("inner", 4, inner), ("items", 8, bn.FakeArrayType(bn.int_type(4), 4)), ("timeout", 0x18, bn.int_type(8))])
    view.define_type("Config", config)
    view.define_data_var(T, 0x20, "config", type=bn.FakeNamedTypeReference("Config", 0x20))
    main = view.add_function(0x401000, "main")
    rows = [(0x401010, T + 0x18, 8, "MLIL_STORE"), (0x401020, T + 6, 2, "MLIL_LOAD"), (0x401030, T + 0x10, 4, "MLIL_STORE")]
    for address, value, size, op in rows:
        if op == "MLIL_STORE":
            root = bn.il("MLIL_STORE", ("dest", ptr(address, value)), ("src", bn.const(1)), address=address, size=size, text=f"[{value:#x}] = 1")
        else:
            root = bn.il("MLIL_SET_VAR", ("dest", bn.Variable("eax")), ("src", bn.il("MLIL_LOAD", ("src", ptr(address, value)), size=size)), address=address, text=f"eax = [{value:#x}]")
        main.add_instruction(address, mlil=root)
        view.add_code_ref(value, main, address)
    return view


def test_fields_of_a_structure_are_named_and_summarized(view):
    _struct_program(view)
    plugin.show_references(view, T)
    markdown = _last_report()["contents"]
    assert "| [0x401010](binaryninja://?expr=0x401010) | main | WRITE | 0x18 | 8 | timeout | MLIL |" in markdown
    assert "| [0x401020](binaryninja://?expr=0x401020) | main | READ | 0x6 | 2 | inner.y | MLIL |" in markdown
    assert "| [0x401030](binaryninja://?expr=0x401030) | main | WRITE | 0x10 | 4 | items\\[2\\] | MLIL |" in markdown
    assert "## Accesses per field" in markdown
    assert "| inner.y | 1 | 0 | 0 | 0 | 0 | 1 |" in markdown


def test_cursor_inside_a_structure_asks_whole_or_field(view):
    _struct_program(view)
    bn.queue_answers("get_choice_input", 1)
    plugin.show_references(view, T + 0x18)
    prompt, _, labels = bn.interaction_calls[-1][1]
    assert labels == ["The whole variable config (0x404000, 32 bytes)", "Only the field config.timeout (0x404018, 8 bytes)"]
    report = _last_report()
    assert report["title"] == "Xref Inspector: config.timeout"
    assert len(_rows(report["contents"])) == 1
    bn.queue_answers("get_choice_input", 0)
    plugin.show_references(view, T + 0x18)
    assert len(_rows(_last_report()["contents"])) == 3
    bn.queue_answers("get_choice_input", None)
    count = len(bn.reports)
    plugin.show_references(view, T + 0x18)
    assert len(bn.reports) == count
    bn.set_ui_enabled(False)
    plugin.show_references(view, T + 0x18)  # headless: the whole variable, no prompt
    assert bn.find_logs("info", "References to config at 0x404000 (32 bytes)")


def test_offset_and_field_filters(view):
    _struct_program(view)
    bn.queue_answers("get_form_input", _form(offsets="inner, 0x10-0x13"))
    plugin.show_references_filtered(view, T)
    markdown = _last_report()["contents"]
    assert [row.split("|")[6].strip() for row in _rows(markdown)] == ["inner.y", "items\\[2\\]"]
    assert "Offsets and fields: 0x10-0x13, inner" in markdown
    bn.queue_answers("get_form_input", _form(offsets="0x10-0x4"))
    plugin.show_references_filtered(view, T)
    assert bn.message_boxes[-1]["text"].startswith("Invalid offset list: the range")


def test_show_references_to_a_selection(program):
    plugin.show_references_range(program, T + 4, 4)
    report = _last_report()
    assert report["title"] == "Xref Inspector: 0x404004-0x404007"
    assert _rows(report["contents"]) == [
        "| [0x401030](binaryninja://?expr=0x401030) | main | READ | 0x0 | 8 |  | MLIL | `[data_404000+4].q()` |"
    ]


def test_large_variables_are_reported(view, monkeypatch):
    from xref_inspector import bn_adapter

    monkeypatch.setattr(bn_adapter, "MAX_TARGET_LENGTH", 16)
    view.define_data_var(T, 64, "big")
    plugin.show_references(view, T + 8)
    markdown = _last_report()["contents"]
    assert "big is 64 bytes, more than the" in markdown and "only the byte at 0x404008 is inspected" in markdown


# ------------------------------------------------------------------- filtering


def test_filtered_show_asks_for_kinds_and_functions(program):
    bn.queue_answers("get_form_input", _form(kinds={AccessKind.WRITE}))
    plugin.show_references_filtered(program, T)
    fields = bn.interaction_calls[0][1][0]
    assert [field.prompt for field in fields if isinstance(field, bn.CheckboxField)][:5] == [
        "READ (read)",
        "WRITE (write)",
        "ADDR_TAKEN (address taken)",
        "CALL (call)",
        "UNKNOWN (not classified)",
    ]
    assert _rows(_last_report()["contents"]) == [ROWS["write"]]


def test_filtered_show_allows_several_kinds(program):
    bn.queue_answers("get_form_input", _form(kinds={AccessKind.WRITE, AccessKind.READ}))
    plugin.show_references_filtered(program, T)
    markdown = _last_report()["contents"]
    assert _rows(markdown) == [ROWS["write"], ROWS["read"], ROWS["call"]]
    assert "Access kinds shown: READ, WRITE" in markdown


def test_filtered_show_by_function(program):
    bn.queue_answers("get_form_input", _form(functions="helper, nothing_here"))
    plugin.show_references_filtered(program, T)
    markdown = _last_report()["contents"]
    assert _rows(markdown) == [ROWS["taken"]]
    assert "Functions: helper, nothing\\_here" in markdown
    assert "Nothing matched: nothing\\_here" in markdown


def test_filtered_show_by_address(program):
    bn.queue_answers("get_form_input", _form(functions="0x401020"))
    plugin.show_references_filtered(program, T)
    markdown = _last_report()["contents"]
    assert "Functions: 0x401020" in markdown
    assert len(_rows(markdown)) == 3


def test_filtered_show_by_text_and_unresolved(program):
    main = program.get_function_at(0x401000)
    main.add_instruction(0x401040, text="mov eax, [ebx+0x404000]")
    program.add_code_ref(T, main, 0x401040)
    bn.queue_answers("get_form_input", _form(text="EAX"))
    plugin.show_references_filtered(program, T)
    markdown = _last_report()["contents"]
    assert len(_rows(markdown)) == 2 and "Expression contains: EAX" in markdown
    bn.queue_answers("get_form_input", _form(unresolved=True))
    plugin.show_references_filtered(program, T)
    markdown = _last_report()["contents"]
    assert [row.split("|")[3].strip() for row in _rows(markdown)] == ["UNKNOWN"]
    assert "Only references the IL could not resolve" in markdown


@pytest.mark.parametrize(
    "answer, expected_message",
    [
        (None, None),
        (_form(functions="f("), "Invalid function list: unbalanced '(' in the function list"),
        (_form(functions="nothing, 0x999999"), "No function matches 0x999999, nothing"),
        (_form(offsets="0xZZ"), "Invalid offset list: invalid offset '0xZZ'"),
    ],
)
def test_filtered_show_cancellation_and_errors(program, answer, expected_message):
    bn.queue_answers("get_form_input", answer)
    plugin.show_references_filtered(program, T)
    assert not bn.reports
    if expected_message:
        assert bn.message_boxes[-1]["text"] == expected_message
        assert bn.message_boxes[-1]["icon"] == bn.MessageBoxIcon.ErrorIcon
    else:
        assert not bn.message_boxes


def test_filtered_export_writes_only_the_matching_rows(program, tmp_path):
    path = tmp_path / "filtered.json"
    bn.queue_answers("get_form_input", _form(kinds={AccessKind.READ}, output=2))
    bn.queue_answers("get_save_filename_input", str(path))
    plugin.show_references_filtered(program, T)
    document = loads_json(path.read_bytes())
    assert [result.access for result in document.results] == [AccessKind.READ, AccessKind.READ]
    assert document.search.filter == ("Access kinds shown: READ",)
    assert document.search.count_map[AccessKind.WRITE] == 1  # found counts are all rows
    assert "Only the rows matching the filter were written (5 rows found)." in bn.message_boxes[-1]["text"]
    started, messages = len(bn.BackgroundTaskThread.started), len(bn.message_boxes)
    bn.queue_answers("get_form_input", _form(output=2))
    bn.queue_answers("get_save_filename_input", None)
    plugin.show_references_filtered(program, T)  # no file chosen: nothing is searched or written
    assert _started_texts()[started:] == ["Xref Inspector: filter for data_404000"]  # only the dialog task
    assert len(bn.message_boxes) == messages and os.listdir(tmp_path) == ["filtered.json"]


def test_function_list_of_the_filter_is_resolved_in_a_background_task(program, monkeypatch):
    calls = []
    original = plugin.adapter.resolve_function_filter

    def recording(bv, spec, *rest):
        calls.append(_running_texts())
        return original(bv, spec, *rest)

    monkeypatch.setattr(plugin.adapter, "resolve_function_filter", recording)
    bn.queue_answers("get_form_input", _form(functions="helper"))
    plugin.show_references_filtered(program, T)
    assert calls == [["Xref Inspector: filter for data_404000"]]  # off the UI thread, before the search
    assert _rows(_last_report()["contents"]) == [ROWS["taken"]]
    assert _started_texts() == ["Xref Inspector: filter for data_404000", "Xref Inspector: references to data_404000"]


def test_filtered_highlight(program):
    bn.queue_answers("get_form_input", _form(kinds={AccessKind.WRITE}, output=1))
    plugin.show_references_filtered(program, T)
    assert bn.message_boxes[-1]["text"].startswith("Highlighted 1 instruction referencing data_404000: READ (green) 0, WRITE (red) 1")


# ------------------------------------------------------------------ highlights


def test_highlight_and_clear(program):
    main = program.get_function_at(0x401000)
    helper = program.get_function_at(0x402000)
    main.set_user_instr_highlight(0x401020, bn.HighlightStandardColor.OrangeHighlightColor)
    plugin.highlight_references(program, T)
    assert bn.message_boxes[-1]["text"] == (
        "Highlighted 3 instructions referencing data_404000: READ (green) 1, WRITE (red) 1, ADDR_TAKEN (yellow) 1, "
        "CALL (blue) 0, UNKNOWN (magenta) 0. 1 pointer in data is not highlighted (not code). "
        "Left 1 instruction with an existing highlight unchanged."
    )
    assert int(main.get_instr_highlight(0x401010).color) == bn.HighlightStandardColor.RedHighlightColor
    assert int(main.get_instr_highlight(0x401030).color) == bn.HighlightStandardColor.GreenHighlightColor
    assert int(helper.get_instr_highlight(0x402010).color) == bn.HighlightStandardColor.YellowHighlightColor
    assert main.highlight_archs[-1] is main.arch  # the instruction's architecture is passed
    ledger = HighlightLedger.from_json(program.metadata_store[LEDGER_KEY])
    assert [(entry.addr, entry.arch) for entry in ledger.entries] == [(0x401010, "x86_64"), (0x401030, "x86_64"), (0x402010, "x86_64")]
    plugin.highlight_references(program, T)  # again: our own highlights are refreshed, not "foreign"
    assert bn.message_boxes[-1]["text"].startswith("Highlighted 3 instructions")
    helper.set_user_instr_highlight(0x402010, bn.HighlightStandardColor.BlueHighlightColor)
    plugin.clear_all_highlights(program)
    assert bn.message_boxes[-1]["text"] == "Cleared 2 highlights. 1 highlight you changed since was left as it is and is no longer tracked."
    assert int(main.get_instr_highlight(0x401010).color) == 0
    assert int(main.get_instr_highlight(0x401020).color) == bn.HighlightStandardColor.OrangeHighlightColor
    assert int(helper.get_instr_highlight(0x402010).color) == bn.HighlightStandardColor.BlueHighlightColor
    assert LEDGER_KEY not in program.metadata_store
    plugin.clear_all_highlights(program)
    assert bn.message_boxes[-1]["text"] == "There are no Xref Inspector highlights to clear."


def test_clear_highlights_here_only_touches_the_target(program):
    main = program.get_function_at(0x401000)
    program.define_data_var(0x404100, 4, "other")
    main.add_instruction(0x401060, mlil=bn.il("MLIL_STORE", ("dest", ptr(0x401060, 0x404100)), ("src", bn.const(1)), address=0x401060))
    program.add_code_ref(0x404100, main, 0x401060)
    plugin.highlight_references(program, T)
    plugin.highlight_references(program, 0x404100)
    assert len(HighlightLedger.from_json(program.metadata_store[LEDGER_KEY])) == 5
    plugin.clear_highlights_here(program, 0x404100)
    assert bn.message_boxes[-1]["text"] == "Cleared 1 highlight of references to other. 4 other highlights stay recorded."
    assert int(main.get_instr_highlight(0x401060).color) == 0
    assert int(main.get_instr_highlight(0x401010).color) == bn.HighlightStandardColor.RedHighlightColor
    plugin.clear_highlights_here(program, 0x404100)
    assert bn.message_boxes[-1]["text"] == "None of the 4 recorded highlights belongs to the references to other."
    bn.BackgroundTaskThread.cancel_immediately = True
    plugin.clear_highlights_here(program, T)
    assert bn.message_boxes[-1]["text"] == "The search was cancelled; no highlight was cleared."
    bn.BackgroundTaskThread.cancel_immediately = False
    plugin.clear_highlights_here(program, T)
    assert bn.message_boxes[-1]["text"] == "Cleared 4 highlights of references to data_404000."
    plugin.clear_highlights_here(program, T)
    assert bn.message_boxes[-1]["text"] == "There are no Xref Inspector highlights to clear."


def test_highlight_respects_the_kind_setting(program):
    _register_settings()
    bn.Settings().set_string_list(plugin.KEY_KINDS, ["WRITE"])
    plugin.highlight_references(program, T)
    assert bn.message_boxes[-1]["text"] == (
        "Highlighted 1 instruction referencing data_404000: READ (green) 0, WRITE (red) 1, ADDR_TAKEN (yellow) 0, "
        "CALL (blue) 0, UNKNOWN (magenta) 0. 4 rows did not match the access kinds or filter."
    )


def test_damaged_highlight_record_is_reported(program):
    program.metadata_store[LEDGER_KEY] = "{not json"
    plugin.clear_all_highlights(program)
    assert bn.find_logs("warn", "damaged")
    assert bn.message_boxes[-1]["text"] == "There are no Xref Inspector highlights to clear."
    plugin.highlight_references(program, T)
    assert bn.find_logs("warn", "damaged")
    assert HighlightLedger.from_json(program.metadata_store[LEDGER_KEY])


def test_clear_reports_missing_and_failed_entries(program, monkeypatch):
    plugin.highlight_references(program, T)
    ledger = HighlightLedger.from_json(program.metadata_store[LEDGER_KEY])
    program.metadata_store[LEDGER_KEY] = ledger.merged([HighlightEntry(0x409000, 0x409010, "RedHighlightColor")]).to_json()
    main = program.get_function_at(0x401000)
    monkeypatch.setattr(main, "set_user_instr_highlight", lambda *args: (_ for _ in ()).throw(RuntimeError("locked")))
    plugin.clear_all_highlights(program)
    assert bn.message_boxes[-1]["text"] == (
        "Cleared 1 highlight. Skipped 1 highlight in functions that no longer exist. "
        "Could not clear 3 highlights; they stay recorded."
    )
    assert len(HighlightLedger.from_json(program.metadata_store[LEDGER_KEY])) == 3


def test_version_1_highlight_records_are_still_cleared(program):
    record = '{"format":"xref-inspector-highlights","version":1,"entries":[["0x401000","0x401010","RedHighlightColor"]]}'
    main = program.get_function_at(0x401000)
    main.set_user_instr_highlight(0x401010, bn.HighlightStandardColor.RedHighlightColor)
    program.metadata_store[LEDGER_KEY] = record
    plugin.clear_all_highlights(program)
    assert bn.message_boxes[-1]["text"] == "Cleared 1 highlight."
    assert int(main.get_instr_highlight(0x401010).color) == 0


def test_newer_highlight_record_is_left_unchanged(program):
    record = '{"format":"xref-inspector-highlights","version":3,"entries":[["0x401000","0x401010","RedHighlightColor","x86_64","new"]]}'
    program.metadata_store[LEDGER_KEY] = record
    main = program.get_function_at(0x401000)
    commands = (
        lambda: plugin.highlight_references(program, T),
        lambda: plugin.clear_all_highlights(program),
        lambda: plugin.clear_highlights_here(program, T),
    )
    for command in commands:
        bn.message_boxes.clear()
        command()
        assert program.metadata_store[LEDGER_KEY] == record  # neither replaced nor removed
        assert bn.message_boxes[-1]["text"] == plugin.NEWER_LEDGER_MESSAGE
        assert bn.message_boxes[-1]["icon"] == bn.MessageBoxIcon.ErrorIcon
    assert not [change for change in program.file.changes if change[1].startswith("metadata")]
    assert int(main.get_instr_highlight(0x401010).color) == 0  # nothing was highlighted
    assert not bn.find_logs("warn", "damaged")


def test_highlight_record_of_an_earlier_version_is_carried_over(program):
    # Earlier versions stored the record under "xref_inspector.highlights"; it is read, merged and moved.
    assert LEDGER_KEY == "xref_inspector.state" and LEGACY_LEDGER_KEY == "xref_inspector.highlights"
    main = program.get_function_at(0x401000)
    main.set_user_instr_highlight(0x401010, bn.HighlightStandardColor.RedHighlightColor)
    program.metadata_store[LEGACY_LEDGER_KEY] = (
        '{"format":"xref-inspector-highlights","version":2,"entries":[["0x401000","0x401010","RedHighlightColor","x86_64"]]}'
    )
    plugin.clear_all_highlights(program)
    assert bn.message_boxes[-1]["text"] == "Cleared 1 highlight."
    assert int(main.get_instr_highlight(0x401010).color) == 0
    assert LEGACY_LEDGER_KEY not in program.metadata_store and LEDGER_KEY not in program.metadata_store


def test_highlights_recorded_before_an_upgrade_stay_clearable(program):
    main = program.get_function_at(0x401000)
    main.set_user_instr_highlight(0x401070, bn.HighlightStandardColor.BlueHighlightColor)
    program.metadata_store[LEGACY_LEDGER_KEY] = (
        '{"format":"xref-inspector-highlights","version":1,"entries":[["0x401000","0x401070","BlueHighlightColor"]]}'
    )
    plugin.highlight_references(program, T)
    assert LEGACY_LEDGER_KEY not in program.metadata_store  # moved to the new key after the new record was stored
    ledger = HighlightLedger.from_json(program.metadata_store[LEDGER_KEY])
    assert [entry.addr for entry in ledger.entries] == [0x401010, 0x401020, 0x401030, 0x401070, 0x402010]
    plugin.clear_all_highlights(program)
    assert bn.message_boxes[-1]["text"] == "Cleared 5 highlights."
    assert int(main.get_instr_highlight(0x401070).color) == 0
    assert LEDGER_KEY not in program.metadata_store


def test_newer_record_under_the_earlier_key_is_left_unchanged(program):
    record = '{"format":"xref-inspector-highlights","version":3,"entries":[]}'
    program.metadata_store[LEGACY_LEDGER_KEY] = record
    plugin.highlight_references(program, T)
    assert bn.message_boxes[-1]["text"] == plugin.NEWER_LEDGER_MESSAGE
    assert program.metadata_store[LEGACY_LEDGER_KEY] == record and LEDGER_KEY not in program.metadata_store


# ----------------------------------------------------------------------- export


@pytest.mark.parametrize("choice, reader, extension", [(0, loads_json, ".json"), (1, loads_csv, ".csv")])
def test_export(program, tmp_path, choice, reader, extension):
    path = tmp_path / f"out{extension}"
    bn.queue_answers("get_choice_input", choice)
    bn.queue_answers("get_save_filename_input", str(path))
    plugin.export_references(program, T)
    assert bn.interaction_calls[-1][1][2] == f"xrefs_data_404000_404000{extension}"
    document = reader(path.read_bytes())
    assert [(result.addr, result.access, result.il_level) for result in document.results] == [
        (0x401010, AccessKind.WRITE, "MLIL"),
        (0x401020, AccessKind.READ, "MLIL"),
        (0x401030, AccessKind.READ, "MLIL"),
        (0x402010, AccessKind.ADDR_TAKEN, "MLIL"),
        (0x405000, AccessKind.ADDR_TAKEN, "data"),
    ]
    assert document.name_map == {0x401000: "main", 0x402000: "helper"}
    if extension == ".json":
        assert document.target.start == T and document.target.end == T + 8 and document.target.name == "data_404000"
        search, binary = document.search, document.binary
        assert bn.message_boxes[-1]["text"] == f"Exported 5 references to {path}."
    else:
        metadata = loads_csv_metadata((tmp_path / "out.csv.meta.json").read_bytes())
        assert metadata.rows == 5 and metadata.target.name == "data_404000"
        search, binary = metadata.search, metadata.binary
        assert bn.message_boxes[-1]["text"] == f"Exported 5 references to {path}. The search details are in {path}.meta.json."
    assert search.complete and search.code_sites == 4 and search.data_sites == 1 and search.max_references == plugin.DEFAULT_MAX_REFS
    assert binary.file == "sample.bin" and binary.arch == "x86_64" and binary.sha256 == ""  # the file is not on disk
    assert not [name for name in os.listdir(tmp_path) if name.endswith(".tmp")]


def test_export_ignores_the_kind_setting_follows_the_sort_order_and_adds_the_extension(program, tmp_path):
    _register_settings()
    bn.Settings().set_string_list(plugin.KEY_KINDS, ["WRITE"])
    bn.Settings().set_string(plugin.KEY_SORT, "access")
    bn.queue_answers("get_choice_input", 1)
    bn.queue_answers("get_save_filename_input", str(tmp_path / "noext"))
    plugin.export_references(program, T)
    results = loads_csv((tmp_path / "noext.csv").read_bytes()).results
    assert [(result.access, result.addr) for result in results] == [
        (AccessKind.READ, 0x401020),
        (AccessKind.READ, 0x401030),
        (AccessKind.WRITE, 0x401010),
        (AccessKind.ADDR_TAKEN, 0x402010),
        (AccessKind.ADDR_TAKEN, 0x405000),
    ]


def test_export_fixes_a_mismatched_extension(program, tmp_path):
    bn.queue_answers("get_choice_input", 1)  # CSV
    bn.queue_answers("get_save_filename_input", str(tmp_path / "out.json"))
    plugin.export_references(program, T)
    assert loads_csv((tmp_path / "out.json.csv").read_bytes()).results
    assert not (tmp_path / "out.json").exists()
    (tmp_path / "taken.json.csv").write_text("keep")
    bn.queue_answers("get_choice_input", 1)
    bn.queue_answers("get_save_filename_input", str(tmp_path / "taken.json"))
    bn.queue_answers("show_message_box", bn.MessageBoxButtonResult.NoButton)
    plugin.export_references(program, T)
    assert (tmp_path / "taken.json.csv").read_text() == "keep"
    bn.queue_answers("get_choice_input", 1)
    bn.queue_answers("get_save_filename_input", str(tmp_path / "taken.json"))
    bn.queue_answers("show_message_box", bn.MessageBoxButtonResult.YesButton)
    plugin.export_references(program, T)
    assert loads_csv((tmp_path / "taken.json.csv").read_bytes()).results
    assert plugin._with_extension("notes.txt", ".csv") == "notes.txt"


def test_csv_export_asks_before_replacing_a_lone_sidecar(program, tmp_path):
    path = tmp_path / "x.csv"
    sidecar = tmp_path / "x.csv.meta.json"
    sidecar.write_text("sentinel")
    bn.queue_answers("get_choice_input", 1)  # CSV
    bn.queue_answers("get_save_filename_input", str(path))
    bn.queue_answers("show_message_box", bn.MessageBoxButtonResult.NoButton)
    plugin.export_references(program, T)
    assert bn.message_boxes[-1]["text"] == f"{path}.meta.json already exists. Replace it?"
    assert sidecar.read_text() == "sentinel" and not path.exists()
    assert not bn.BackgroundTaskThread.started
    bn.queue_answers("get_choice_input", 1)
    bn.queue_answers("get_save_filename_input", str(path))
    bn.queue_answers("show_message_box", bn.MessageBoxButtonResult.YesButton)
    plugin.export_references(program, T)
    assert len(loads_csv(path.read_bytes()).results) == 5
    assert loads_csv_metadata(sidecar.read_bytes()).rows == 5
    # a CSV the save dialog already asked about: its sidecar is replaced with it, without a second question
    questions = len(bn.message_boxes)
    bn.queue_answers("get_choice_input", 1)
    bn.queue_answers("get_save_filename_input", str(path))
    plugin.export_references(program, T)
    assert len(bn.message_boxes) == questions + 1 and bn.message_boxes[-1]["text"].startswith("Exported 5 references")


def test_cancelled_export_asks_before_writing(program, tmp_path):
    path = tmp_path / "partial.json"
    bn.BackgroundTaskThread.cancel_immediately = True
    bn.queue_answers("get_choice_input", 0)
    bn.queue_answers("get_save_filename_input", str(path))
    plugin.export_references(program, T)  # the fake answers No by default
    assert not path.exists()
    assert bn.message_boxes[-1]["text"] == "The search was cancelled; nothing was written."
    bn.queue_answers("get_choice_input", 0)
    bn.queue_answers("get_save_filename_input", str(path))
    bn.queue_answers("show_message_box", bn.MessageBoxButtonResult.YesButton)
    plugin.export_references(program, T)
    document = loads_json(path.read_bytes())
    assert document.search.cancelled and not document.search.complete
    assert "The file is marked incomplete." in bn.message_boxes[-1]["text"]


def test_truncated_export_is_marked_incomplete(program, tmp_path):
    _register_settings()
    bn.Settings().set_integer(plugin.KEY_MAX_REFS, 1)
    path = tmp_path / "cut.json"
    bn.queue_answers("get_choice_input", 0)
    bn.queue_answers("get_save_filename_input", str(path))
    plugin.export_references(program, T)
    document = loads_json(path.read_bytes())
    assert document.search.truncated and not document.search.complete and len(document.results) == 1
    assert "The file is marked incomplete." in bn.message_boxes[-1]["text"]


def test_export_to_a_selection(program, tmp_path):
    path = tmp_path / "range.json"
    bn.queue_answers("get_choice_input", 0)
    bn.queue_answers("get_save_filename_input", str(path))
    plugin.export_references_range(program, T, 4)
    assert bn.interaction_calls[-1][1][2] == "xrefs_data_404000_0x404000-0x404003_404000.json"
    document = loads_json(path.read_bytes())
    assert document.target.start == T and document.target.length == 4
    assert {result.addr for result in document.results} == {0x401010, 0x401020, 0x402010, 0x405000}
    bn.queue_answers("get_choice_input", None)
    plugin.export_references_range(program, T, 4)
    bn.queue_answers("get_choice_input", 0)
    bn.queue_answers("get_save_filename_input", None)
    plugin.export_references_range(program, T, 4)
    assert len(bn.BackgroundTaskThread.started) == 1


@pytest.mark.parametrize("answers", [(None, None), (5, None), (0, None), (0, "")])
def test_export_cancellation(program, tmp_path, answers):
    choice, path = answers
    bn.queue_answers("get_choice_input", choice)
    if path is not None:
        bn.queue_answers("get_save_filename_input", path)
    plugin.export_references(program, T)
    assert not bn.BackgroundTaskThread.started and not bn.message_boxes


def test_export_failure_is_reported(program, tmp_path):
    bn.queue_answers("get_choice_input", 0)
    bn.queue_answers("get_save_filename_input", str(tmp_path / "missing" / "out.json"))  # no such directory
    plugin.export_references(program, T)
    assert bn.message_boxes[-1]["icon"] == bn.MessageBoxIcon.ErrorIcon
    assert bn.message_boxes[-1]["text"].startswith("Xref Inspector failed:")
    assert bn.find_logs("error", "Traceback")


def test_atomic_write_leaves_nothing_behind_on_failure(tmp_path, monkeypatch):
    target = tmp_path / "out.json"
    target.write_text("old")
    monkeypatch.setattr(plugin.os, "replace", lambda *args: (_ for _ in ()).throw(OSError("disk full")))
    with pytest.raises(OSError):
        plugin._write_atomic(str(target), "new")
    assert target.read_text() == "old"
    assert os.listdir(tmp_path) == ["out.json"]


def test_only_our_own_temporary_file_is_ever_deleted(tmp_path):
    # The deletion allowlist refuses every path that is not a temporary file of _write_atomic in that directory.
    (tmp_path / "sub").mkdir()
    kept = [
        tmp_path / "out.json",
        tmp_path / "out.tmp",
        tmp_path / ".xref_inspector_out.json",
        tmp_path / "sub" / ".xref_inspector_abc.tmp",
    ]
    for path in kept:
        path.write_text("user data")
    for path in kept:
        plugin._discard_own_temporary(str(path), str(tmp_path))
    assert [path.read_text() for path in kept] == ["user data"] * len(kept)
    own = tmp_path / ".xref_inspector_abc.tmp"
    own.write_text("partial")
    plugin._discard_own_temporary(str(own), str(tmp_path))
    assert not own.exists()
    plugin._discard_own_temporary(str(own), str(tmp_path))  # already gone: nothing happens


def test_a_temporary_file_that_cannot_be_removed_is_logged(tmp_path, monkeypatch):
    own = tmp_path / ".xref_inspector_abc.tmp"
    own.write_text("partial")
    monkeypatch.setattr(plugin.pathlib.Path, "unlink", lambda self, missing_ok=False: (_ for _ in ()).throw(PermissionError("locked")))
    plugin._discard_own_temporary(str(own), str(tmp_path))
    assert own.exists() and bn.find_logs("warn", "could not remove the temporary file")


def test_export_file_names_are_safe():
    assert plugin._file_stem(plugin.Target(0x10, 0x11, "a/b:c*d")) == "xrefs_a_b_c_d_10"
    assert plugin._file_stem(plugin.Target(0x10, 0x11, "")) == "xrefs_10"
    assert plugin._file_stem(plugin.Target(0x18, 0x1C, "Config.timeout", "type-field")) == "xrefs_Config.timeout"
    assert plugin._file_stem(plugin.Target(0x18, 0x1C, CJK, "type-field")) == "xrefs_field"


# ----------------------------------------------------------------- type fields


@pytest.fixture
def typed_program(view):
    view.define_type("Config", bn.FakeStructureType([("magic", 0, bn.int_type(4)), ("timeout", 8, bn.int_type(8))]))
    main = view.add_function(0x401000, "main")
    write = bn.il(
        "HLIL_ASSIGN",
        ("dest", bn.il("HLIL_DEREF_FIELD", ("src", bn.var("arg1", level="HLIL")), ("offset", 8), ("member_index", 1), size=8, address=0x401010)),
        ("src", bn.const(5, level="HLIL")),
        address=0x401010,
        text="arg1->timeout = 5",
    )
    main.add_instruction(0x401010, hlil=write)
    read = bn.il(
        "HLIL_VAR_INIT",
        ("dest", bn.Variable("t")),
        ("src", bn.il("HLIL_DEREF_FIELD", ("src", bn.var("arg1", level="HLIL")), ("offset", 8), ("member_index", 1), size=8, address=0x401020)),
        address=0x401020,
        text="int64_t t = arg1->timeout",
    )
    main.add_instruction(0x401020, hlil=read)
    main.add_instruction(0x401030, text="mov rax, [rcx+8]")
    for address in (0x401010, 0x401020, 0x401030):
        view.add_type_field_ref("Config", 8, main, address, 8)
    return view


def test_type_field_references(typed_program):
    bn.queue_answers("get_choice_input", 0, 1, 0)  # Config, timeout, report
    plugin.show_type_field_references(typed_program)
    assert bn.interaction_calls[1][1][2] == ["magic (+0x0, 4 bytes)", "timeout (+0x8, 8 bytes)"]
    report = _last_report()
    assert report["title"] == "Xref Inspector: Config.timeout"
    markdown = report["contents"]
    assert "Target: type field Config.timeout at offset 0x8 (8 bytes)" in markdown
    assert _rows(markdown) == [
        "| [0x401010](binaryninja://?expr=0x401010) | main | WRITE | 0x0 | 8 | timeout | HLIL | `arg1->timeout = 5` |",
        "| [0x401020](binaryninja://?expr=0x401020) | main | READ | 0x0 | 8 | timeout | HLIL | `int64_t t = arg1->timeout` |",
        "| [0x401030](binaryninja://?expr=0x401030) | main | UNKNOWN | 0x0 | 8 | timeout | disassembly | `mov rax, [rcx+8]` |",
    ]
    assert "Data references are not included" not in markdown


def test_type_field_references_can_be_highlighted_and_exported(typed_program, tmp_path):
    bn.queue_answers("get_choice_input", 0, 1, 1)
    plugin.show_type_field_references(typed_program)
    assert bn.message_boxes[-1]["text"].startswith("Highlighted 3 instructions referencing Config.timeout: READ (green) 1, WRITE (red) 1")
    path = tmp_path / "field.json"
    bn.queue_answers("get_choice_input", 0, 1, 2)
    bn.queue_answers("get_save_filename_input", str(path))
    plugin.show_type_field_references(typed_program)
    assert bn.interaction_calls[-1][1][2] == "xrefs_Config.timeout.json"
    document = loads_json(path.read_bytes())
    assert document.target.kind == "type-field" and document.target.start == 8 and len(document.results) == 3
    bn.queue_answers("get_choice_input", 0, 1, 2)
    bn.queue_answers("get_save_filename_input", None)
    plugin.show_type_field_references(typed_program)


def test_type_field_without_references_explains(typed_program):
    bn.queue_answers("get_choice_input", 0, 0, 0)  # magic: no references
    plugin.show_type_field_references(typed_program)
    assert "Binary Ninja records no code references to Config.magic." in _last_report()["contents"]


def test_type_field_messages_and_cancellation(view, typed_program):
    plugin.show_type_field_references(bn.FakeBinaryView(bytes(16)))
    assert bn.message_boxes[-1]["text"] == "This view defines no structure types."
    typed_program.define_type("Empty", bn.FakeStructureType([], 4))
    bn.queue_answers("get_choice_input", 1)
    plugin.show_type_field_references(typed_program)
    assert bn.message_boxes[-1]["text"] == "Empty has no members."
    for answers in ((None,), (0, None), (0, 0, None)):
        bn.queue_answers("get_choice_input", *answers)
        plugin.show_type_field_references(typed_program)
    assert not bn.reports
    # only the listing tasks that asked the questions ran: nothing was searched
    assert _started_texts() == [plugin.STRUCT_LISTING_TEXT] * 5
    assert all(task.progress_history == [plugin.STRUCT_LISTING_TEXT] for task in bn.BackgroundTaskThread.started)


def test_structure_types_are_listed_in_a_background_task(typed_program, monkeypatch):
    calls = []
    original = plugin.adapter.list_structures

    def recording(bv, *args, **kwargs):
        calls.append(_running_texts())
        return original(bv, *args, **kwargs)

    monkeypatch.setattr(plugin.adapter, "list_structures", recording)
    bn.queue_answers("get_choice_input", 0, 1, 0)  # Config, timeout, report
    plugin.show_type_field_references(typed_program)
    assert calls == [[plugin.STRUCT_LISTING_TEXT]]  # off the UI thread
    assert _last_report()["title"] == "Xref Inspector: Config.timeout"
    assert _started_texts() == [plugin.STRUCT_LISTING_TEXT, "Xref Inspector: references to Config.timeout"]


def test_type_and_enum_pickers_find_names_beyond_10000(view):
    for index in range(10_001):
        view.define_type(f"s{index:05d}", bn.FakeStructureType([(f"m{index}", 0, bn.int_type(4))]))
    bn.queue_answers("get_text_line_input", "s10000")  # more than MAX_CHOICES names: typed
    bn.queue_answers("get_choice_input", None)  # the member question is the last one
    plugin.show_type_field_references(view)
    prompt, _, labels = [call for call in bn.interaction_calls if call[0] == "get_choice_input"][-1][1]
    assert (prompt, labels) == ("Member", ["m10000 (+0x0, 4 bytes)"])
    enums = bn.FakeBinaryView(bytes(16))
    for index in range(10_001):
        enums.define_enum(f"e{index:05d}", [(f"V{index}", 1)], width=4)
    bn.queue_answers("get_text_line_input", "e10000")
    bn.queue_answers("get_choice_input", None)
    plugin.find_enum_member_uses(enums)
    prompt, _, labels = [call for call in bn.interaction_calls if call[0] == "get_choice_input"][-1][1]
    assert (prompt, labels) == ("Member", ["All members", "V10000 = 0x1"])
    assert not [box for box in bn.message_boxes if box["text"].startswith("Nothing is called")]
    assert not bn.reports


# ------------------------------------------------------------------------ enums


@pytest.fixture
def enum_program(view):
    flags_id = view.define_enum("Flags", [("FLAG_A", 1), ("FLAG_B", 2), ("FLAG_C", 4)], width=4)
    view.define_enum("Color", [("RED", None), ("GREEN", None)], width=4)
    view.define_enum("Empty", [], width=4)
    main = view.add_function(0x401000, "main")
    for index, value in enumerate([3, 1, 2, 7, 8]):
        main.set_tokens(0x401000 + index * 5, [bn.token("InstructionToken", "mov"), bn.token("IntegerToken", hex(value), value, 1)])
    main.set_int_display_type(0x401000, 3, 1, bn.IntegerDisplayType.EnumerationDisplayType, enum_display_typeid=flags_id)
    return view


def test_find_enum_member_uses(enum_program):
    bn.queue_answers("get_choice_input", 2, 1)  # Flags, FLAG_A
    plugin.find_enum_member_uses(enum_program)
    assert bn.interaction_calls[0][1][2] == ["Color", "Empty", "Flags"]
    assert bn.interaction_calls[1][1][2] == ["All members", "FLAG_A = 0x1", "FLAG_B = 0x2", "FLAG_C = 0x4"]
    report = _last_report()
    assert report["title"] == "Xref Inspector: FLAG_A"
    markdown = report["contents"]
    assert "# Uses of FLAG\\_A (0x1) in Flags" in markdown
    assert "Scanned 5 instructions in 1 function, 0 MLIL instructions and 0 data variables." in markdown
    assert "| [0x401000](binaryninja://?expr=0x401000) | main | 0x3 | value | shown as this enum | `FLAG_A\\|FLAG_B` |" in markdown
    assert "| [0x401005](binaryninja://?expr=0x401005) | main | 0x1 | value | no display type | `FLAG_A` |" in markdown
    assert "| [0x40100f](binaryninja://?expr=0x40100f) | main | 0x7 | value | no display type | `FLAG_A\\|FLAG_B\\|FLAG_C` |" in markdown
    assert "3 uses." in markdown


def test_find_all_members(enum_program):
    bn.queue_answers("get_choice_input", 2, 0)
    plugin.find_enum_member_uses(enum_program)
    report = _last_report()
    assert report["title"] == "Xref Inspector: Flags"
    markdown = report["contents"]
    assert "# Uses of the members of Flags" in markdown
    assert "4 uses." in markdown  # 3, 1, 2 and 7; 8 is not a member value
    assert "All members: constants equal to a member" in markdown


def test_find_enum_member_uses_reads_il_and_data(enum_program):
    main = enum_program.get_function_at(0x401000)
    clear = bn.il("MLIL_SET_VAR", ("dest", bn.Variable("eax")), ("src", bn.il("MLIL_AND", ("left", bn.var("eax")), ("right", bn.const(0xFFFFFFFE, address=0x401100)))), address=0x401100)
    main.mlil.append(clear)
    flags = bn.FakeNamedTypeReference("Flags", 4)
    enum_program.define_type("Settings", bn.FakeStructureType([("mode", 0, flags), ("count", 4, bn.int_type(4))]))
    enum_program._data[0x5000:0x5004] = (5).to_bytes(4, "little")
    enum_program.define_data_var(0x405000, 8, "settings", type=bn.FakeNamedTypeReference("Settings", 8))
    bn.queue_answers("get_choice_input", 2, 1)
    plugin.find_enum_member_uses(enum_program)
    markdown = _last_report()["contents"]
    assert "Scanned 5 instructions in 1 function, 1 MLIL instruction and 1 data variable." in markdown
    assert "| [0x401100](binaryninja://?expr=0x401100) | main | 0xfffffffe | cleared by AND | no display type | `~(FLAG_A)` |" in markdown
    assert "| [0x405000](binaryninja://?expr=0x405000) | (data) | 0x5 | value | no display type | `FLAG_A\\|FLAG_C` |" in markdown
    _register_settings()
    bn.Settings().set_bool(plugin.KEY_ENUM_IL, False)
    bn.Settings().set_bool(plugin.KEY_ENUM_DATA, False)
    bn.queue_answers("get_choice_input", 2, 1)
    plugin.find_enum_member_uses(enum_program)
    markdown = _last_report()["contents"]
    assert "Scanned 5 instructions in 1 function." in markdown and f"IL was not read ({_ref(plugin.KEY_ENUM_IL)})." in markdown
    assert "0x401100" not in markdown and "0x405000" not in markdown


def test_composite_members_follow_the_setting(view):
    view.define_enum("Prot", [("PROT_READ", 1), ("PROT_WRITE", 2), ("PROT_EXEC", 4), ("PROT_SEM", 8), ("PROT_RW", 3)], width=4)
    main = view.add_function(0x401000, "main")
    main.set_tokens(0x401000, [bn.token("IntegerToken", "3", 3, 1)])
    bn.queue_answers("get_choice_input", 0, 1)
    plugin.find_enum_member_uses(view)
    assert "| 0x3 | through another member | no display type | `PROT_RW (= PROT_READ\\|PROT_WRITE)` |" in _last_report()["contents"]
    _register_settings()
    bn.Settings().set_bool(plugin.KEY_ENUM_COMPOSITES, False)
    bn.queue_answers("get_choice_input", 0, 1)
    plugin.find_enum_member_uses(view)
    assert "No uses found." in _last_report()["contents"]


def test_enum_post_scan_reuses_the_search_matcher(enum_program, monkeypatch):
    from xref_inspector.core.enum_xref import EnumMatcher

    covered = []
    original = EnumMatcher._cover

    def counting(self, constant, start, exclude=None):
        covered.append(constant)
        return original(self, constant, start, exclude)

    monkeypatch.setattr(EnumMatcher, "_cover", counting)
    bn.queue_answers("get_choice_input", 2, 1)  # Flags, FLAG_A
    plugin.find_enum_member_uses(enum_program)
    assert "3 uses." in _last_report()["contents"]
    assert sorted(covered) == [3, 7]  # one decomposition per distinct constant, not one per phase


def test_find_enum_member_uses_without_flag_decomposition(enum_program):
    _register_settings()
    bn.Settings().set_string(plugin.KEY_FLAGS, "never")
    bn.queue_answers("get_choice_input", 2, 1)
    plugin.find_enum_member_uses(enum_program)
    markdown = _last_report()["contents"]
    assert "Flag decomposition: off" in markdown and "1 use." in markdown


def test_find_enum_member_uses_limits_are_noted(enum_program):
    _register_settings()
    bn.Settings().set_integer(plugin.KEY_MAX_INSTRUCTIONS, 1000)
    main = enum_program.get_function_at(0x401000)
    for index in range(1200):
        main.set_tokens(0x402000 + index * 4, [bn.token("IntegerToken", "1", 1, 1)])
    bn.queue_answers("get_choice_input", 2, 1)
    plugin.find_enum_member_uses(enum_program)
    assert f"The search stopped after 1000 instructions ({_ref(plugin.KEY_MAX_INSTRUCTIONS)})." in _last_report()["contents"]


def test_find_enum_member_uses_reports_unreadable_functions_and_result_limits(enum_program, monkeypatch):
    import functools

    class Broken(bn.FakeFunction):
        @property
        def instructions(self):
            raise RuntimeError("no disassembly")

    enum_program._functions.append(Broken(enum_program, 0x403000, "broken"))
    monkeypatch.setattr(plugin, "scan_enum_constants", functools.partial(plugin.scan_enum_constants, max_results=1))
    bn.queue_answers("get_choice_input", 2, 1)
    plugin.find_enum_member_uses(enum_program)
    markdown = _last_report()["contents"]
    assert "1 function, instruction or variable could not be read." in markdown
    assert "The list stops at 1 match; there may be more." in markdown and "1 use." in markdown


def test_reference_read_errors_and_highlight_problems_are_reported(program, monkeypatch):
    program.fail_code_refs_after = 2
    plugin.show_references(program, T)
    assert "1 reference could not be read." in _last_report()["contents"]
    program.fail_code_refs_after = None
    monkeypatch.setattr(plugin.adapter, "MAX_LEDGER_ENTRIES", 1)
    helper = program.get_function_at(0x402000)
    monkeypatch.setattr(helper, "set_user_instr_highlight", lambda *args: (_ for _ in ()).throw(RuntimeError("locked")))
    plugin.highlight_references(program, T)
    assert bn.message_boxes[-1]["text"] == (
        "Highlighted 1 instruction referencing data_404000: READ (green) 0, WRITE (red) 1, ADDR_TAKEN (yellow) 0, "
        "CALL (blue) 0, UNKNOWN (magenta) 0. 1 pointer in data is not highlighted (not code). 3 not highlighted: "
        "the highlight record is full. Run Xref Inspector > Clear All Highlights (or Clear Highlights Here) to free it."
    )
    monkeypatch.setattr(plugin.adapter, "MAX_LEDGER_ENTRIES", 100)
    program.metadata_store.clear()  # the record is lost: the earlier highlight now looks foreign
    plugin.highlight_references(program, T)
    assert bn.message_boxes[-1]["text"].endswith(
        "Left 1 instruction with an existing highlight unchanged. 1 could not be highlighted."
    )


def test_find_enum_member_uses_messages_and_cancellation(view, enum_program):
    plugin.find_enum_member_uses(bn.FakeBinaryView(bytes(16)))
    assert bn.message_boxes[-1]["text"] == "This view defines no enumeration types."
    bn.queue_answers("get_choice_input", 1)  # Empty
    plugin.find_enum_member_uses(enum_program)
    assert bn.message_boxes[-1]["text"] == "Empty has no members."
    bn.queue_answers("get_choice_input", None)
    plugin.find_enum_member_uses(enum_program)
    bn.queue_answers("get_choice_input", 2, None)
    plugin.find_enum_member_uses(enum_program)
    assert not bn.reports
    # only the listing tasks that asked the questions ran: no search started
    assert [task.progress_history for task in bn.BackgroundTaskThread.started] == [[plugin.ENUM_LISTING_TEXT]] * 4


def test_find_enum_member_uses_with_typed_names(enum_program, monkeypatch):
    monkeypatch.setattr(plugin, "MAX_CHOICES", 1)
    bn.queue_answers("get_text_line_input", " Flags ", "FLAG_B")
    plugin.find_enum_member_uses(enum_program)
    assert "# Uses of FLAG\\_B (0x2) in Flags" in _last_report()["contents"]
    bn.queue_answers("get_text_line_input", "Nope")
    plugin.find_enum_member_uses(enum_program)
    assert bn.message_boxes[-1]["text"] == "Nothing is called 'Nope'."
    bn.queue_answers("get_text_line_input", None)
    plugin.find_enum_member_uses(enum_program)


def test_typed_names_match_case_insensitively_and_by_part(monkeypatch):
    monkeypatch.setattr(plugin, "MAX_CHOICES", 2)
    names = ["Alpha", "alphabet", "Beta", "Gamma", "BETAMAX"]
    bn.queue_answers("get_text_line_input", "gamma")
    assert plugin._pick_by_name("Name", names) == 3
    bn.queue_answers("get_text_line_input", "bet")
    assert plugin._pick_by_name("Name", names) is None  # alphabet, Beta and BETAMAX: more than MAX_CHOICES
    assert bn.message_boxes[-1]["text"] == "3 names contain 'bet'; type more of the name."
    bn.queue_answers("get_text_line_input", "max")
    assert plugin._pick_by_name("Name", names) == 4
    bn.queue_answers("get_text_line_input", "ALPHA")
    assert plugin._pick_by_name("Name", names) == 0  # case-insensitive exact match wins over "alphabet"
    bn.queue_answers("get_text_line_input", "a")
    assert plugin._pick_by_name("Name", names) is None
    assert bn.message_boxes[-1]["text"] == "5 names contain 'a'; type more of the name."


def test_typed_names_with_several_matches_offer_a_choice(monkeypatch):
    monkeypatch.setattr(plugin, "MAX_CHOICES", 3)
    names = ["one_x", "two_x", "three", "four", "x_five"]
    bn.queue_answers("get_text_line_input", "_x")
    bn.queue_answers("get_choice_input", 1)
    assert plugin._pick_by_name("Name", names) == 1
    assert bn.interaction_calls[-1][1][2] == ["one_x", "two_x"]
    bn.queue_answers("get_text_line_input", "_x")
    bn.queue_answers("get_choice_input", None)
    assert plugin._pick_by_name("Name", names) is None


@pytest.mark.parametrize("choice, reader", [(0, loads_enum_json), (1, loads_enum_csv)])
def test_export_enum_member_uses(enum_program, tmp_path, choice, reader):
    path = tmp_path / ("uses.json" if choice == 0 else "uses.csv")
    bn.queue_answers("get_choice_input", 2, 1, choice)
    bn.queue_answers("get_save_filename_input", str(path))
    plugin.export_enum_member_uses(enum_program)
    assert bn.interaction_calls[-1][1][2] == ("enum_FLAG_A.json" if choice == 0 else "enum_FLAG_A.csv")
    document = reader(path.read_bytes())
    assert [(match.addr, match.label) for match in document.matches] == [
        (0x401000, "FLAG_A|FLAG_B"),
        (0x401005, "FLAG_A"),
        (0x40100F, "FLAG_A|FLAG_B|FLAG_C"),
    ]
    assert dict(document.names) == {0x401000: "main"}
    if choice == 0:
        assert document.enum_name == "Flags" and document.member == "FLAG_A" and document.value == 1 and document.complete
    assert bn.message_boxes[-1]["text"].startswith(f"Exported 3 uses of FLAG_A to {path}.")



def test_enum_search_notes_dropped_members_token_caps_and_the_work_budget(enum_program, tmp_path, monkeypatch):
    import dataclasses

    class BrokenValue:
        name = "BROKEN"

        @property
        def value(self):
            raise RuntimeError("bad value")

    members = [bn.EnumerationMember("A", 1), BrokenValue(), bn.EnumerationMember("B", 2)]
    enum_program.define_type("Odd", bn.FakeEnumerationType(members, 4))
    main = enum_program.get_function_at(0x401000)
    flood = [bn.token("TextToken", " ") for _ in range(plugin.adapter.MAX_TOKENS)] + [bn.token("IntegerToken", "0x1", 1, 1)]
    main.set_tokens(0x401100, flood)
    original = plugin.scan_enum_constants
    monkeypatch.setattr(plugin, "scan_enum_constants", lambda *args, **kwargs: dataclasses.replace(original(*args, **kwargs), exhausted=True))
    path = tmp_path / "odd.json"
    bn.queue_answers("get_choice_input", 3, 1, 0)  # Odd (after Color, Empty, Flags), A, JSON
    bn.queue_answers("get_save_filename_input", str(path))
    plugin.export_enum_member_uses(enum_program)
    document = loads_enum_json(path.read_bytes())
    assert not document.complete
    assert "At least 1 member of Odd not searched (could not be read or used)." in document.notes
    assert any(note.startswith("At least 1 instruction had more text tokens than are read") for note in document.notes)
    assert "The flag decomposition budget was used up; constants that are ORs of members may be missing." in document.notes
    assert "The file is marked incomplete." in bn.message_boxes[-1]["text"]
    assert bn.find_logs("warn", "flag decomposition budget")


def test_export_enum_member_uses_cancellation(enum_program, tmp_path):
    for answers in ((None,), (2, None), (2, 1, None)):
        bn.queue_answers("get_choice_input", *answers)
        plugin.export_enum_member_uses(enum_program)
    bn.queue_answers("get_choice_input", 2, 1, 0)
    bn.queue_answers("get_save_filename_input", None)
    plugin.export_enum_member_uses(enum_program)
    # only the listing tasks that asked the questions ran: nothing was searched or written
    assert [task.progress_history for task in bn.BackgroundTaskThread.started] == [[plugin.ENUM_LISTING_TEXT]] * 4
    assert not bn.message_boxes and not bn.reports and not list(tmp_path.iterdir())
    path = tmp_path / "partial.json"
    bn.BackgroundTaskThread.cancel_immediately = True
    bn.queue_answers("get_choice_input", 2, 1, 0)
    bn.queue_answers("get_save_filename_input", str(path))
    plugin.export_enum_member_uses(enum_program)
    assert not path.exists() and bn.message_boxes[-1]["text"] == "The search was cancelled; nothing was written."
    bn.queue_answers("get_choice_input", 2, 1, 0)
    bn.queue_answers("get_save_filename_input", str(path))
    bn.queue_answers("show_message_box", bn.MessageBoxButtonResult.YesButton)
    plugin.export_enum_member_uses(enum_program)
    assert not loads_enum_json(path.read_bytes()).complete
    assert "The file is marked incomplete." in bn.message_boxes[-1]["text"]
    (tmp_path / "x.json.csv").write_text("keep")
    bn.BackgroundTaskThread.cancel_immediately = False
    bn.queue_answers("get_choice_input", 2, 1, 1)
    bn.queue_answers("get_save_filename_input", str(tmp_path / "x.json"))
    plugin.export_enum_member_uses(enum_program)  # the replace prompt is answered No
    assert (tmp_path / "x.json.csv").read_text() == "keep"


# --------------------------------------------------------------- guards and UI


def test_guarded_actions_report_exceptions():
    def explode(*args):
        raise RuntimeError("kaboom")

    wrapped = plugin._guarded(explode)
    assert wrapped.__wrapped__ is explode
    wrapped(None, 1)
    assert bn.message_boxes[-1]["text"] == "Xref Inspector failed: kaboom. See the log for details."
    assert bn.find_logs("error", "kaboom")
    check = plugin._guarded_check(explode)
    assert check(None) is False


def test_validity_checks(program, monkeypatch):
    assert plugin._valid_view(program) and not plugin._valid_view(None)
    assert plugin._valid_address(program, T)
    assert not plugin._valid_address(program, 0x900000)
    assert not plugin._valid_address(None, T)
    assert not plugin._valid_address(program, -1)
    assert not plugin._valid_address(program, True)
    assert plugin._valid_range(program, T, 16)
    assert not plugin._valid_range(program, T, 0)
    assert not plugin._valid_range(program, T, True)
    assert not plugin._valid_range(program, T, (1 << 32) + 1)
    assert not plugin._valid_range(program, 0x900000, 4)
    monkeypatch.setattr(program, "is_valid_offset", lambda addr: (_ for _ in ()).throw(RuntimeError("closed")))
    assert plugin._guarded_check(plugin._valid_address)(program, T) is False


def test_background_task_failures_are_reported(program, monkeypatch):
    monkeypatch.setattr(plugin.adapter, "collect_xrefs", lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("analysis gone")))
    plugin.show_references(program, T)
    assert bn.message_boxes[-1]["text"] == "Xref Inspector failed: analysis gone. See the log for details."


def test_headless_messages_only_log(program):
    bn.set_ui_enabled(False)
    plugin.clear_all_highlights(program)
    assert not bn.message_boxes and bn.find_logs("info", "no Xref Inspector highlights")
    assert plugin._confirm("Write it?") is True  # nobody to ask


def test_ui_work_goes_through_the_main_thread(program):
    plugin.show_references(program, T)
    assert bn.main_thread_calls


def test_choice_labels_are_latin1_safe(enum_program):
    enum_program.define_enum(CJK, [(chr(0x540D), 1)], width=4)
    bn.queue_answers("get_choice_input", 3, 1)
    plugin.find_enum_member_uses(enum_program)
    assert bn.interaction_calls[0][1][2][3] == "??"
    assert bn.interaction_calls[1][1][2] == ["All members", "? = 0x1"]
    assert f"# Uses of {chr(0x540D)} (0x1) in {CJK}" in _last_report()["contents"]


def test_text_answers_may_be_bytes_or_str():
    assert plugin._as_text(None) is None
    assert plugin._as_text(b"caf\xc3\xa9\xff") == "caf" + chr(0xE9) + chr(0xFFFD)
    assert plugin._as_text("x") == "x"
    assert plugin._as_text(5) == "5"


# ------------------------------------------- operand and field tokens under the cursor


class _FieldToken:
    def __init__(self, text, value, type_names=None, kind="FieldNameToken", size=0):
        self.type = bn.InstructionTextTokenType[kind]
        self.text = text
        self.value = value
        self.size = size
        if type_names is not None:
            self.typeNames = type_names


def test_operand_in_the_first_instruction_of_a_function_is_used(program, monkeypatch):
    main = program.get_function_at(0x401000)
    main.add_instruction(0x401000, text="mov eax, [rip+data_404000]")
    program.add_code_ref(T, main, 0x401000)
    _fake_ui(monkeypatch, _State(_Token("DataSymbolToken", T)))
    plugin.show_references(program, 0x401000)
    report = _last_report()
    assert report["title"] == "Xref Inspector: data_404000"
    assert "The cursor is on an operand of the first instruction of main, so the target is data\\_404000." in report["contents"]
    assert not [call for call in bn.interaction_calls if call[0] == "get_choice_input"]


def test_call_as_the_first_instruction_shows_the_callee(program, monkeypatch):
    main = program.get_function_at(0x401000)
    call = bn.il("MLIL_CALL", ("output", []), ("dest", bn.const_ptr(0x402000, address=0x401000)), ("params", []), address=0x401000, text="helper()")
    main.add_instruction(0x401000, mlil=call)
    program.add_code_ref(0x402000, main, 0x401000)
    _fake_ui(monkeypatch, _State(_Token("CodeSymbolToken", 0x402000)))
    plugin.show_references(program, 0x401000)
    report = _last_report()
    assert report["title"] == "Xref Inspector: helper"
    assert "| [0x401000](binaryninja://?expr=0x401000) | main | CALL |" in report["contents"]


def test_function_start_without_an_operand_token_is_the_function(program, monkeypatch):
    main = program.get_function_at(0x401000)
    main.add_instruction(0x401000, text="mov eax, [rip+data_404000]")
    program.add_code_ref(T, main, 0x401000)
    program.add_code_ref(0x401000, program.get_function_at(0x402000), 0x402020)  # helper calls main
    plugin.show_references(program, 0x401000)  # no UI token: the function
    markdown = _last_report()["contents"]
    assert _last_report()["title"] == "Xref Inspector: main"
    assert (
        "The cursor is at the start of main, so the target is the function. Its first instruction also references "
        "data\\_404000; to inspect that, put the cursor on the operand and run the command again."
    ) in markdown
    _fake_ui(monkeypatch, _State(_Token("CodeSymbolToken", 0x401000)))  # the function's own name: still the function
    plugin.show_references(program, 0x401000)
    assert _last_report()["title"] == "Xref Inspector: main"
    leaf = program.add_function(0x403000, "leaf")
    leaf.add_instruction(0x403000, text="ret")
    plugin.show_references(program, 0x403000)
    assert "first instruction also references" not in _last_report()["contents"]


def test_operand_outside_the_referenced_items_is_still_used(program, monkeypatch):
    program.define_data_var(0x404100, 4, "other")
    main = program.get_function_at(0x401000)
    main.add_instruction(0x401080, text="mov eax, 0x404100")  # analysis recorded no reference
    _fake_ui(monkeypatch, _State(_Token("IntegerToken", 0x404100)))
    plugin.show_references(program, 0x401080)
    report = _last_report()
    assert report["title"] == "Xref Inspector: other"
    assert "The cursor is on the operand other; showing the references to it." in report["contents"]


def test_field_token_shows_the_type_field(typed_program, monkeypatch):
    _fake_ui(monkeypatch, _State(_FieldToken("timeout", 8, ["Config", "timeout"])))
    plugin.show_references(typed_program, 0x401010)
    report = _last_report()
    assert report["title"] == "Xref Inspector: Config.timeout"
    assert "Target: type field Config.timeout at offset 0x8 (8 bytes)" in report["contents"]
    assert len(_rows(report["contents"])) == 3
    assert not [call for call in bn.interaction_calls if call[0] == "get_choice_input"]  # nothing else to choose
    # typeNames only on the highlight state, and a field without code references explains itself
    state = _State(_FieldToken("magic", 0))
    state.typeNames = ["Config", "magic"]
    _fake_ui(monkeypatch, state)
    plugin.show_references(typed_program, 0x401010)
    assert "Binary Ninja records no code references to Config.magic." in _last_report()["contents"]


def test_struct_offset_token_shows_the_type_field(typed_program, monkeypatch):
    _fake_ui(monkeypatch, _State(_FieldToken(".q", 8, [], kind="StructOffsetToken", size=8)))
    plugin.show_references(typed_program, 0x401030)
    assert _last_report()["title"] == "Xref Inspector: Config.timeout"


def test_field_token_next_to_a_referenced_variable_asks(typed_program, monkeypatch):
    typed_program.define_data_var(T, 8, "g_config")
    main = typed_program.get_function_at(0x401000)
    typed_program.add_code_ref(T, main, 0x401010)
    _fake_ui(monkeypatch, _State(_FieldToken("timeout", 8, ["Config", "timeout"])))
    bn.queue_answers("get_choice_input", 1)
    plugin.show_references(typed_program, 0x401010)
    prompt, _, labels = bn.interaction_calls[-1][1]
    assert prompt == "The cursor is on the field Config.timeout at 0x401010. Show:"
    assert labels == ["Accesses to Config.timeout (offset 0x8, 8 bytes) through any pointer", "References to g_config (0x404000, 8 bytes)"]
    assert _last_report()["title"] == "Xref Inspector: g_config"
    bn.queue_answers("get_choice_input", 0)
    plugin.show_references(typed_program, 0x401010)
    assert _last_report()["title"] == "Xref Inspector: Config.timeout"
    count = len(bn.reports)
    bn.queue_answers("get_choice_input", None)
    plugin.show_references(typed_program, 0x401010)
    assert len(bn.reports) == count


def test_field_token_inside_a_structure_variable_asks(view, monkeypatch):
    _struct_program(view)
    _fake_ui(monkeypatch, _State(_FieldToken("timeout", 0x18, ["Config", "timeout"])))
    bn.queue_answers("get_choice_input", 2)
    plugin.show_references(view, T + 0x18)
    _, _, labels = bn.interaction_calls[-1][1]
    assert labels == [
        "Accesses to Config.timeout (offset 0x18, 8 bytes) through any pointer",
        "Only the field config.timeout (0x404018, 8 bytes) of this variable",
        "The whole variable config (0x404000, 32 bytes)",
    ]
    assert _last_report()["title"] == "Xref Inspector: config"
    bn.queue_answers("get_choice_input", 0)
    plugin.show_references(view, T + 0x18)
    assert _last_report()["title"] == "Xref Inspector: Config.timeout"
    _fake_ui(monkeypatch, _State(_FieldToken("magic", 0, ["Config", "magic"])))
    bn.queue_answers("get_choice_input", 1)
    plugin.show_references(view, T)  # at the start of the variable: no field of it to offer
    assert bn.interaction_calls[-1][1][2] == [
        "Accesses to Config.magic (offset 0x0, 4 bytes) through any pointer",
        "The whole variable config (0x404000, 32 bytes)",
    ]


def test_field_token_highlight_clear_export_and_filter(typed_program, monkeypatch, tmp_path):
    _fake_ui(monkeypatch, _State(_FieldToken("timeout", 8, ["Config", "timeout"])))
    plugin.highlight_references(typed_program, 0x401010)
    assert bn.message_boxes[-1]["text"].startswith("Highlighted 3 instructions referencing Config.timeout")
    plugin.clear_highlights_here(typed_program, 0x401010)
    assert bn.message_boxes[-1]["text"] == "Cleared 3 highlights of references to Config.timeout."
    assert LEDGER_KEY not in typed_program.metadata_store
    path = tmp_path / "field.csv"
    bn.queue_answers("get_choice_input", 1)
    bn.queue_answers("get_save_filename_input", str(path))
    plugin.export_references(typed_program, 0x401010)
    assert bn.interaction_calls[-1][1][2] == "xrefs_Config.timeout.csv"
    metadata = loads_csv_metadata((tmp_path / "field.csv.meta.json").read_bytes())
    assert metadata.target.kind == "type-field" and metadata.rows == 3
    bn.queue_answers("get_form_input", _form(kinds={AccessKind.WRITE}))
    plugin.show_references_filtered(typed_program, 0x401010)
    assert [row.split("|")[3].strip() for row in _rows(_last_report()["contents"])] == ["WRITE"]


def test_type_field_highlights_can_be_cleared_by_target(typed_program):
    main = typed_program.get_function_at(0x401000)
    typed_program.define_data_var(T, 4, "flag")
    main.add_instruction(0x401060, mlil=bn.il("MLIL_STORE", ("dest", ptr(0x401060)), ("src", bn.const(1)), address=0x401060))
    typed_program.add_code_ref(T, main, 0x401060)
    plugin.highlight_references(typed_program, T)
    bn.queue_answers("get_choice_input", 0, 1, 1)  # Config, timeout, highlight
    plugin.show_type_field_references(typed_program)
    assert len(HighlightLedger.from_json(typed_program.metadata_store[LEDGER_KEY])) == 4
    bn.queue_answers("get_choice_input", 0, 1, 4)  # Config, timeout, clear
    plugin.show_type_field_references(typed_program)
    assert bn.interaction_calls[-1][1][2][-1] == "Clear the highlights of these references"
    assert bn.message_boxes[-1]["text"] == "Cleared 3 highlights of references to Config.timeout. 1 other highlight stays recorded."
    assert int(main.get_instr_highlight(0x401060).color) == bn.HighlightStandardColor.RedHighlightColor
    assert int(main.get_instr_highlight(0x401010).color) == 0
    bn.BackgroundTaskThread.cancel_immediately = True
    bn.queue_answers("get_choice_input", 0, 1, 4)
    plugin.show_type_field_references(typed_program)
    assert bn.message_boxes[-1]["text"] == "The search was cancelled; no highlight was cleared."


def test_cursor_fields_need_a_field_token(typed_program, monkeypatch):
    assert plugin._cursor_fields(typed_program, 0x401010) == []  # no UI module
    _fake_ui(monkeypatch, _State(_Token("DataSymbolToken", T)))
    assert plugin._cursor_fields(typed_program, 0x401010) == []
    _fake_ui(monkeypatch, _State(_FieldToken("timeout", 8, ["Config", "timeout"])))
    monkeypatch.setattr(plugin.adapter, "cursor_type_fields", lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("stale")))
    assert plugin._cursor_fields(typed_program, 0x401010) == []


# ------------------------------------------------------------- enum filter


def _enum_form(functions="", forms=None, data=True, text="", output=0):
    from xref_inspector.core.enum_xref import FORMS

    chosen = set(FORMS if forms is None else forms)
    return [form in chosen for form in FORMS] + [functions, data, text, output]


@pytest.fixture
def enum_functions(enum_program):
    helper = enum_program.add_function(0x402000, "helper")
    helper.set_tokens(0x402000, [bn.token("IntegerToken", "0x1", 1, 1)])
    flags = bn.FakeNamedTypeReference("Flags", 4)
    enum_program._data[0x5000:0x5004] = (1).to_bytes(4, "little")
    enum_program.define_data_var(0x405000, 4, "mode", type=flags)
    return enum_program


def test_enum_filter_limits_the_functions_read(enum_functions):
    bn.queue_answers("get_choice_input", 2, 1)  # Flags, FLAG_A
    bn.queue_answers("get_form_input", _enum_form(functions="helper"))
    plugin.find_enum_member_uses_filtered(enum_functions)
    fields = [call for call in bn.interaction_calls if call[0] == "get_form_input"][-1][1][0]
    assert [field.prompt for field in fields if isinstance(field, bn.CheckboxField)] == [
        "value",
        "cleared by AND",
        "bit test",
        "through another member",
        "Include uses in data variables",
    ]
    markdown = _last_report()["contents"]
    assert "Functions: helper" in markdown
    assert "Scanned 1 instruction in 1 chosen function, 0 MLIL instructions." in markdown
    assert "Data variables were not read: uses in data belong to no function, so a function list leaves them out." in markdown
    assert _rows(markdown) == ["| [0x402000](binaryninja://?expr=0x402000) | helper | 0x1 | value | no display type | `FLAG_A` |"]
    assert "1 of 1 use found matches the filter." in markdown  # the other functions were not read at all


def test_enum_filter_on_forms_data_and_text(enum_functions):
    bn.queue_answers("get_choice_input", 2, 1)
    plugin.find_enum_member_uses(enum_functions)
    assert "5 uses." in _last_report()["contents"]  # 3, 1 and 7 in main, 1 in helper, 1 in data
    bn.queue_answers("get_choice_input", 2, 1)
    bn.queue_answers("get_form_input", _enum_form(text="flag_b"))
    plugin.find_enum_member_uses_filtered(enum_functions)
    markdown = _last_report()["contents"]
    assert "Label contains: flag\\_b" in markdown and "2 of 5 uses found match the filter." in markdown
    bn.queue_answers("get_choice_input", 2, 1)
    bn.queue_answers("get_form_input", _enum_form(data=False))
    plugin.find_enum_member_uses_filtered(enum_functions)
    markdown = _last_report()["contents"]
    assert "Uses in data variables are not shown" in markdown and "(data)" not in markdown
    assert "Data variables were not read (the filter leaves uses in data out)." in markdown
    bn.queue_answers("get_choice_input", 2, 1)
    bn.queue_answers("get_form_input", _enum_form(forms=[]))
    plugin.find_enum_member_uses_filtered(enum_functions)
    assert "No uses match the filter." in _last_report()["contents"]
    bn.queue_answers("get_choice_input", 2, 1)
    bn.queue_answers("get_form_input", _enum_form())  # nothing selected away: an ordinary report
    plugin.find_enum_member_uses_filtered(enum_functions)
    assert "5 uses." in _last_report()["contents"]


def test_enum_filter_exports_the_selected_uses(enum_functions, tmp_path):
    path = tmp_path / "uses.json"
    bn.queue_answers("get_choice_input", 2, 1)
    bn.queue_answers("get_form_input", _enum_form(functions="main, nothing", output=1))
    bn.queue_answers("get_save_filename_input", str(path))
    plugin.find_enum_member_uses_filtered(enum_functions)
    document = loads_enum_json(path.read_bytes())
    assert [match.addr for match in document.matches] == [0x401000, 0x401005, 0x40100F]
    assert document.complete
    assert document.notes[:2] == ("Filter: Functions: main, nothing", "Nothing matched: nothing")
    assert "Exported 3 uses of FLAG_A" in bn.message_boxes[-1]["text"]
    csv_path = tmp_path / "uses.csv"
    bn.queue_answers("get_choice_input", 2, 1)
    bn.queue_answers("get_form_input", _enum_form(text="FLAG_C", output=2))
    bn.queue_answers("get_save_filename_input", str(csv_path))
    plugin.find_enum_member_uses_filtered(enum_functions)
    assert [match.label for match in loads_enum_csv(csv_path.read_bytes()).matches] == ["FLAG_A|FLAG_B|FLAG_C"]
    assert "Only the uses matching the filter were written (5 uses found)." in bn.message_boxes[-1]["text"]


def test_enum_filter_cancellation_and_errors(enum_functions):
    bn.queue_answers("get_choice_input", None)
    plugin.find_enum_member_uses_filtered(enum_functions)
    bn.queue_answers("get_choice_input", 2, 1)
    bn.queue_answers("get_form_input", None)
    plugin.find_enum_member_uses_filtered(enum_functions)
    bn.queue_answers("get_choice_input", 2, 1)
    bn.queue_answers("get_form_input", _enum_form(functions="f("))
    plugin.find_enum_member_uses_filtered(enum_functions)
    assert bn.message_boxes[-1]["text"] == "Invalid function list: unbalanced '(' in the function list"
    bn.queue_answers("get_choice_input", 2, 1)
    bn.queue_answers("get_form_input", _enum_form(functions="nothing"))
    plugin.find_enum_member_uses_filtered(enum_functions)
    assert bn.message_boxes[-1]["text"] == "No function matches nothing"
    bn.queue_answers("get_choice_input", 2, 1)
    bn.queue_answers("get_form_input", _enum_form(output=1))
    bn.queue_answers("get_save_filename_input", None)
    plugin.find_enum_member_uses_filtered(enum_functions)
    assert not bn.reports
    # only the listing tasks that asked the questions ran: no search started
    assert [task.progress_history for task in bn.BackgroundTaskThread.started] == [[plugin.ENUM_LISTING_TEXT]] * 5
    assert plugin._choice_index(True, 3) == 0 and plugin._choice_index(5, 3) == 0 and plugin._choice_index(2, 3) == 2


def test_enum_lookups_run_in_a_background_task(enum_functions, monkeypatch):
    calls = []
    for name in ("list_enums", "resolve_function_filter"):

        def recording(*args, _name=name, _original=getattr(plugin.adapter, name), **kwargs):
            calls.append((_name, _running_texts()))
            return _original(*args, **kwargs)

        monkeypatch.setattr(plugin.adapter, name, recording)
    bn.queue_answers("get_choice_input", 2, 1)  # Flags, FLAG_A
    bn.queue_answers("get_form_input", _enum_form(functions="helper"))
    plugin.find_enum_member_uses_filtered(enum_functions)
    # the listing and the function-name lookup ran off the UI thread, in the one task that also searched
    assert calls == [("list_enums", [plugin.ENUM_LISTING_TEXT]), ("resolve_function_filter", [plugin.ENUM_LISTING_TEXT])]
    assert _started_texts() == [plugin.ENUM_LISTING_TEXT]
    assert bn.BackgroundTaskThread.started[0].progress_history[1] == "Xref Inspector: uses of FLAG_A"
    assert "Functions: helper" in _last_report()["contents"]


def test_atomic_write_gives_exports_the_usual_permissions(tmp_path, monkeypatch):
    # Regression: mkstemp's 0600 mode leaked into every export on Linux and macOS.
    import stat as stat_module

    modes = []
    real_chmod = os.chmod
    monkeypatch.setattr(plugin.os, "name", "posix")
    monkeypatch.setattr(plugin.os, "chmod", lambda path, mode: (modes.append(mode), real_chmod(path, mode))[1])
    monkeypatch.setattr(plugin, "_current_umask", lambda: 0o022)
    fresh = tmp_path / "fresh.json"
    plugin._write_atomic(str(fresh), "new")
    assert fresh.read_text() == "new" and modes == [0o644]
    existing = tmp_path / "existing.json"
    existing.write_text("old")
    monkeypatch.setattr(plugin.os, "stat", lambda path: os.stat_result((stat_module.S_IFREG | 0o640,) + (0,) * 9))
    plugin._write_atomic(str(existing), "new")
    assert existing.read_text() == "new" and modes == [0o644, 0o640]
    assert sorted(os.listdir(tmp_path)) == ["existing.json", "fresh.json"]  # no temporary file left


def test_export_mode_on_windows_and_the_real_umask(monkeypatch):
    monkeypatch.setattr(plugin.os, "name", "nt")
    assert plugin._export_mode("anything") is None
    mask = plugin._current_umask()
    assert 0 <= mask <= 0o777 and plugin._current_umask() == mask  # read without changing it


def test_reading_the_umask_never_loosens_it_meanwhile(monkeypatch):
    # Another thread creating a file while the umask is being read must not get looser permissions.
    current = [0o027]
    calls = []

    def fake_umask(mask):
        calls.append(mask)
        previous, current[0] = current[0], mask
        return previous

    monkeypatch.setattr(plugin.os, "umask", fake_umask)
    assert plugin._current_umask() == 0o027
    assert calls == [0o077, 0o027] and current[0] == 0o027


def test_an_export_survives_a_file_system_that_refuses_chmod(tmp_path, monkeypatch):
    # Regression: a refused permission change (sshfs, some FUSE or SMB mounts) aborted the export.
    monkeypatch.setattr(plugin.os, "name", "posix")
    monkeypatch.setattr(plugin, "_current_umask", lambda: 0o022)
    monkeypatch.setattr(plugin.os, "chmod", lambda path, mode: (_ for _ in ()).throw(PermissionError("not supported")))
    target = tmp_path / "out.json"
    plugin._write_atomic(str(target), "data")
    assert target.read_text() == "data"
    assert os.listdir(tmp_path) == ["out.json"]  # no temporary file left
    assert bn.find_logs("warn", "could not set the permissions")


def test_cancelled_listings_ask_nothing(enum_program, monkeypatch):
    monkeypatch.setattr(plugin.adapter, "CANCEL_POLL", 1)
    bn.BackgroundTaskThread.cancel_immediately = True
    plugin.show_type_field_references(enum_program)
    plugin.export_enum_member_uses(enum_program)
    assert not bn.message_boxes and not bn.reports
    assert plugin._function_list(enum_program, "no_such_function", lambda: True) is None
    assert not bn.message_boxes


# ------------------------------------------------- long lists, limits and notes


def test_long_lists_use_the_filterable_large_list(monkeypatch):
    monkeypatch.setattr(plugin, "MAX_CHOICES", 2)
    names = ["Alpha", "Beta", "Gamma", "Delta" + CJK]
    bn.queue_answers("get_large_choice_input", 3)
    assert plugin._pick_by_name("Name", names) == 3
    call = [call for call in bn.interaction_calls if call[0] == "get_large_choice_input"][-1]
    assert call[1] == ("Name", plugin.TITLE, ["Alpha", "Beta", "Gamma", "Delta??"])  # Latin-1 labels
    assert not [call for call in bn.interaction_calls if call[0] == "get_text_line_input"]


@pytest.mark.parametrize("answer", [None, NotImplementedError(), RuntimeError("no UI"), 7, -1, True, "x"])
def test_large_list_falls_back_to_typing(monkeypatch, answer):
    monkeypatch.setattr(plugin, "MAX_CHOICES", 2)
    bn.queue_answers("get_large_choice_input", answer)
    bn.queue_answers("get_text_line_input", "gamma")
    assert plugin._pick_by_name("Name", ["Alpha", "Beta", "Gamma"]) == 2
    assert [call[0] for call in bn.interaction_calls] == ["get_large_choice_input", "get_text_line_input"]


def test_short_lists_do_not_use_the_large_list():
    bn.queue_answers("get_choice_input", 1)
    assert plugin._pick_by_name("Name", ["Alpha", "Beta"]) == 1
    assert [call[0] for call in bn.interaction_calls] == ["get_choice_input"]


def test_structure_picker_uses_the_large_list(view):
    for index in range(1001):
        view.define_type(f"s{index:04d}", bn.FakeStructureType([(f"m{index}", 0, bn.int_type(4))]))
    bn.queue_answers("get_large_choice_input", 1000)
    bn.queue_answers("get_choice_input", None)  # the member question
    plugin.show_type_field_references(view)
    prompt, _, labels = [call for call in bn.interaction_calls if call[0] == "get_choice_input"][-1][1]
    assert (prompt, labels) == ("Member", ["m1000 (+0x0, 4 bytes)"])


def test_truncated_search_prints_at_least_counts_and_warns(program):
    _register_settings()
    bn.Settings().set_integer(plugin.KEY_MAX_REFS, 2)
    plugin.show_references(program, T)
    markdown = _last_report()["contents"]
    assert "| **All** | at least " in markdown
    assert "At least 2 referencing sites: 2 instructions and 0 pointers in data." in markdown
    assert "Data references were not searched because the search stopped early; pointers to the target in data may exist." in markdown
    assert bn.find_logs("warn", "stopped after 2 reference sites (xref_inspector.maxReferences)")
    assert bn.find_logs("warn", "data references to data_404000 were not searched")


def test_complete_search_prints_plain_counts_and_does_not_warn(program):
    plugin.show_references(program, T)
    markdown = _last_report()["contents"]
    assert "at least" not in markdown.lower() and "Data references were not searched" not in markdown
    assert not bn.find_logs("warn", "reference sites")


def test_truncated_export_message_keeps_the_written_count_and_notes_skipped_data(program, tmp_path):
    _register_settings()
    bn.Settings().set_integer(plugin.KEY_MAX_REFS, 1)
    path = tmp_path / "cut.json"
    bn.queue_answers("get_choice_input", 0)
    bn.queue_answers("get_save_filename_input", str(path))
    plugin.export_references(program, T)
    text = bn.message_boxes[-1]["text"]
    assert text.startswith(f"Exported 1 reference to {path}.")
    assert "Data references were not searched because the search stopped early" in text
    document = loads_json(path.read_bytes())
    assert document.search.include_data and document.search.data_sites == 0 and not document.search.complete


def test_export_notes_a_cancelled_hash(program, tmp_path):
    image = tmp_path / "image.bin"
    image.write_bytes(bytes(64))
    program.file.original_filename = str(image)
    collection = plugin.adapter.collect_xrefs(program, plugin.adapter.resolve_target(program, T))
    path = tmp_path / "out.json"
    progress = []
    plugin._export(program, collection, plugin.read_options(), plugin.XrefFilter(), "json", str(path), (), progress.append, lambda: True)
    document = loads_json(path.read_bytes())
    assert document.binary.sha256 == "" and document.search.complete
    assert "Hashing the file was cancelled, so its SHA-256 (binary.sha256) is empty." in bn.message_boxes[-1]["text"]
    plugin._export(program, collection, plugin.read_options(), plugin.XrefFilter(), "json", str(path), (), progress.append, lambda: False)
    assert loads_json(path.read_bytes()).binary.sha256 != ""
    assert "Hashing the file was cancelled" not in bn.message_boxes[-1]["text"]


def test_enum_search_of_zero_or_one_warns_about_coincidental_matches(enum_program):
    bn.queue_answers("get_choice_input", 2, 1)  # Flags, FLAG_A (= 1)
    plugin.find_enum_member_uses(enum_program)
    note = "The searched value is 1, which many unrelated constants also have"
    assert note in _last_report()["contents"]
    bn.queue_answers("get_choice_input", 2, 2)  # FLAG_B (= 2)
    plugin.find_enum_member_uses(enum_program)
    assert "The searched value is" not in _last_report()["contents"]
    bn.queue_answers("get_choice_input", 2, 0)  # All members
    plugin.find_enum_member_uses(enum_program)
    assert "The searched value is" not in _last_report()["contents"]


def test_enum_search_with_value_zero_is_noted(view):
    view.define_enum("Pool", [("NonPaged", 0), ("Paged", 1)], width=4)
    main = view.add_function(0x401000, "main")
    main.set_tokens(0x401000, [bn.token("IntegerToken", "0", 0, 1)])
    bn.queue_answers("get_choice_input", 0, 1)  # Pool, NonPaged
    plugin.find_enum_member_uses(view)
    assert "The searched value is 0, which many unrelated constants also have" in _last_report()["contents"]


def test_enum_instruction_limit_names_the_stopping_function_and_warns(enum_program):
    _register_settings()
    bn.Settings().set_integer(plugin.KEY_MAX_INSTRUCTIONS, 1000)
    main = enum_program.get_function_at(0x401000)
    for index in range(1200):
        main.set_tokens(0x402000 + index * 4, [bn.token("IntegerToken", "1", 1, 1)])
    enum_program.add_function(0x500000, "later")
    bn.queue_answers("get_choice_input", 2, 1)
    plugin.find_enum_member_uses(enum_program)
    markdown = _last_report()["contents"]
    assert "It stopped in function 1 of 2 (main); the functions after it were not read." in markdown
    assert "At least " in markdown and " uses." in markdown
    assert bn.find_logs("warn", "stopped after 1000 instructions (xref_inspector.maxEnumInstructions), in function 1 of 2")


def test_enum_search_progress_names_the_function_position(enum_program):
    main = enum_program.get_function_at(0x401000)
    for index in range(4096):
        main.set_tokens(0x402000 + index * 4, [bn.token("IntegerToken", "9", 9, 1)])
    bn.queue_answers("get_choice_input", 2, 2)
    plugin.find_enum_member_uses(enum_program)
    history = bn.BackgroundTaskThread.started[-1].progress_history
    assert "Xref Inspector: 4096 instructions scanned (function 1 of 1)" in history


def test_export_of_a_cancelled_search_still_hashes_the_file(program, tmp_path):
    # Regression: writing the partial results of a cancelled search (answer Yes) reused the
    # task's sticky cancel flag for hashing, so binary.sha256 was always empty.
    image = tmp_path / "image.bin"
    image.write_bytes(bytes(64))
    program.file.original_filename = str(image)
    collection = plugin.adapter.collect_xrefs(program, plugin.adapter.resolve_target(program, T))
    collection.cancelled = True
    path = tmp_path / "partial.json"
    bn.queue_answers("show_message_box", bn.MessageBoxButtonResult.YesButton)
    plugin._export(program, collection, plugin.read_options(), plugin.XrefFilter(), "json", str(path), (), None, lambda: True)
    document = loads_json(path.read_bytes())
    assert document.binary.sha256 == hashlib.sha256(bytes(64)).hexdigest()
    assert not document.search.complete
    assert "Hashing the file was cancelled" not in bn.message_boxes[-1]["text"]
    assert not bn.find_logs("warn", "hashing was cancelled")


def test_enum_data_variable_cap_is_not_reported_as_the_instruction_limit(enum_program, monkeypatch):
    # Regression: the data-variable cap was reported as the instruction limit, "function 0 of N".
    flags = bn.FakeNamedTypeReference("Flags", 4)
    enum_program.define_data_var(0x405000, 4, "mode", type=flags)
    monkeypatch.setattr(plugin.adapter, "MAX_DATA_VARS", 0)
    bn.queue_answers("get_choice_input", 2, 1)
    plugin.find_enum_member_uses(enum_program)
    markdown = _last_report()["contents"]
    assert "function 0 of" not in markdown and "The search stopped after" not in markdown
    assert "At most 0 data variables were read; there may be more uses in data." in markdown
    assert "At least " in markdown
    assert not bn.find_logs("warn", "stopped after")
    assert bn.find_logs("warn", "the search for uses of FLAG_A read at most 0 data variables; there may be more uses in data")
