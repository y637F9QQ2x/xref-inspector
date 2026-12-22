"""Compare the fake API, and the plugin's use of it, with the real Binary Ninja API.

The real ``binaryninja`` package is never imported (it needs the licensed native
core); its Python sources are parsed with ``ast``.  The module is skipped when no
installation is found (always the case on CI).  Set ``BN_API_PATH`` to the
directory that contains the ``binaryninja`` package to check a specific
installation.
"""

from __future__ import annotations

import ast
import inspect
import os
from typing import Any

import binaryninja as fake
import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BN_MODULES = ("plugin.py", "bn_adapter.py")
"""The plugin modules that use the Binary Ninja API."""


def _candidates():
    configured = os.environ.get("BN_API_PATH")
    if configured:
        yield configured
    local = os.environ.get("LOCALAPPDATA")
    if local:
        yield os.path.join(local, "Programs", "Vector35", "BinaryNinja", "python")
    yield os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "Vector35", "BinaryNinja", "python")
    yield "/Applications/Binary Ninja.app/Contents/Resources/python"
    yield os.path.expanduser("~/binaryninja/python")
    yield "/opt/binaryninja/python"


def _find_api() -> str | None:
    for base in _candidates():
        package = os.path.join(base, "binaryninja")
        if os.path.isfile(os.path.join(package, "binaryview.py")) and os.path.isfile(os.path.join(package, "enums.py")):
            return package
    return None


API = _find_api()
pytestmark = pytest.mark.skipif(API is None, reason="the Binary Ninja Python API sources were not found")

_TREES: dict[str, ast.Module] = {}


def _module(name: str) -> ast.Module:
    if name not in _TREES:
        assert API is not None
        with open(os.path.join(API, name + ".py"), encoding="utf-8") as handle:
            _TREES[name] = ast.parse(handle.read())
    return _TREES[name]


def _definition(module: str, qualname: str) -> ast.AST:
    scope: list[ast.stmt] = _module(module).body
    node: ast.AST | None = None
    for part in qualname.split("."):
        matches = [n for n in scope if isinstance(n, (ast.ClassDef, ast.FunctionDef)) and n.name == part]
        assert matches, f"{module}.{qualname} does not exist in the real API"
        node = matches[0]
        scope = node.body  # type: ignore[attr-defined]
    assert node is not None
    return node


def _real_parameters(module: str, qualname: str) -> list[str]:
    func = _definition(module, qualname)
    assert isinstance(func, ast.FunctionDef)
    args = func.args
    names = [arg.arg for arg in args.posonlyargs + args.args]
    if names and names[0] in ("self", "cls"):
        names = names[1:]
    return [name for name in names + [arg.arg for arg in args.kwonlyargs] if name != "handle"]


def _is_property(node: ast.AST) -> bool:
    return isinstance(node, ast.FunctionDef) and any(
        isinstance(decorator, ast.Name) and decorator.id == "property" for decorator in node.decorator_list
    )


def _class_attributes(module: str, cls: str) -> set[str]:
    """Annotated fields (dataclass fields) and plain class attributes of ``cls``."""
    body = _definition(module, cls).body  # type: ignore[attr-defined]
    names: set[str] = set()
    for node in body:
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            names.add(node.target.id)
        elif isinstance(node, ast.Assign):
            names.update(target.id for target in node.targets if isinstance(target, ast.Name))
    return names


def _class_members(module: str, cls: str) -> set[str]:
    """Methods, properties and fields of ``cls`` (not inherited ones)."""
    body = _definition(module, cls).body  # type: ignore[attr-defined]
    return {node.name for node in body if isinstance(node, ast.FunctionDef)} | _class_attributes(module, cls)


# (real module, qualified name, fake object) for every API function the plugin, the adapter or the tests call.
FUNCTIONS: list[tuple[str, str, Any]] = [
    ("plugin", "PluginCommand.register", fake.PluginCommand.register),
    ("plugin", "PluginCommand.register_for_address", fake.PluginCommand.register_for_address),
    ("plugin", "PluginCommand.register_for_range", fake.PluginCommand.register_for_range),
    ("plugin", "BackgroundTask.__init__", fake.BackgroundTask.__init__),
    ("plugin", "BackgroundTask.finish", fake.BackgroundTask.finish),
    ("plugin", "BackgroundTask.cancel", fake.BackgroundTask.cancel),
    ("plugin", "BackgroundTaskThread.__init__", fake.BackgroundTaskThread.__init__),
    ("plugin", "BackgroundTaskThread.run", fake.BackgroundTaskThread.run),
    ("plugin", "BackgroundTaskThread.start", fake.BackgroundTaskThread.start),
    ("plugin", "BackgroundTaskThread.join", fake.BackgroundTaskThread.join),
    ("settings", "Settings.__init__", fake.Settings.__init__),
    ("settings", "Settings.register_group", fake.Settings.register_group),
    ("settings", "Settings.register_setting", fake.Settings.register_setting),
    ("settings", "Settings.contains", fake.Settings.contains),
    ("settings", "Settings.get_bool", fake.Settings.get_bool),
    ("settings", "Settings.get_integer", fake.Settings.get_integer),
    ("settings", "Settings.get_string", fake.Settings.get_string),
    ("settings", "Settings.get_string_list", fake.Settings.get_string_list),
    ("settings", "Settings.set_bool", fake.Settings.set_bool),
    ("settings", "Settings.set_integer", fake.Settings.set_integer),
    ("settings", "Settings.set_string", fake.Settings.set_string),
    ("settings", "Settings.set_string_list", fake.Settings.set_string_list),
    ("interaction", "get_text_line_input", fake.get_text_line_input),
    ("interaction", "get_choice_input", fake.get_choice_input),
    ("interaction", "get_large_choice_input", fake.get_large_choice_input),
    ("interaction", "get_save_filename_input", fake.get_save_filename_input),
    ("interaction", "get_form_input", fake.get_form_input),
    ("interaction", "show_message_box", fake.show_message_box),
    ("interaction", "show_markdown_report", fake.show_markdown_report),
    ("interaction", "TextLineField.__init__", fake.TextLineField.__init__),
    ("interaction", "ChoiceField.__init__", fake.ChoiceField.__init__),
    ("interaction", "CheckboxField.__init__", fake.CheckboxField.__init__),
    ("mainthread", "execute_on_main_thread", fake.execute_on_main_thread),
    ("log", "log_info", fake.log_info),
    ("log", "log_warn", fake.log_warn),
    ("log", "log_error", fake.log_error),
    ("__init__", "core_ui_enabled", fake.core_ui_enabled),
    ("highlight", "HighlightColor.__init__", fake.HighlightColor.__init__),
    ("binaryview", "BinaryView.get_code_refs", fake.FakeBinaryView.get_code_refs),
    ("binaryview", "BinaryView.get_data_refs", fake.FakeBinaryView.get_data_refs),
    ("binaryview", "BinaryView.get_code_refs_from", fake.FakeBinaryView.get_code_refs_from),
    ("binaryview", "BinaryView.get_code_refs_for_type_field", fake.FakeBinaryView.get_code_refs_for_type_field),
    ("binaryview", "BinaryView.get_code_refs_for_type_fields_from", fake.FakeBinaryView.get_code_refs_for_type_fields_from),
    ("binaryview", "BinaryView.get_functions_at", fake.FakeBinaryView.get_functions_at),
    ("binaryview", "BinaryView.get_function_at", fake.FakeBinaryView.get_function_at),
    ("binaryview", "BinaryView.get_functions_containing", fake.FakeBinaryView.get_functions_containing),
    ("binaryview", "BinaryView.get_functions_by_name", fake.FakeBinaryView.get_functions_by_name),
    ("binaryview", "BinaryView.get_symbol_at", fake.FakeBinaryView.get_symbol_at),
    ("binaryview", "BinaryView.get_data_var_at", fake.FakeBinaryView.get_data_var_at),
    ("binaryview", "BinaryView.get_previous_data_var_start_before", fake.FakeBinaryView.get_previous_data_var_start_before),
    ("binaryview", "BinaryView.get_type_by_name", fake.FakeBinaryView.get_type_by_name),
    ("binaryview", "BinaryView.get_type_name_by_id", fake.FakeBinaryView.get_type_name_by_id),
    ("binaryview", "BinaryView.read", fake.FakeBinaryView.read),
    ("binaryview", "BinaryView.read_pointer", fake.FakeBinaryView.read_pointer),
    ("binaryview", "BinaryView.get_disassembly", fake.FakeBinaryView.get_disassembly),
    ("binaryview", "BinaryView.store_metadata", fake.FakeBinaryView.store_metadata),
    ("binaryview", "BinaryView.query_metadata", fake.FakeBinaryView.query_metadata),
    ("binaryview", "BinaryView.remove_metadata", fake.FakeBinaryView.remove_metadata),
    ("binaryview", "BinaryView.undoable_transaction", fake.FakeBinaryView.undoable_transaction),
    ("binaryview", "BinaryView.is_valid_offset", fake.FakeBinaryView.is_valid_offset),
    ("binaryview", "BinaryView.show_markdown_report", fake.FakeBinaryView.show_markdown_report),
    ("filemetadata", "FileMetadata.undoable_transaction", fake.FakeFileMetadata.undoable_transaction),
    ("function", "Function.get_llils_at", fake.FakeFunction.get_llils_at),
    ("function", "Function.get_llil_at", fake.FakeFunction.get_llil_at),
    ("function", "Function.get_instr_highlight", fake.FakeFunction.get_instr_highlight),
    ("function", "Function.set_user_instr_highlight", fake.FakeFunction.set_user_instr_highlight),
    ("function", "Function.get_int_display_type", fake.FakeFunction.get_int_display_type),
    ("function", "Function.get_int_enum_display_typeid", fake.FakeFunction.get_int_enum_display_typeid),
    ("function", "Function.set_int_display_type", fake.FakeFunction.set_int_display_type),
    ("types", "NamedTypeReferenceType.target", fake.FakeNamedTypeReference.target),
]


@pytest.mark.parametrize("module, qualname, fake_object", FUNCTIONS, ids=[f"{m}.{q}" for m, q, _ in FUNCTIONS])
def test_fake_signatures_match_the_real_api(module, qualname, fake_object):
    real = _real_parameters(module, qualname)
    parameters = list(inspect.signature(fake_object).parameters.values())
    if parameters and parameters[0].name in ("self", "cls"):
        parameters = parameters[1:]
    parameters = [p for p in parameters if p.kind not in (p.VAR_POSITIONAL, p.VAR_KEYWORD) and p.name != "handle"]
    names = [p.name for p in parameters]
    assert names[: len(real)] == real, f"fake {qualname}{names} differs from the real {real}"
    extra = parameters[len(real) :]
    assert all(p.default is not p.empty for p in extra), f"fake-only parameters of {qualname} need defaults"


def test_adapter_calls_fit_the_real_signatures():
    """The positional arguments the adapter passes (``max_items``, ``arch``, ``operand``) are where the API expects them."""
    assert _real_parameters("binaryview", "BinaryView.get_code_refs") == ["addr", "length", "max_items"]
    assert _real_parameters("binaryview", "BinaryView.get_data_refs") == ["addr", "length", "max_items"]
    assert _real_parameters("binaryview", "BinaryView.get_code_refs_for_type_field") == ["name", "offset", "max_items"]
    assert _real_parameters("binaryview", "BinaryView.get_code_refs_for_type_fields_from")[0] == "addr"
    assert _real_parameters("function", "Function.get_llils_at") == ["addr", "arch"]
    assert _real_parameters("function", "Function.set_user_instr_highlight") == ["addr", "color", "arch"]
    assert _real_parameters("function", "Function.get_instr_highlight") == ["addr", "arch"]
    assert _real_parameters("function", "Function.get_int_display_type")[:3] == ["instr_addr", "value", "operand"]
    assert _real_parameters("function", "Function.get_int_enum_display_typeid")[:3] == ["instr_addr", "value", "operand"]


# (real module, class, members) the adapter reads through duck typing.
MEMBERS = [
    ("binaryview", "BinaryView", ["types", "functions", "data_vars", "file", "arch", "platform", "view_type", "endianness", "address_size"]),
    ("binaryview", "TypeMapping", ["items"]),
    ("binaryview", "CoreDataVariable", ["address", "type", "__len__"]),
    ("binaryview", "ReferenceSource", ["function", "arch", "address"]),
    ("filemetadata", "FileMetadata", ["original_filename", "filename"]),
    ("function", "Function", ["start", "name", "symbol", "arch", "instructions", "mlil_if_available", "hlil_if_available"]),
    ("types", "CoreSymbol", ["name", "short_name", "full_name", "raw_name"]),
    ("types", "Type", ["type_class", "width", "registered_name"]),
    ("types", "StructureType", ["members"]),
    ("types", "StructureMember", ["type", "name", "offset"]),
    ("types", "ArrayType", ["element_type", "count"]),
    ("types", "EnumerationType", ["members"]),
    ("types", "EnumerationMember", ["name", "value"]),
    ("types", "NamedTypeReferenceType", ["name", "target"]),
    ("types", "TypeFieldReference", ["func", "arch", "address", "size"]),
    ("types", "TypeReferenceSource", ["name", "offset"]),
    ("architecture", "InstructionTextToken", ["type", "text", "value", "size", "operand", "typeNames"]),
    ("highlight", "HighlightColor", ["style", "color"]),
    ("variable", "RegisterValue", ["type", "value", "offset"]),
    ("lowlevelil", "LowLevelILInstruction", ["operation", "detailed_operands", "address", "size", "value", "possible_values", "mlils", "mlil", "hlils", "hlil", "function", "instr_index", "expr_index"]),
    ("mediumlevelil", "MediumLevelILInstruction", ["operation", "detailed_operands", "address", "size", "value", "possible_values", "function", "instr_index", "expr_index"]),
    ("highlevelil", "HighLevelILInstruction", ["operation", "detailed_operands", "address", "size", "function", "instr_index", "expr_index"]),
    ("mediumlevelil", "MediumLevelILFunction", ["instructions", "__getitem__"]),
    ("highlevelil", "HighLevelILFunction", ["root", "__getitem__"]),
    ("plugin", "BackgroundTask", ["progress", "cancelled"]),
]


@pytest.mark.parametrize("module, cls, names", MEMBERS, ids=[f"{m}.{c}" for m, c, _ in MEMBERS])
def test_used_members_exist_in_the_real_api(module, cls, names):
    missing = sorted(set(names) - _class_members(module, cls))
    assert not missing, f"{cls} lacks {missing}"


def test_view_types_are_a_type_mapping():
    """Why the adapter lists ``bv.types.items()``: the property returns a ``TypeMapping`` (a ``Mapping``)."""
    assert "TypeMapping" in ast.unparse(_definition("binaryview", "BinaryView.types"))
    bases = [ast.unparse(base) for base in _definition("binaryview", "TypeMapping").bases]  # type: ignore[attr-defined]
    assert any(base.endswith("Mapping") for base in bases)


ENUMS = {
    "HighlightStandardColor": fake.HighlightStandardColor,
    "HighlightColorStyle": fake.HighlightColorStyle,
    "TypeClass": fake.TypeClass,
    "IntegerDisplayType": fake.IntegerDisplayType,
    "InstructionTextTokenType": fake.InstructionTextTokenType,
    "Endianness": fake.Endianness,
    "MessageBoxButtonSet": fake.MessageBoxButtonSet,
    "MessageBoxIcon": fake.MessageBoxIcon,
    "MessageBoxButtonResult": fake.MessageBoxButtonResult,
    "SymbolType": fake.SymbolType,
    "SettingsScope": fake.SettingsScope,
    "LowLevelILOperation": fake.LowLevelILOperation,
    "MediumLevelILOperation": fake.MediumLevelILOperation,
    "HighLevelILOperation": fake.HighLevelILOperation,
}
PARTIAL_ENUMS = {"RegisterValueType": fake.RegisterValueType}
"""Enumerations the fake models only in part: every value it has must be the real one."""


def _real_enum(name: str) -> dict[str, Any]:
    node = _definition("enums", name)
    return {
        target.id: ast.literal_eval(statement.value)
        for statement in node.body  # type: ignore[attr-defined]
        if isinstance(statement, ast.Assign)
        for target in statement.targets
        if isinstance(target, ast.Name)
    }


@pytest.mark.parametrize("name", sorted(ENUMS))
def test_enum_values_match_the_real_api(name):
    assert {key: member.value for key, member in ENUMS[name].__members__.items()} == _real_enum(name)


@pytest.mark.parametrize("name", sorted(PARTIAL_ENUMS))
def test_partial_enum_values_match_the_real_api(name):
    real = _real_enum(name)
    for key, member in PARTIAL_ENUMS[name].__members__.items():
        assert real.get(key) == member.value, key


# ------------------------------------------------------------ plugin usage


def _top_level_names() -> set[str]:
    """Names reachable as ``binaryninja.<name>`` in the real package."""
    names: set[str] = set()
    star_modules = []
    for node in _module("__init__").body:
        if isinstance(node, ast.ImportFrom) and node.level == 1 and node.module:
            if node.names[0].name == "*":
                star_modules.append(node.module)
            else:
                names.update(alias.asname or alias.name for alias in node.names)
        elif isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            names.add(node.name)
    for module in star_modules:
        if not os.path.isfile(os.path.join(API, module + ".py")):  # type: ignore[arg-type]
            continue
        for node in _module(module).body:
            if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
                names.add(node.name)
            elif isinstance(node, ast.Assign):
                names.update(target.id for target in node.targets if isinstance(target, ast.Name))
    return {name for name in names if not name.startswith("_")}


def _plugin_trees() -> list[ast.Module]:
    trees = []
    for name in BN_MODULES:
        with open(os.path.join(ROOT, "xref_inspector", name), encoding="utf-8") as handle:
            trees.append(ast.parse(handle.read()))
    return trees


def _used_names() -> set[str]:
    """``bn.<name>`` attributes and ``getattr(bn, "<name>")`` lookups of the plugin modules."""
    used = set()
    for tree in _plugin_trees():
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "bn":
                used.add(node.attr)
            elif (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "getattr"
                and len(node.args) >= 2
                and isinstance(node.args[0], ast.Name)
                and node.args[0].id == "bn"
                and isinstance(node.args[1], ast.Constant)
                and isinstance(node.args[1].value, str)
            ):
                used.add(node.args[1].value)
    return used | {"log_info", "log_warn", "log_error"}  # looked up as getattr(bn, f"log_{level}")


def test_every_bn_name_used_by_the_plugin_exists():
    available = _top_level_names()
    used = _used_names()
    assert {"PluginCommand", "BackgroundTaskThread", "execute_on_main_thread", "QualifiedName"} <= used
    assert not sorted(used - available), f"missing in the real API: {sorted(used - available)}"
    for name in used:
        assert hasattr(fake, name), f"the fake lacks {name}"


# bn.<callable> -> (real module, qualified name), or None when the call is an enum lookup by value.
_CALLS: dict[str, Any] = {
    "BackgroundTaskThread.__init__": ("plugin", "BackgroundTaskThread.__init__"),
    "CheckboxField": ("interaction", "CheckboxField.__init__"),
    "ChoiceField": ("interaction", "ChoiceField.__init__"),
    "TextLineField": ("interaction", "TextLineField.__init__"),
    "Settings": ("settings", "Settings.__init__"),
    "get_choice_input": ("interaction", "get_choice_input"),
    "get_large_choice_input": ("interaction", "get_large_choice_input"),
    "get_form_input": ("interaction", "get_form_input"),
    "get_save_filename_input": ("interaction", "get_save_filename_input"),
    "get_text_line_input": ("interaction", "get_text_line_input"),
    "show_markdown_report": ("interaction", "show_markdown_report"),
    "show_message_box": ("interaction", "show_message_box"),
    "HighlightColorStyle": None,
    "HighlightStandardColor": None,
    "InstructionTextTokenType": None,
    "IntegerDisplayType": None,
    "TypeClass": None,
}


def _call_name(call: ast.Call) -> str | None:
    func = call.func
    if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) and func.value.id == "bn":
        return func.attr
    if (
        isinstance(func, ast.Attribute)
        and isinstance(func.value, ast.Attribute)
        and isinstance(func.value.value, ast.Name)
        and func.value.value.id == "bn"
    ):
        return f"{func.value.attr}.{func.attr}"
    return None


def test_plugin_call_sites_fit_the_real_signatures():
    seen = set()
    for tree in _plugin_trees():
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            called = _call_name(node)
            if called is None:
                continue
            assert called in _CALLS, f"bn.{called} is called but not checked against the real API"
            seen.add(called)
            target = _CALLS[called]
            if target is None:
                continue
            real = _real_parameters(*target)
            positional = len(node.args) - (1 if called.endswith("__init__") else 0)  # explicit self
            assert positional <= len(real), f"bn.{called} gets {positional} positional arguments, the API takes {real}"
            for keyword in node.keywords:
                assert keyword.arg in real, f"bn.{called} has no parameter {keyword.arg!r}"
    assert {"get_form_input", "get_choice_input", "show_message_box", "BackgroundTaskThread.__init__"} <= seen


def test_registration_uses_real_plugin_command_methods():
    from xref_inspector import plugin

    for method in plugin._REGISTRARS.values():
        assert _real_parameters("plugin", f"PluginCommand.{method}") == ["name", "description", "action", "is_valid"]


def test_query_metadata_raises_key_error_for_missing_keys():
    """Why ``load_ledger`` treats ``KeyError`` as "no record yet"."""
    func = _definition("binaryview", "BinaryView.query_metadata")
    raised = [
        node.exc.func.id
        for node in ast.walk(func)
        if isinstance(node, ast.Raise) and isinstance(node.exc, ast.Call) and isinstance(node.exc.func, ast.Name)
    ]
    assert "KeyError" in raised


def test_get_text_line_input_returns_bytes():
    """Why the plugin decodes the answer: the real function returns ``c_char_p.value``."""
    func = _definition("interaction", "get_text_line_input")
    assert not [node for node in ast.walk(func) if isinstance(node, ast.Attribute) and node.attr == "decode"]


def test_choice_labels_are_encoded_with_charmap():
    """Why the plugin makes choice labels Latin-1 safe."""
    for qualname in ("get_choice_input", "ChoiceField._fill_core_struct"):
        node = _definition("interaction", qualname)
        constants = {n.value for n in ast.walk(node) if isinstance(n, ast.Constant) and isinstance(n.value, str)}
        assert "charmap" in constants, qualname


# ----------------------------------------------------------------- binaryninjaui

UI_NAMES = ["UIContext", "activeContext", "contentActionHandler", "actionContext", "addrValid", "typeNames"]
"""Names plugin._cursor_state and the cursor helpers use from binaryninjaui."""


def _ui_binary() -> str | None:
    assert API is not None
    folder = os.path.join(os.path.dirname(API), "binaryninjaui")
    if not os.path.isdir(folder):
        return None
    for name in sorted(os.listdir(folder)):
        if name.startswith("binaryninjaui") and name.endswith((".pyd", ".so")):
            return os.path.join(folder, name)
    return None


def test_ui_names_used_by_the_plugin_exist_in_binaryninjaui():
    path = _ui_binary()
    if path is None:
        pytest.skip("binaryninjaui is not installed next to the API sources")
    with open(path, "rb") as handle:
        data = handle.read()
    missing = [name for name in UI_NAMES if name.encode() not in data]
    assert not missing, f"binaryninjaui lacks {missing}"


def test_ui_names_are_the_ones_the_plugin_uses():
    with open(os.path.join(ROOT, "xref_inspector", "plugin.py"), encoding="utf-8") as handle:
        source = handle.read()
    for name in UI_NAMES:
        assert name in source, name
