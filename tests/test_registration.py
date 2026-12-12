"""The entry point must work under whatever folder name Binary Ninja uses for the plugin."""

from __future__ import annotations

import importlib.util
import os
import sys
import uuid

import binaryninja as bn
import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

EXPECTED_COMMANDS = {
    "Xref Inspector\\Show References Here": "address",
    "Xref Inspector\\Show References Here (Filter)...": "address",
    "Xref Inspector\\Show References to Selection": "range",
    "Xref Inspector\\Highlight References Here": "address",
    "Xref Inspector\\Clear Highlights Here": "address",
    "Xref Inspector\\Clear All Highlights": "global",
    "Xref Inspector\\Export References Here...": "address",
    "Xref Inspector\\Export References to Selection...": "range",
    "Xref Inspector\\Show Type Field References...": "global",
    "Xref Inspector\\Find Enum Member Uses...": "global",
    "Xref Inspector\\Find Enum Member Uses (Filter)...": "global",
    "Xref Inspector\\Export Enum Member Uses...": "global",
}


def _load_root(name: str):
    spec = importlib.util.spec_from_file_location(
        name, os.path.join(ROOT, "__init__.py"), submodule_search_locations=[ROOT]
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def package_name():
    name = "installed_" + uuid.uuid4().hex[:12]
    yield name
    for key in [key for key in sys.modules if key == name or key.startswith(name + ".")]:
        del sys.modules[key]


def _plugin(package_name: str):
    return sys.modules[f"{package_name}.xref_inspector.plugin"]


def test_registers_under_a_random_package_name(package_name):
    _load_root(package_name)
    registered = {entry["name"]: entry["kind"] for entry in bn.PluginCommand.registered}
    assert registered == EXPECTED_COMMANDS
    assert len(bn.PluginCommand.names()) == len(EXPECTED_COMMANDS)
    plugin = _plugin(package_name)
    assert plugin._REGISTERED is True
    assert bn.Settings.groups == {"xref_inspector": "Xref Inspector"}
    assert set(bn.Settings.schema) == {key for key, _ in plugin.SETTINGS}
    assert not bn.find_logs("warn") and not bn.find_logs("error")
    # the modules really live under the random name: nothing was hardcoded
    for module in ("plugin", "bn_adapter", "core.models", "core.classifier", "core.enum_xref", "core.filters"):
        assert f"{package_name}.xref_inspector.{module}" in sys.modules
    assert "xref_inspector.plugin" not in {key for key in sys.modules if key.startswith(package_name)}


def test_second_register_call_is_a_no_op(package_name):
    _load_root(package_name)
    plugin = _plugin(package_name)
    registered = list(bn.PluginCommand.registered)
    schema = dict(bn.Settings.schema)
    assert plugin.register() is False
    assert plugin.register() is False
    assert bn.PluginCommand.registered == registered
    assert bn.Settings.schema == schema


def test_two_installations_register_independently(package_name):
    _load_root(package_name)
    other = "installed_" + uuid.uuid4().hex[:12]
    try:
        _load_root(other)
        assert len(bn.PluginCommand.registered) == 2 * len(EXPECTED_COMMANDS)
        assert len(bn.Settings.schema) == len(_plugin(package_name).SETTINGS)  # settings are shared
    finally:
        for key in [key for key in sys.modules if key == other or key.startswith(other + ".")]:
            del sys.modules[key]


def test_missing_binaryninja_is_tolerated(package_name, monkeypatch):
    monkeypatch.setitem(sys.modules, "binaryninja", None)
    _load_root(package_name)  # the ImportError is swallowed by the entry point
    assert bn.PluginCommand.registered == []


def test_other_import_errors_are_raised(package_name, monkeypatch):
    # A broken module of the plugin itself must not leave an installed plugin without commands silently.
    monkeypatch.setitem(sys.modules, f"{package_name}.xref_inspector.core.enum_export", None)
    with pytest.raises(ImportError) as caught:
        _load_root(package_name)
    assert caught.value.name == f"{package_name}.xref_inspector.core.enum_export"
    assert bn.PluginCommand.registered == []


def test_registration_errors_are_logged_not_raised(package_name, monkeypatch):
    def refuse(*args):
        raise RuntimeError("registration refused")

    monkeypatch.setattr(bn.PluginCommand, "register", classmethod(lambda cls, *args: refuse()))
    monkeypatch.setattr(bn.Settings, "register_group", lambda self, *args: refuse())
    _load_root(package_name)
    names = bn.PluginCommand.names()
    assert all(EXPECTED_COMMANDS[name] != "global" for name in names) and len(names) == 7
    assert len(bn.find_logs("error", "registration refused")) == 6  # five global commands and the settings


class _HostileView:
    """Every attribute access fails, like a view whose file was closed underneath us."""

    def __getattr__(self, name):
        raise RuntimeError(f"view is gone ({name})")


def test_registered_callbacks_are_guarded(package_name, monkeypatch):
    _load_root(package_name)
    for entry in bn.PluginCommand.registered:
        assert hasattr(entry["action"], "__wrapped__"), entry["name"]
        assert hasattr(entry["is_valid"], "__wrapped__"), entry["name"]
        extra = {"address": (0x10,), "range": (0x10, 4), "global": ()}[entry["kind"]]
        assert entry["is_valid"](*((_HostileView(),) + extra if extra else (None,))) is False
        # a broken view degrades gracefully: nothing is raised
        entry["action"](_HostileView(), *extra)
    assert not bn.find_logs("error")
    # an unexpected exception inside a command is reported, never raised
    adapter = sys.modules[f"{package_name}.xref_inspector.bn_adapter"]
    monkeypatch.setattr(adapter, "resolve", lambda *args: (_ for _ in ()).throw(RuntimeError("unexpected")))
    bn.PluginCommand.find("Xref Inspector\\Show References Here")["action"](_HostileView(), 0x10)
    assert bn.find_logs("error", "unexpected")
    assert bn.message_boxes[-1]["text"] == "Xref Inspector failed: unexpected. See the log for details."


def test_registered_command_works_end_to_end(package_name, view):
    _load_root(package_name)
    main = view.add_function(0x401000, "main")
    store = bn.il("MLIL_STORE", ("dest", bn.const_ptr(0x404000, address=0x401010)), ("src", bn.const(1)), address=0x401010, text="[data_404000].d = 1")
    main.add_instruction(0x401010, mlil=store)
    view.add_code_ref(0x404000, main, 0x401010)
    command = bn.PluginCommand.find("Xref Inspector\\Show References Here")
    assert command["is_valid"](view, 0x404000) is True
    assert command["is_valid"](view, 0x900000) is False
    command["action"](view, 0x404000)
    assert "| [0x401010](binaryninja://?expr=0x401010) | main | WRITE |  | MLIL | `[data_404000].d = 1` |" in bn.reports[-1]["contents"]
