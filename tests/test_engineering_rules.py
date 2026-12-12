"""Static checks of the repository's engineering rules (no plugin code is executed)."""

from __future__ import annotations

import ast
import os
import re
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKAGE = os.path.join(ROOT, "xref_inspector")


def _python_files(base: str) -> list[str]:
    found = []
    for directory, subdirectories, files in os.walk(base):
        subdirectories[:] = [name for name in subdirectories if name not in ("__pycache__", ".pytest_cache")]
        found.extend(os.path.join(directory, name) for name in files if name.endswith(".py"))
    return sorted(found)


PACKAGE_FILES = [os.path.join(ROOT, "__init__.py")] + _python_files(PACKAGE)
CORE_FILES = _python_files(os.path.join(PACKAGE, "core"))
TEST_FILES = _python_files(os.path.join(ROOT, "tests"))
ADAPTER_FILES = {os.path.join(PACKAGE, "bn_adapter.py"), os.path.join(PACKAGE, "plugin.py")}


def _rel(path: str) -> str:
    return os.path.relpath(path, ROOT).replace(os.sep, "/")


def _tree(path: str) -> ast.Module:
    with open(path, encoding="utf-8") as handle:
        return ast.parse(handle.read(), filename=path)


def _imports(tree: ast.AST) -> list[tuple[int, str, list[str]]]:
    """(level, module, imported names) for every import statement."""
    result = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                result.append((0, alias.name, []))
        elif isinstance(node, ast.ImportFrom):
            result.append((node.level, node.module or "", [alias.name for alias in node.names]))
    return result


def test_file_lists_are_complete():
    names = {_rel(path) for path in PACKAGE_FILES}
    assert {
        "__init__.py",
        "xref_inspector/__init__.py",
        "xref_inspector/bn_adapter.py",
        "xref_inspector/plugin.py",
        "xref_inspector/core/__init__.py",
        "xref_inspector/core/models.py",
        "xref_inspector/core/classifier.py",
        "xref_inspector/core/enum_xref.py",
        "xref_inspector/core/filters.py",
        "xref_inspector/core/iltree.py",
        "xref_inspector/core/export.py",
        "xref_inspector/core/ledger.py",
        "xref_inspector/core/report.py",
        "xref_inspector/core/strictjson.py",
        "xref_inspector/core/errors.py",
        "xref_inspector/core/layout.py",
        "xref_inspector/core/enum_export.py",
    } <= names
    assert CORE_FILES and TEST_FILES


@pytest.mark.parametrize("path", CORE_FILES, ids=_rel)
def test_core_imports_only_the_standard_library(path):
    for level, module, _ in _imports(_tree(path)):
        if level:
            assert level == 1, f"{_rel(path)} imports outside the core package"
            continue
        top = module.split(".")[0]
        assert top != "binaryninja", f"{_rel(path)} imports binaryninja"
        assert top in sys.stdlib_module_names, f"{_rel(path)} imports non-stdlib {module}"


@pytest.mark.parametrize("path", PACKAGE_FILES, ids=_rel)
def test_package_imports_are_relative(path):
    for level, module, _ in _imports(_tree(path)):
        if level:
            continue
        top = module.split(".")[0]
        assert top != "xref_inspector", f"{_rel(path)} uses an absolute import of the package"
        if top in ("binaryninja", "binaryninjaui"):  # the Binary Ninja API and its UI half
            assert path in ADAPTER_FILES, f"{_rel(path)} must not import {top}"
        else:
            assert top in sys.stdlib_module_names, f"{_rel(path)} imports {module}"


def test_entry_point_matches_the_required_shape():
    tree = _tree(os.path.join(ROOT, "__init__.py"))
    (handler,) = [node for node in tree.body if isinstance(node, ast.Try)]
    first = handler.body[0]
    assert isinstance(first, ast.ImportFrom) and first.level == 1
    assert first.module == "xref_inspector.plugin"
    assert [(alias.name, alias.asname) for alias in first.names] == [("register", "_r")]
    call = handler.body[1]
    assert isinstance(call, ast.Expr) and isinstance(call.value, ast.Call) and call.value.func.id == "_r"
    (except_clause,) = handler.handlers
    assert [type(except_clause.type).__name__, except_clause.type.id] == ["Name", "ImportError"]
    assert except_clause.name == "_exc"
    # Only a missing Binary Ninja API is tolerated; any other ImportError is raised again.
    (guard,) = except_clause.body
    assert isinstance(guard, ast.If) and not guard.orelse
    names = {node.id for node in ast.walk(guard.test) if isinstance(node, ast.Name)}
    constants = {node.value for node in ast.walk(guard.test) if isinstance(node, ast.Constant)}
    assert "__package__" in names and "_exc" in names and "binaryninja" in constants
    assert len(guard.body) == 1 and isinstance(guard.body[0], ast.Raise) and guard.body[0].exc is None
    assert not handler.orelse and not handler.finalbody


def test_plugin_package_init_does_not_import_binaryninja():
    for level, module, _ in _imports(_tree(os.path.join(PACKAGE, "__init__.py"))):
        assert module.split(".")[0] != "binaryninja"


DANGEROUS_CALLS = {"eval", "exec", "compile", "__import__", "breakpoint", "input"}
DANGEROUS_MODULES = {
    "subprocess",
    "socket",
    "ssl",
    "urllib",
    "http",
    "ftplib",
    "smtplib",
    "telnetlib",
    "requests",
    "pickle",
    "marshal",
    "shelve",
    "ctypes",
    "multiprocessing",
    "webbrowser",
    "importlib",
    "asyncio",
}
DANGEROUS_OS = {"system", "popen", "spawnl", "spawnv", "execv", "execl", "startfile", "fork", "remove", "unlink", "rmdir", "removedirs"}


def _dangerous_os_name(name: str) -> bool:
    """``os.<name>`` runs a program, deletes a file or forks (every ``spawn*`` and ``exec*`` variant included)."""
    return name in DANGEROUS_OS or name.startswith(("spawn", "exec"))


def test_dangerous_os_names_cover_every_variant():
    for name in ("spawnle", "spawnvpe", "spawnlp", "execve", "execlp", "execvpe", "system", "unlink"):
        assert _dangerous_os_name(name), name
    for name in ("replace", "fdopen", "path", "getpid", "makedirs"):
        assert not _dangerous_os_name(name), name


@pytest.mark.parametrize("path", PACKAGE_FILES, ids=_rel)
def test_no_dynamic_code_processes_or_network(path):
    tree = _tree(path)
    for level, module, names in _imports(tree):
        assert level or module.split(".")[0] not in DANGEROUS_MODULES, f"{_rel(path)} imports {module}"
        if not level and module == "os":
            dangerous = [name for name in names if _dangerous_os_name(name)]
            assert not dangerous, f"{_rel(path)} imports os.{dangerous[0]}"
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name):
                assert func.id not in DANGEROUS_CALLS, f"{_rel(path)}:{node.lineno} calls {func.id}"
            if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) and func.value.id == "os":
                assert not _dangerous_os_name(func.attr), f"{_rel(path)}:{node.lineno} calls os.{func.attr}"


@pytest.mark.parametrize("path", CORE_FILES, ids=_rel)
def test_core_does_no_file_io(path):
    for node in ast.walk(_tree(path)):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id != "open", f"{_rel(path)}:{node.lineno} opens a file"


FILE_SYSTEM_MODULES = {"os", "pathlib", "shutil", "tempfile", "glob", "fileinput", "mmap", "zipfile", "tarfile", "gzip", "bz2", "lzma", "sqlite3", "dbm"}
IN_MEMORY_IO = {"StringIO", "BytesIO"}


@pytest.mark.parametrize("path", CORE_FILES, ids=_rel)
def test_core_does_not_reach_the_file_system(path):
    # The core works on strings and bytes only; files are read and written by the adapter and plugin layers.
    tree = _tree(path)
    for level, module, names in _imports(tree):
        if level:
            continue
        assert module.split(".")[0] not in FILE_SYSTEM_MODULES, f"{_rel(path)} imports {module}"
        if module == "io":
            assert set(names) <= IN_MEMORY_IO, f"{_rel(path)} imports {names} from io"
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "io":
            assert node.attr in IN_MEMORY_IO, f"{_rel(path)}:{node.lineno} uses io.{node.attr}"


# File deletion: the plugin deletes exactly one kind of file, the temporary file its own
# atomic write created, and only through this one allowlisted helper.
DELETION_ALLOWLIST = {("xref_inspector/plugin.py", "_discard_own_temporary")}
_DELETING_NAMES = {"unlink", "rmdir", "removedirs", "rmtree"}


def _calls_by_function(tree: ast.AST) -> list[tuple[str, ast.Call]]:
    """``(innermost enclosing function name, call)`` for every call (``""`` at module level)."""
    found: list[tuple[str, ast.Call]] = []

    def visit(node: ast.AST, owner: str) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                visit(child, child.name)
                continue
            if isinstance(child, ast.Call):
                found.append((owner, child))
            visit(child, owner)

    visit(tree, "")
    return found


def _deletes_a_file(call: ast.Call) -> bool:
    """``x.unlink()``, ``x.rmdir()``, ``shutil.rmtree()``, ``os.remove()`` and friends (``list.remove`` is not one)."""
    func = call.func
    if isinstance(func, ast.Attribute):
        if func.attr in _DELETING_NAMES:
            return True
        return func.attr == "remove" and isinstance(func.value, ast.Name) and func.value.id == "os"
    return isinstance(func, ast.Name) and func.id in _DELETING_NAMES


@pytest.mark.parametrize(
    "code, deletes",
    [
        ("os.remove(a)", True),
        ("pathlib.Path(a).unlink(missing_ok=True)", True),
        ("shutil.rmtree(a)", True),
        ("rmtree(a)", True),
        ("p.rmdir()", True),
        ("os.removedirs(a)", True),
        ("items.remove(a)", False),
        ("os.replace(a, b)", False),
        ("def f():\n    def g():\n        p.unlink()\n", True),
    ],
)
def test_deletion_detector(code, deletes):
    calls = _calls_by_function(ast.parse(code))
    assert any(_deletes_a_file(call) for _, call in calls) == deletes
    if code.startswith("def f"):
        assert [function for function, call in calls if _deletes_a_file(call)] == ["g"]  # the innermost function


@pytest.mark.parametrize("path", PACKAGE_FILES, ids=_rel)
def test_files_are_deleted_only_by_the_allowlisted_helper(path):
    for function, call in _calls_by_function(_tree(path)):
        if _deletes_a_file(call):
            assert (_rel(path), function) in DELETION_ALLOWLIST, f"{_rel(path)}:{call.lineno} deletes a file in {function or 'module code'}"


def test_the_deletion_helper_is_used_only_by_the_atomic_write():
    calls = _calls_by_function(_tree(os.path.join(PACKAGE, "plugin.py")))
    assert [function for function, call in calls if _deletes_a_file(call)] == ["_discard_own_temporary"]
    callers = [
        function
        for function, call in calls
        if isinstance(call.func, ast.Name) and call.func.id == "_discard_own_temporary"
    ]
    assert callers == ["_write_atomic"]
    for path in PACKAGE_FILES:
        if _rel(path) != "xref_inspector/plugin.py":
            with open(path, encoding="utf-8") as handle:
                assert "_discard_own_temporary" not in handle.read(), _rel(path)


_MUTABLE_CALLS = {"list", "dict", "set", "bytearray", "defaultdict", "OrderedDict", "Counter", "deque"}


def _is_mutable_value(node: ast.AST) -> bool:
    if isinstance(node, (ast.List, ast.Dict, ast.Set, ast.ListComp, ast.DictComp, ast.SetComp)):
        return True
    if isinstance(node, ast.Call):
        func = node.func
        name = func.id if isinstance(func, ast.Name) else func.attr if isinstance(func, ast.Attribute) else ""
        return name in _MUTABLE_CALLS or name == "maketrans"
    return False


@pytest.mark.parametrize("path", CORE_FILES, ids=_rel)
def test_core_has_no_global_mutable_state(path):
    tree = _tree(path)
    for node in tree.body:
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
            assert not _is_mutable_value(node.value), f"{_rel(path)}:{node.lineno} defines mutable module state"
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for inner in ast.walk(node):
                assert not isinstance(inner, ast.Global), f"{_rel(path)}:{inner.lineno} uses 'global'"
        if isinstance(node, ast.ClassDef):
            for statement in node.body:
                if isinstance(statement, (ast.Assign, ast.AnnAssign)) and statement.value is not None:
                    assert not _is_mutable_value(statement.value), f"{_rel(path)}:{statement.lineno} mutable class state"


@pytest.mark.parametrize("path", PACKAGE_FILES + TEST_FILES, ids=_rel)
def test_sources_parse_with_python_310_grammar(path):
    with open(path, encoding="utf-8") as handle:
        ast.parse(handle.read(), filename=path, feature_version=(3, 10))


NEWER_NAMES = {
    ("typing", "Self"),
    ("typing", "override"),
    ("typing", "Never"),
    ("typing", "LiteralString"),
    ("typing", "assert_never"),
    ("typing", "reveal_type"),
    ("typing", "TypeVarTuple"),
    ("typing", "Unpack"),
    ("typing", "ReadOnly"),
    ("typing", "TypeIs"),
    ("datetime", "UTC"),
    ("itertools", "batched"),
    ("enum", "StrEnum"),
    ("enum", "verify"),
    ("contextlib", "chdir"),
    ("hashlib", "file_digest"),
    ("asyncio", "TaskGroup"),
    ("warnings", "deprecated"),
}


@pytest.mark.parametrize("path", PACKAGE_FILES + TEST_FILES, ids=_rel)
def test_no_apis_newer_than_python_310(path):
    tree = _tree(path)
    for _, module, names in _imports(tree):
        assert module.split(".")[0] != "tomllib", f"{_rel(path)} imports tomllib"
        for name in names:
            assert (module, name) not in NEWER_NAMES, f"{_rel(path)} imports {module}.{name}"
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            assert (node.value.id, node.attr) not in NEWER_NAMES, f"{_rel(path)}:{node.lineno} uses {node.value.id}.{node.attr}"
        if isinstance(node, ast.Name):
            assert node.id not in {"ExceptionGroup", "BaseExceptionGroup"}, f"{_rel(path)}:{node.lineno}"
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            assert not getattr(node, "type_params", None), f"{_rel(path)}:{node.lineno} uses PEP 695 generics"
        assert type(node).__name__ not in {"TypeAlias", "TryStar"}, f"{_rel(path)}:{node.lineno}"


@pytest.mark.parametrize("path", PACKAGE_FILES + TEST_FILES, ids=_rel)
def test_modules_with_code_use_postponed_annotations(path):
    tree = _tree(path)
    has_code = any(isinstance(node, (ast.FunctionDef, ast.ClassDef)) for node in tree.body)
    if not has_code:
        return
    future = [
        node
        for node in tree.body
        if isinstance(node, ast.ImportFrom)
        and node.module == "__future__"
        and any(alias.name == "annotations" for alias in node.names)
    ]
    assert future, f"{_rel(path)} lacks 'from __future__ import annotations'"


def _repository_files() -> list[str]:
    found = []
    for directory, subdirectories, files in os.walk(ROOT):
        subdirectories[:] = [name for name in subdirectories if name not in ("__pycache__", ".pytest_cache", ".git")]
        found.extend(os.path.join(directory, name) for name in files if not name.endswith((".pyc", ".bndb")) and name != ".coverage")
    return sorted(found)


@pytest.mark.parametrize("path", _repository_files(), ids=_rel)
def test_files_are_ascii_without_invisible_characters(path):
    # Non-ASCII text in sources is written as escapes, so bidi overrides, zero-width
    # characters and line separators ("Trojan Source") cannot hide in the code.
    with open(path, "rb") as handle:
        data = handle.read()
    assert data.isascii(), f"{_rel(path)} contains non-ASCII bytes"
    assert b"\x00" not in data and b"\x1b" not in data, f"{_rel(path)} contains control characters"


# A drive letter followed by a users or tools folder, or a POSIX home directory.
_PERSONAL_PATH = re.compile(r"[A-Za-z]:[\\/]+(?:Users|Tools|Documents and Settings)[\\/]|/(?:home|Users)/[A-Za-z0-9_.-]+/", re.IGNORECASE)


def test_personal_path_detector():
    # The examples are assembled at run time so that this file does not contain them.
    drive, slash, users = "C" + ":", "/", "Us" + "ers"
    examples = (
        drive + slash + users + "/me/x",
        drive.lower() + "\\" + users.lower() + "\\me",
        drive + "\\\\" + users + "\\\\me",
        drive + slash + "Tools/x",
        slash + "home" + "/me/x",
        slash + users + "/me/x",
    )
    for text in examples:
        assert _PERSONAL_PATH.search(text), text
    for text in ("D:\\cases\\x\\a.exe", "/srv/cases/a.exe", "~/binaryninja/python", "Plugins > Manage Extensions"):
        assert not _PERSONAL_PATH.search(text), text


@pytest.mark.parametrize("path", _repository_files(), ids=_rel)
def test_no_personal_or_machine_paths(path):
    with open(path, "rb") as handle:
        text = handle.read().decode("ascii", "replace")
    match = _PERSONAL_PATH.search(text)
    assert match is None, f"{_rel(path)} contains the path {match.group(0)!r}"


def test_the_fake_api_is_the_one_under_test():
    import binaryninja

    assert getattr(binaryninja, "FAKE", False)
    assert os.path.abspath(binaryninja.__file__).startswith(os.path.join(ROOT, "tests", "fake_binaryninja"))
