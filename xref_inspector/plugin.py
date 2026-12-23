"""Binary Ninja registration for Xref Inspector: settings and plugin commands."""

from __future__ import annotations

import functools
import json
import os
import pathlib
import re
import stat
import tempfile
import threading
import traceback
from dataclasses import dataclass
from typing import Any, Callable

import binaryninja as bn

from . import __version__
from . import bn_adapter as adapter
from .core.enum_export import dumps_enum_csv, dumps_enum_json
from .core.enum_filter import FORM_NAMES, MAX_ENUM_FILTER_TEXT, EnumFilter
from .core.enum_xref import FORMS, EnumMatcher, EnumScan, scan_enum_constants
from .core.errors import ParseError
from .core.export import MAX_RESULTS, Target, dumps_csv, dumps_csv_metadata, dumps_json
from .core.filters import (
    SORT_KEYS,
    XrefFilter,
    normalize_sort_key,
    parse_function_filter,
    parse_kind_names,
    parse_offset_filter,
    sort_xrefs,
    summarize,
)
from .core.ledger import COLOR_NAMES
from .core.models import ACCESS_KINDS, MAX_ADDRESS, AccessKind, clean_text, format_address
from .core.report import (
    EnumReport,
    XrefReport,
    plural,
    render_enum_markdown,
    render_enum_text,
    render_xref_markdown,
    render_xref_text,
)

__all__ = ["COMMANDS", "SETTINGS", "Options", "read_options", "register"]

TITLE = "Xref Inspector"
MENU = "Xref Inspector\\"
GENERATOR = (TITLE, __version__)
SETTINGS_GROUP = "xref_inspector"
KEY_KINDS = "xref_inspector.accessKinds"
KEY_SORT = "xref_inspector.sortKey"
KEY_INCLUDE_DATA = "xref_inspector.includeDataRefs"
KEY_MAX_REFS = "xref_inspector.maxReferences"
KEY_DATA_FLOW = "xref_inspector.useDataFlow"
KEY_FLAGS = "xref_inspector.flagDecomposition"
KEY_MAX_INSTRUCTIONS = "xref_inspector.maxEnumInstructions"
KEY_ENUM_IL = "xref_inspector.enumScanIL"
KEY_ENUM_DATA = "xref_inspector.enumScanData"
KEY_ENUM_COMPOSITES = "xref_inspector.enumComposites"

DEFAULT_MAX_REFS = 10_000
MAX_MAX_REFS = 100_000
DEFAULT_MAX_INSTRUCTIONS = 2_000_000
MIN_MAX_INSTRUCTIONS = 1_000
MAX_MAX_INSTRUCTIONS = 50_000_000
MAX_CHOICES = 1000
FLAG_MODES = {"auto": None, "always": True, "never": False}
NEWER_LEDGER_MESSAGE = (
    "The highlight record was written by a newer version of Xref Inspector; "
    "update Xref Inspector to add or clear highlights."
)

_UI_ONLY_SCOPES = ["SettingsProjectScope", "SettingsResourceScope"]

SETTINGS: tuple[tuple[str, dict[str, Any]], ...] = (
    (
        KEY_KINDS,
        {
            "title": "Access Kinds Shown",
            "type": "array",
            "elementType": "string",
            "enum": [kind.value for kind in ACCESS_KINDS],
            "enumDescriptions": [
                "Memory at the address is read.",
                "Memory at the address is written.",
                "The address is used as a value (assigned, passed, compared or stored).",
                "The address is the destination of a call, tail call or jump.",
                "The use could not be classified (shown with the IL or disassembly text).",
            ],
            "default": [kind.value for kind in ACCESS_KINDS],
            "description": "Access kinds listed by Show References Here and colored by Highlight References "
            "Here. Exports write every kind, except exports started from the filter dialog, which write the rows "
            "the filter selects.",
            "ignore": _UI_ONLY_SCOPES,
        },
    ),
    (
        KEY_SORT,
        {
            "title": "Sort Order",
            "type": "string",
            "enum": list(SORT_KEYS),
            "enumDescriptions": [
                "By referencing address.",
                "By containing function name, then address.",
                "By access kind, then address.",
                "By IL text, then address.",
            ],
            "default": "address",
            "description": "Order of the rows in reports and exports.",
            "ignore": _UI_ONLY_SCOPES,
        },
    ),
    (
        KEY_INCLUDE_DATA,
        {
            "title": "Include Data References",
            "type": "boolean",
            "default": True,
            "description": "Also list pointers to the target stored in data (reported as ADDR_TAKEN).",
            "ignore": _UI_ONLY_SCOPES,
        },
    ),
    (
        KEY_MAX_REFS,
        {
            "title": "Maximum References",
            "type": "number",
            "default": DEFAULT_MAX_REFS,
            "minValue": 1,
            "maxValue": MAX_MAX_REFS,
            "description": "A search stops after this many reference sites; the report and the export say so.",
            "ignore": _UI_ONLY_SCOPES,
        },
    ),
    (
        KEY_DATA_FLOW,
        {
            "title": "Resolve Addresses Through Data Flow",
            "type": "boolean",
            "default": True,
            "description": "When the IL at a reference has no constant in the target, use the values Binary Ninja's "
            "data flow knows (addresses built by adrp/add, lui/addiu, auipc/addi, lis/addi, $gp- or ebx-relative "
            "accesses) to classify it.",
            "ignore": _UI_ONLY_SCOPES,
        },
    ),
    (
        KEY_FLAGS,
        {
            "title": "Flag Decomposition",
            "type": "string",
            "enum": list(FLAG_MODES),
            "enumDescriptions": [
                "Decompose constants for enumerations that look like bit flags.",
                "Always decompose constants into OR-ed members.",
                "Only report constants equal to the member value.",
            ],
            "default": "auto",
            "description": "How Find Enum Member Uses treats constants that are an OR of several members.",
            "ignore": _UI_ONLY_SCOPES,
        },
    ),
    (
        KEY_MAX_INSTRUCTIONS,
        {
            "title": "Maximum Instructions per Enum Search",
            "type": "number",
            "default": DEFAULT_MAX_INSTRUCTIONS,
            "minValue": MIN_MAX_INSTRUCTIONS,
            "maxValue": MAX_MAX_INSTRUCTIONS,
            "description": "Find Enum Member Uses stops after reading this many instructions; the report says so.",
            "ignore": _UI_ONLY_SCOPES,
        },
    ),
    (
        KEY_ENUM_IL,
        {
            "title": "Enum Search Reads IL",
            "type": "boolean",
            "default": True,
            "description": "Find Enum Member Uses also reads the MLIL (constants built by several instructions, "
            "masks that clear flags, bit tests) and the case values of HLIL switches.",
            "ignore": _UI_ONLY_SCOPES,
        },
    ),
    (
        KEY_ENUM_DATA,
        {
            "title": "Enum Search Reads Data Variables",
            "type": "boolean",
            "default": True,
            "description": "Find Enum Member Uses also reads data variables whose type contains the enumeration.",
            "ignore": _UI_ONLY_SCOPES,
        },
    ),
    (
        KEY_ENUM_COMPOSITES,
        {
            "title": "Enum Search Includes Composite Members",
            "type": "boolean",
            "default": True,
            "description": "For flag enumerations, also report constants equal to another member that contains the "
            "searched flag (PROT_RW for PROT_READ), marked 'through another member'.",
            "ignore": _UI_ONLY_SCOPES,
        },
    ),
)

_SETTING_TITLES = {key: properties["title"] for key, properties in SETTINGS}

_REGISTERED = False
_REGISTER_LOCK = threading.Lock()
_LEDGER_LOCK = threading.Lock()


# ------------------------------------------------------------------- helpers


def _safe(func: Callable[[], Any], default: Any = None) -> Any:
    try:
        return func()
    except Exception:
        return default


def _ui() -> bool:
    return bool(_safe(bn.core_ui_enabled, False))


def _on_main_thread(func: Callable[[], Any]) -> None:
    runner = getattr(bn, "execute_on_main_thread", None)
    if _ui() and callable(runner):
        runner(func)
    else:
        func()


def _message(text: str, *, error: bool = False) -> None:
    """Log ``text`` and, in the UI, also show it in a message box."""
    (adapter.log_error if error else adapter.log_info)(text)
    if _ui():
        icon = bn.MessageBoxIcon.ErrorIcon if error else bn.MessageBoxIcon.InformationIcon
        _on_main_thread(lambda: bn.show_message_box(TITLE, text, bn.MessageBoxButtonSet.OKButtonSet, icon))


def _confirm(text: str) -> bool:
    """Ask a yes/no question in the UI (headless: yes)."""
    if not _ui():
        return True
    answer = _safe(
        lambda: bn.show_message_box(TITLE, text, bn.MessageBoxButtonSet.YesNoButtonSet, bn.MessageBoxIcon.QuestionIcon)
    )
    return answer == bn.MessageBoxButtonResult.YesButton


def _report_exception(exc: BaseException) -> None:
    adapter.log_error(f"{TITLE} failed: {exc}\n{traceback.format_exc()}")
    _message(f"{TITLE} failed: {clean_text(str(exc), 300)}. See the log for details.", error=True)


def _show_report(bv: Any, title: str, markdown: str, plaintext: str) -> None:
    if not _ui():
        adapter.log_info(plaintext)
        return

    def show() -> None:
        viewer = _safe(lambda: getattr(bv, "show_markdown_report"))
        if callable(viewer):
            viewer(title, markdown, plaintext)
        else:
            bn.show_markdown_report(title, markdown, plaintext)

    _on_main_thread(show)


def _as_text(value: object) -> str | None:
    if value is None:
        return None
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", errors="replace")
    return str(value)


def _choice_label(text: str) -> str:
    # get_choice_input encodes its choices with the 'charmap' (Latin-1) codec.
    return text.encode("latin-1", errors="replace").decode("latin-1")


def _ask_choice(prompt: str, labels: list[str]) -> int | None:
    index = bn.get_choice_input(prompt, TITLE, [_choice_label(label) for label in labels])
    if index is None:
        return None
    try:
        index = int(index)
    except (TypeError, ValueError):
        return None
    return index if 0 <= index < len(labels) else None


def _ask_text(prompt: str) -> str | None:
    return _as_text(bn.get_text_line_input(prompt, TITLE))


def _ask_save(prompt: str, extension: str, default_name: str) -> str | None:
    path = _as_text(bn.get_save_filename_input(prompt, extension, default_name))
    return path or None


def _is_address(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= MAX_ADDRESS


def _setting_ref(key: str) -> str:
    """How the user finds a setting: ``Settings > Xref Inspector > Title (key)``."""
    return f"Settings > {TITLE} > {_SETTING_TITLES.get(key, key)} ({key})"


def _size_text(length: int) -> str:
    return plural(length, "byte")


# ------------------------------------------------------------------ settings


@dataclass(frozen=True)
class Options:
    kinds: frozenset[AccessKind] = frozenset(ACCESS_KINDS)
    sort_key: str = "address"
    include_data: bool = True
    max_refs: int = DEFAULT_MAX_REFS
    flags: bool | None = None
    max_instructions: int = DEFAULT_MAX_INSTRUCTIONS
    data_flow: bool = True
    enum_il: bool = True
    enum_data: bool = True
    enum_composites: bool = True


def _setting(settings: Any, getter: str, key: str, default: Any) -> Any:
    if settings is None or not _safe(lambda: settings.contains(key), False):
        return default
    return _safe(lambda: getattr(settings, getter)(key), default)


def _bounded(value: object, low: int, high: int, default: int) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < low:
        return default
    return min(value, high)


def read_options() -> Options:
    """The current settings; missing or invalid values fall back to the defaults."""
    settings = _safe(bn.Settings)
    kinds = frozenset(ACCESS_KINDS)
    names = _setting(settings, "get_string_list", KEY_KINDS, None)
    if isinstance(names, (list, tuple)):
        kinds, rejected = parse_kind_names(names)
        if rejected:
            adapter.log_warn(f"ignoring unknown access kinds in {KEY_KINDS}: {', '.join(rejected)}")
    sort_key = "address"
    raw_sort = _setting(settings, "get_string", KEY_SORT, "address")
    try:
        sort_key = normalize_sort_key(raw_sort)
    except ValueError:
        adapter.log_warn(f"ignoring unknown sort order in {KEY_SORT}")
    include_data = bool(_setting(settings, "get_bool", KEY_INCLUDE_DATA, True))
    max_refs = _bounded(_setting(settings, "get_integer", KEY_MAX_REFS, DEFAULT_MAX_REFS), 1, MAX_MAX_REFS, DEFAULT_MAX_REFS)
    flag_mode = _setting(settings, "get_string", KEY_FLAGS, "auto")
    flags = FLAG_MODES.get(flag_mode.strip().lower() if isinstance(flag_mode, str) else "auto")
    max_instructions = _bounded(
        _setting(settings, "get_integer", KEY_MAX_INSTRUCTIONS, DEFAULT_MAX_INSTRUCTIONS),
        MIN_MAX_INSTRUCTIONS,
        MAX_MAX_INSTRUCTIONS,
        DEFAULT_MAX_INSTRUCTIONS,
    )
    return Options(
        kinds,
        sort_key,
        include_data,
        max_refs,
        flags,
        max_instructions,
        bool(_setting(settings, "get_bool", KEY_DATA_FLOW, True)),
        bool(_setting(settings, "get_bool", KEY_ENUM_IL, True)),
        bool(_setting(settings, "get_bool", KEY_ENUM_DATA, True)),
        bool(_setting(settings, "get_bool", KEY_ENUM_COMPOSITES, True)),
    )


def _register_settings() -> None:
    settings = bn.Settings()
    settings.register_group(SETTINGS_GROUP, TITLE)
    for key, properties in SETTINGS:
        if _safe(lambda: settings.contains(key), False):
            continue
        if not settings.register_setting(key, json.dumps(properties)):
            adapter.log_warn(f"could not register setting {key}")


# -------------------------------------------------------------- background work


class _Task(bn.BackgroundTaskThread):  # type: ignore[misc]
    """Runs ``work(task)`` in a cancellable background task and reports any exception."""

    def __init__(self, text: str, work: Callable[[_Task], None]) -> None:
        bn.BackgroundTaskThread.__init__(self, text, True)
        self._work = work

    def report(self, text: str) -> None:
        self.progress = text

    def is_cancelled(self) -> bool:
        return bool(self.cancelled)

    def run(self) -> None:
        try:
            self._work(self)
        except Exception as exc:
            _report_exception(exc)


def _collection_notes(collection: adapter.Collection, options: Options) -> list[str]:
    notes = []
    if collection.truncated:
        notes.append(f"The search stopped after {collection.max_refs or options.max_refs} reference sites ({_setting_ref(KEY_MAX_REFS)}).")
    if collection.cancelled:
        notes.append("The search was cancelled; the results are incomplete.")
    if collection.data_skipped:
        notes.append(
            "Data references were not searched because the search stopped early; "
            "pointers to the target in data may exist."
        )
    if collection.unresolved:
        note = (
            f"UNKNOWN rows include {plural(collection.unresolved, 'code reference')} whose IL had nothing that "
            "matched the target; they show the disassembly."
        )
        if not collection.data_flow and not collection.target.is_type_field:
            note += f" Turning on {_setting_ref(KEY_DATA_FLOW)} may resolve them."
        notes.append(note)
    if collection.data_flow_sites:
        notes.append(
            f"{plural(collection.data_flow_sites, 'reference was', 'references were')} resolved through data flow "
            "(IL column 'MLIL data flow' or 'LLIL data flow')."
        )
    if collection.pruned:
        notes.append(
            f"{plural(collection.pruned, 'reference')} had IL too large to search completely; "
            "their rows may be incomplete."
        )
    if collection.errors:
        notes.append(f"{plural(collection.errors, 'reference')} could not be read.")
    if not collection.include_data and not collection.target.is_type_field:
        notes.append(f"Data references are not included ({_setting_ref(KEY_INCLUDE_DATA)}).")
    return notes


def _warn_incomplete(collection: adapter.Collection, options: Options) -> None:
    """Log at warn level what a stopped search left out (once per search)."""
    name = collection.target.name
    if collection.truncated:
        adapter.log_warn(
            f"the search for references to {name} stopped after {collection.max_refs or options.max_refs} reference "
            f"sites ({KEY_MAX_REFS}); there may be more"
        )
    if collection.data_skipped:
        adapter.log_warn(f"data references to {name} were not searched because the search stopped early")


def _sorted(collection: adapter.Collection, results: list, options: Options) -> list:
    return sort_xrefs(results, options.sort_key, names=collection.names)


def _present(
    bv: Any,
    collection: adapter.Collection,
    options: Options,
    xfilter: XrefFilter,
    extra_notes: tuple[str, ...] = (),
    empty_hint: str = "",
) -> None:
    shown = _sorted(collection, xfilter.apply(collection.results), options)
    notes = list(extra_notes) + _collection_notes(collection, options)
    if not collection.results and empty_hint:
        notes.append(empty_hint)
    report = XrefReport(
        target=collection.target,
        results=tuple(shown),
        counts=summarize(collection.results),
        kinds=xfilter.kinds,
        functions=xfilter.function_labels,
        names=dict(collection.names),
        notes=tuple(notes),
        filters=tuple(line for line in xfilter.describe() if not line.startswith(("Access kinds shown:", "Functions:"))),
        code_sites=collection.code_sites,
        data_sites=collection.data_sites,
        incomplete=collection.truncated or collection.cancelled,
    )
    title = f"{TITLE}: {collection.target.name}"
    _show_report(bv, title, render_xref_markdown(report), render_xref_text(report))


def _kind_counts(counts: dict[AccessKind, int]) -> str:
    return ", ".join(f"{kind.value} ({COLOR_NAMES[kind]}) {counts.get(kind, 0)}" for kind in ACCESS_KINDS)


def _highlight(bv: Any, collection: adapter.Collection, options: Options, xfilter: XrefFilter, extra_notes: tuple[str, ...], empty_hint: str) -> None:
    target = collection.target
    results = xfilter.apply(collection.results)
    notes = list(extra_notes) + _collection_notes(collection, options)
    if not collection.results:
        parts = [f"No references to {target.name} were found; nothing was highlighted."]
        if empty_hint:
            parts.append(empty_hint)
        _message(" ".join(parts + notes))
        return
    with _LEDGER_LOCK:
        try:
            ledger, warning = adapter.load_ledger(bv)
        except adapter.LedgerReadOnly:
            _message(NEWER_LEDGER_MESSAGE, error=True)
            return
        if warning:
            adapter.log_warn(warning)
        outcome = adapter.apply_highlights(bv, results, ledger, collection.archs)
        adapter.save_ledger(bv, outcome.ledger)
    parts = [
        f"Highlighted {plural(outcome.applied, 'instruction')} referencing {target.name}: "
        f"{_kind_counts(outcome.applied_by_kind)}."
    ]
    if len(results) < len(collection.results):
        parts.append(f"{plural(len(collection.results) - len(results), 'row')} did not match the access kinds or filter.")
    if outcome.data_pointers:
        parts.append(f"{plural(outcome.data_pointers, 'pointer')} in data {'is' if outcome.data_pointers == 1 else 'are'} not highlighted (not code).")
    if outcome.foreign:
        parts.append(f"Left {plural(outcome.foreign, 'instruction')} with an existing highlight unchanged.")
    if outcome.over_limit:
        parts.append(
            f"{outcome.over_limit} not highlighted: the highlight record is full. Run {TITLE} > Clear All Highlights "
            "(or Clear Highlights Here) to free it."
        )
    if outcome.failed:
        parts.append(f"{outcome.failed} could not be highlighted.")
    _message(" ".join(parts + notes))


_FORMATS = {"json": ("JSON", ".json", "JSON (*.json)"), "csv": ("CSV", ".csv", "CSV (*.csv)")}


def _file_stem(target: Target) -> str:
    name = re.sub(r"[^A-Za-z0-9_.-]+", "_", target.name)[:64].strip("._-")
    if target.is_type_field:
        return f"xrefs_{name or 'field'}"
    return f"xrefs_{name}_{target.start:x}" if name else f"xrefs_{target.start:x}"


def _with_extension(path: str, extension: str) -> str:
    """``path`` with ``extension`` added when it has none or has the other export format's extension."""
    current = os.path.splitext(path)[1].lower()
    if not current:
        return path + extension
    if current in (".json", ".csv") and current != extension:
        return path + extension
    return path


def _ask_export_path(target: Target, fmt: str) -> str | None:
    label, extension, file_filter = _FORMATS[fmt]
    typed = _ask_save(f"Export references to {target.name} as {label}", file_filter, _file_stem(target) + extension)
    if typed is None:
        return None
    path = _with_extension(typed, extension)
    if path != typed and os.path.exists(path):
        if not _confirm(f"{path} already exists. Replace it?"):
            return None
    # The save dialog asked about the CSV file only; its sidecar may exist on its own.
    if (
        fmt == "csv"
        and os.path.exists(path + ".meta.json")
        and not os.path.exists(path)
        and not _confirm(f"{path}.meta.json already exists. Replace it?")
    ):
        return None
    return path


_TEMP_PREFIX = ".xref_inspector_"
_TEMP_SUFFIX = ".tmp"


def _discard_own_temporary(temporary: str, directory: str) -> None:
    """Delete the temporary file that :func:`_write_atomic` created a moment ago, and nothing else.

    File-deletion allowlist: this is the only place where Xref Inspector deletes a
    file (``tests/test_engineering_rules.py`` enforces that). It is called only by
    ``_write_atomic``, after a failed write, with the path ``tempfile.mkstemp``
    returned to that same call. As a safeguard it also refuses any path that is not
    a ``.xref_inspector_*.tmp`` file directly inside ``directory``. Exported files
    and every other file are never deleted.
    """
    name = os.path.basename(temporary)
    inside = os.path.normcase(os.path.dirname(os.path.abspath(temporary))) == os.path.normcase(os.path.abspath(directory))
    if not (inside and name.startswith(_TEMP_PREFIX) and name.endswith(_TEMP_SUFFIX)):
        return
    try:
        pathlib.Path(temporary).unlink(missing_ok=True)
    except OSError as exc:
        adapter.log_warn(f"could not remove the temporary file {temporary}: {exc}")


_UMASK_LOCK = threading.Lock()


def _current_umask() -> int:
    """The process umask (read by setting it and restoring it at once).

    The value set for that moment is the most restrictive one, so a file another
    thread happens to create in between is never more accessible than intended.
    """
    with _UMASK_LOCK:
        mask = os.umask(0o077)
        os.umask(mask)
    return mask


def _export_mode(path: str) -> int | None:
    """Permission bits for a file written to ``path``: those of the file it replaces, else ``0o666`` less the umask.

    ``None`` on Windows, where ``tempfile.mkstemp``'s file already has the usual access.
    """
    if os.name == "nt":
        return None
    try:
        return stat.S_IMODE(os.stat(path).st_mode)
    except OSError:
        return 0o666 & ~_current_umask()


def _write_atomic(path: str, text: str) -> None:
    """Write ``text`` to ``path`` through a temporary file in the same directory, so a failure leaves no partial file.

    ``tempfile.mkstemp`` creates the temporary file with mode ``0o600``; it gets the
    mode of the file it replaces (or the umask default) before it takes its place.
    That permission change is best-effort: a file system that refuses it (some
    network or FUSE mounts) still gets the export, with the temporary file's mode.
    """
    directory = os.path.dirname(os.path.abspath(path))
    handle, temporary = tempfile.mkstemp(prefix=_TEMP_PREFIX, suffix=_TEMP_SUFFIX, dir=directory)
    try:
        with os.fdopen(handle, "w", encoding="utf-8", newline="") as stream:
            stream.write(text)
        mode = _export_mode(path)
        if mode is not None:
            try:
                os.chmod(temporary, mode)
            except OSError as exc:
                adapter.log_warn(f"could not set the permissions of {path}: {exc}")
        os.replace(temporary, path)
    except BaseException:
        _discard_own_temporary(temporary, directory)
        raise


def _export(
    bv: Any,
    collection: adapter.Collection,
    options: Options,
    xfilter: XrefFilter,
    fmt: str,
    path: str,
    extra_notes: tuple[str, ...],
    progress: Callable[[str], None] | None = None,
    cancelled: Callable[[], bool] | None = None,
) -> None:
    target = collection.target
    if collection.cancelled and not _confirm(
        f"The search for references to {target.name} was cancelled. Write the partial results to {path}? "
        "The file will be marked incomplete."
    ):
        _message("The search was cancelled; nothing was written.")
        return
    filtered = xfilter.active
    results = _sorted(collection, xfilter.apply(collection.results) if filtered else collection.results, options)
    search = adapter.search_info(collection, tuple(xfilter.describe()))
    # The user chose to write a cancelled search: its (sticky) cancel flag must not also stop the hashing.
    hash_cancel = None if collection.cancelled else cancelled
    binary, hash_stopped = adapter.describe_binary(bv, progress=progress, cancelled=hash_cancel)
    written = [path]
    if fmt == "json":
        _write_atomic(path, dumps_json(results, target=target, names=collection.names, search=search, binary=binary, generator=GENERATOR))
    else:
        sidecar = path + ".meta.json"
        _write_atomic(path, dumps_csv(results, names=collection.names))
        _write_atomic(sidecar, dumps_csv_metadata(len(results), target=target, search=search, binary=binary, generator=GENERATOR))
        written.append(sidecar)
    count = min(len(results), MAX_RESULTS)
    parts = [f"Exported {plural(count, 'reference')} to {path}."]
    if fmt == "csv":
        parts.append(f"The search details are in {written[1]}.")
    if filtered:
        parts.append(f"Only the rows matching the filter were written ({plural(len(collection.results), 'row')} found).")
    if len(results) > MAX_RESULTS:
        parts.append(f"Only the first {MAX_RESULTS} rows were written; the file says so.")
    if not search.complete or len(results) > MAX_RESULTS:
        parts.append("The file is marked incomplete.")
    if hash_stopped:
        parts.append("Hashing the file was cancelled, so its SHA-256 (binary.sha256) is empty.")
    parts += list(extra_notes) + _collection_notes(collection, options)
    _message(" ".join(parts))


def _run(
    bv: Any,
    target: Target,
    options: Options,
    output: str,
    *,
    xfilter: XrefFilter | None = None,
    notes: tuple[str, ...] = (),
    empty_hint: str = "",
    path: str = "",
    field: adapter.TypeField | None = None,
) -> None:
    """Collect the references to ``target`` in a background task, then report, highlight, clear or export them.

    With ``field`` the target is that structure member, and its accesses through
    any pointer are collected (``target`` is then ``field.target``).
    """
    chosen = xfilter if xfilter is not None else (XrefFilter(kinds=options.kinds) if output in ("report", "highlight") else XrefFilter())

    def collect(task: _Task) -> adapter.Collection:
        if field is not None:
            return adapter.collect_type_field_xrefs(
                bv,
                field.type_name,
                field.member,
                field.offset,
                field.width,
                type_key=field.type_key,
                max_refs=options.max_refs,
                progress=task.report,
                cancelled=task.is_cancelled,
            )
        return adapter.collect_xrefs(
            bv,
            target,
            include_data=options.include_data and output != "clear",  # pointers in data are never highlighted
            max_refs=options.max_refs,
            data_flow=options.data_flow,
            progress=task.report,
            cancelled=task.is_cancelled,
        )

    def work(task: _Task) -> None:
        collection = collect(task)
        _warn_incomplete(collection, options)
        if output == "report":
            _present(bv, collection, options, chosen, notes, empty_hint)
        elif output == "highlight":
            _highlight(bv, collection, options, chosen, notes, empty_hint)
        elif output == "clear":
            if collection.cancelled:
                _message("The search was cancelled; no highlight was cleared.")
                return
            _clear(bv, {(result.func_addr, result.addr) for result in collection.results if result.in_function}, collection.target)
        else:
            _export(bv, collection, options, chosen, output, path, notes, task.report, task.is_cancelled)

    verb = {
        "report": "references to",
        "highlight": "highlighting references to",
        "clear": "clearing highlights of",
    }.get(output, "exporting references to")
    _Task(f"{TITLE}: {verb} {target.name}", work).start()


# ---------------------------------------------------------- target choice


_ADDRESS_TOKENS = frozenset(
    {
        "CodeSymbolToken",
        "DataSymbolToken",
        "PossibleAddressToken",
        "ImportToken",
        "ExternalSymbolToken",
        "IndirectImportToken",
        "IntegerToken",
    }
)
_FIELD_TOKENS = frozenset({"FieldNameToken", "StructOffsetToken"})


def _cursor_state() -> Any:
    """The highlighted-token state of the active view in the UI (``None`` headless or without a valid token)."""
    if not _ui():
        return None
    try:
        import binaryninjaui  # only importable inside the Binary Ninja UI
    except Exception:
        return None
    context = _safe(lambda: binaryninjaui.UIContext.activeContext())
    handler = _safe(lambda: context.contentActionHandler()) if context is not None else None
    action_context = _safe(lambda: handler.actionContext()) if handler is not None else None
    state = _safe(lambda: action_context.token) if action_context is not None else None
    if state is None or not _safe(lambda: bool(state.valid), False):
        return None
    return state


def _cursor_token(state: Any) -> tuple[Any, str]:
    token = _safe(lambda: state.token)
    return token, adapter._token_type_name(token) if token is not None else ""


def _cursor_address(bv: Any, here: int) -> int | None:
    """Address of the token under the cursor in the UI, when it is not ``here`` (an operand like ``data_404000``)."""
    state = _cursor_state()
    if state is None:
        return None
    candidates = []
    if _safe(lambda: bool(state.addrValid), False):
        candidates.append(_safe(lambda: state.addr))
    token, token_type = _cursor_token(state)
    if token_type in _ADDRESS_TOKENS:
        candidates.append(_safe(lambda: token.value))
    for value in candidates:
        if _is_address(value) and value != here and _safe(lambda: bool(bv.is_valid_offset(value)), False):
            return value
    return None


def _cursor_fields(bv: Any, here: int) -> list[adapter.TypeField]:
    """The structure members a field token under the cursor (``p->timeout``, ``obj.field``) stands for."""
    state = _cursor_state()
    if state is None:
        return []
    token, token_type = _cursor_token(state)
    if token_type not in _FIELD_TOKENS:
        return []
    names = _safe(lambda: token.typeNames) or _safe(lambda: state.typeNames)
    found = _safe(
        lambda: adapter.cursor_type_fields(
            bv,
            here,
            names,
            _safe(lambda: token.value),
            _safe(lambda: token.text),
            offset_token=token_type == "StructOffsetToken",
            size=_safe(lambda: token.size),
        ),
        [],
    )
    return list(found or [])


def _describe_target(target: Target) -> str:
    return f"{target.name} ({format_address(target.start)}, {_size_text(target.length)})"


def _describe_field(type_field: adapter.TypeField) -> str:
    return f"{type_field.target.name} (offset {format_address(type_field.offset)}, {_size_text(max(1, type_field.width))})"


def _type_field_hint(name: str) -> str:
    return (
        f"Binary Ninja records no code references to {name}. They exist once code accesses the member "
        "through a pointer typed as the structure (retype the variables and let analysis finish)."
    )


def _instruction_hint(bv: Any, addr: int) -> str:
    funcs = _safe(lambda: list(bv.get_functions_containing(addr)), []) or []
    where = f" in {adapter.function_name(funcs[0])}" if funcs else ""
    return (
        f"The target is the instruction at {format_address(addr)}{where}, and nothing references it. "
        "To list the references to a variable or function, put the cursor on it (or on its name in the "
        "instruction) and run the command again."
    )


@dataclass(frozen=True)
class _Choice:
    target: Target
    notes: tuple[str, ...] = ()
    empty_hint: str = ""
    field: adapter.TypeField | None = None
    """Set when the target is a member of a structure type (searched through any pointer)."""


def _field_choice(type_field: adapter.TypeField, notes: tuple[str, ...] = ()) -> _Choice:
    return _Choice(type_field.target, notes, _type_field_hint(type_field.target.name), type_field)


def _choose_with_fields(addr: int, resolution: adapter.Resolution, fields: list[adapter.TypeField]) -> _Choice | None:
    """The cursor is on a field token: the type field, or (asked) what else the position stands for."""
    notes = resolution.notes
    options = [(f"Accesses to {_describe_field(item)} through any pointer", _field_choice(item, notes)) for item in fields]
    if resolution.variable is not None:
        if resolution.field is not None:
            options.append((f"Only the field {_describe_target(resolution.field)} of this variable", _Choice(resolution.field, notes)))
        options.append((f"The whole variable {_describe_target(resolution.variable)}", _Choice(resolution.variable, notes)))
    else:
        options += [(f"References to {_describe_target(candidate)}", _Choice(candidate, notes)) for candidate in resolution.referenced]
    if len(options) == 1:
        return options[0][1]
    prompt = f"The cursor is on the field {fields[0].target.name} at {format_address(addr)}. Show:"
    index = _ask_choice(prompt, [label for label, _ in options])
    return None if index is None else options[index][1]


def _operand_choice(bv: Any, addr: int, resolution: adapter.Resolution, operand: int) -> _Choice:
    """The cursor is on an operand naming another address: that address (or the item containing it)."""
    notes = resolution.notes
    target = next((item for item in resolution.referenced if item.start <= operand < item.end), None)
    if target is None:
        target = adapter.resolve_target(bv, operand)
        notes += (f"The cursor is on the operand {target.name}; showing the references to it.",)
    if resolution.function is not None:
        notes += (
            f"The cursor is on an operand of the first instruction of {resolution.function.name}, so the target is "
            f"{target.name}. For the references to {resolution.function.name} itself, put the cursor on its name "
            "or on the address.",
        )
    return _Choice(target, notes)


def _function_start_choice(resolution: adapter.Resolution) -> _Choice:
    function = resolution.function
    assert function is not None
    notes = resolution.notes
    if resolution.referenced:
        names = ", ".join(candidate.name for candidate in resolution.referenced[:8])
        notes += (
            f"The cursor is at the start of {function.name}, so the target is the function. Its first instruction "
            f"also references {names}; to inspect that, put the cursor on the operand and run the command again.",
        )
    return _Choice(function, notes)


def _choose_target(bv: Any, addr: int) -> _Choice | None:
    """The target for an address command, asking when the cursor position is ambiguous (``None``: cancelled).

    In the UI the token under the cursor decides first: a field token
    (``p->timeout``) offers the structure member through any pointer, and an
    operand naming another address (``data_404000``, ``sub_401000``, also in the
    first instruction of a function) selects that address.
    """
    resolution = adapter.resolve(bv, addr)
    notes = resolution.notes
    fields = _cursor_fields(bv, addr)
    if fields:
        return _choose_with_fields(addr, resolution, fields)
    if resolution.instruction is not None or resolution.function is not None:
        operand = _cursor_address(bv, addr)
        if operand is not None:
            return _operand_choice(bv, addr, resolution, operand)
    if resolution.function is not None:
        return _function_start_choice(resolution)
    if resolution.instruction is not None:
        candidates = list(resolution.referenced)
        hint = _instruction_hint(bv, addr)
        if not candidates:
            return _Choice(resolution.instruction, notes, hint)
        if len(candidates) == 1 and not resolution.instruction_has_refs:
            note = (
                f"The cursor is on the instruction at {format_address(addr)}; showing the references to "
                f"{candidates[0].name}, which it references."
            )
            return _Choice(candidates[0], notes + (note,))
        if not _ui():
            names = ", ".join(candidate.name for candidate in candidates)
            return _Choice(resolution.instruction, notes + (f"The instruction also references {names}.",), hint)
        labels = [f"References to {_describe_target(candidate)}" for candidate in candidates]
        labels.append(f"References to this instruction ({format_address(addr)})")
        index = _ask_choice(f"The instruction at {format_address(addr)} references other items. Show which?", labels)
        if index is None:
            return None
        if index == len(candidates):
            return _Choice(resolution.instruction, notes, hint)
        return _Choice(candidates[index], notes)
    if resolution.field is not None and resolution.variable is not None and _ui():
        labels = [
            f"The whole variable {_describe_target(resolution.variable)}",
            f"Only the field {_describe_target(resolution.field)}",
        ]
        index = _ask_choice("The cursor is inside a structure. Show the references to:", labels)
        if index is None:
            return None
        return _Choice(resolution.field if index == 1 else resolution.variable, notes)
    return _Choice(resolution.target, notes)


# ------------------------------------------------------------------ commands


def show_references(bv: Any, addr: int) -> None:
    """Show References Here: report every classified reference to the target."""
    options = read_options()
    choice = _choose_target(bv, addr)
    if choice is not None:
        _run(bv, choice.target, options, "report", notes=choice.notes, empty_hint=choice.empty_hint, field=choice.field)


_OUTPUTS = (("report", "Show the report"), ("highlight", "Highlight the instructions"), ("json", "Export to JSON..."), ("csv", "Export to CSV..."))
_FIELD_OUTPUTS = _OUTPUTS + (("clear", "Clear the highlights of these references"),)


def _filter_form(bv: Any, cancelled: Callable[[], bool] | None = None) -> tuple[XrefFilter, str, tuple[str, ...]] | None:
    """Ask for the filter criteria and the output in one dialog (``None``: cancelled or invalid)."""
    boxes = [bn.CheckboxField(f"{kind.value} ({kind.label})", True) for kind in ACCESS_KINDS]
    functions = bn.TextLineField("Only in these functions (names or 0x addresses, comma separated; empty for all)")
    offsets = bn.TextLineField("Only these offsets or fields (0x18, 0x20-0x2f, timeout; empty for all)")
    text = bn.TextLineField("Only expressions containing (empty for all)")
    unresolved = bn.CheckboxField("Only references the IL could not resolve", False)
    output = bn.ChoiceField("Output", [label for _, label in _OUTPUTS], 0)
    fields: list[Any] = ["Access kinds"] + boxes + [None, functions, offsets, text, unresolved, None, output]
    if not bn.get_form_input(fields, f"{TITLE}: Filter"):
        return None
    kinds = frozenset(kind for kind, box in zip(ACCESS_KINDS, boxes) if box.result)
    parsed = _function_list(bv, functions.result, cancelled)
    if parsed is None:
        return None
    starts, labels, notes = parsed
    try:
        offset_filter = parse_offset_filter((_as_text(offsets.result) or "").strip())
    except ParseError as exc:
        _message(f"Invalid offset list: {exc}", error=True)
        return None
    needle = clean_text(_as_text(text.result) or "", 256)
    xfilter = XrefFilter(kinds, starts, labels, offset_filter, needle, bool(unresolved.result))
    return xfilter, _OUTPUTS[_choice_index(output.result, len(_OUTPUTS))][0], notes


def _choice_index(value: object, count: int) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and 0 <= value < count else 0


def _function_list(
    bv: Any, raw: object, cancelled: Callable[[], bool] | None = None
) -> tuple[frozenset[int] | None, tuple[str, ...], tuple[str, ...]] | None:
    """The functions a filter dialog's function list names: (starts or ``None`` for all, labels, notes).

    ``None`` (after a message) when the list is invalid or matches no function,
    and (silently) when ``cancelled`` stopped the lookup.
    """
    try:
        spec = parse_function_filter((_as_text(raw) or "").strip())
    except ParseError as exc:
        _message(f"Invalid function list: {exc}", error=True)
        return None
    if spec.empty:
        return None, (), ()
    try:
        found, unresolved_names = adapter.resolve_function_filter(bv, spec, cancelled)
    except adapter.ListingCancelled:
        return None
    if not found:
        _message("No function matches " + ", ".join(clean_text(item, 80) for item in unresolved_names), error=True)
        return None
    labels = tuple(format_address(item) for item in spec.addresses) + spec.names
    notes = ("Nothing matched: " + ", ".join(unresolved_names),) if unresolved_names else ()
    return frozenset(found), labels, notes


def show_references_filtered(bv: Any, addr: int) -> None:
    """Show References Here (Filter)...: choose access kinds, functions, offsets, text and the output first.

    The target is chosen here (the cursor token is read from the UI); the filter
    dialog, whose function names may need a scan of every function, runs in a
    background task.
    """
    options = read_options()
    choice = _choose_target(bv, addr)
    if choice is None:
        return

    def work(task: _Task) -> None:
        form = _filter_form(bv, task.is_cancelled)
        if form is None:
            return
        xfilter, output, filter_notes = form
        path = ""
        if output in _FORMATS:
            path = _ask_export_path(choice.target, output) or ""
            if not path:
                return
        _run(
            bv,
            choice.target,
            options,
            output,
            xfilter=xfilter,
            notes=choice.notes + filter_notes,
            empty_hint=choice.empty_hint,
            path=path,
            field=choice.field,
        )

    _Task(f"{TITLE}: filter for {choice.target.name}", work).start()


def show_references_range(bv: Any, start: int, length: int) -> None:
    """Show References to Selection: report the references to every address of the selection."""
    options = read_options()
    _run(bv, adapter.range_target(bv, start, length), options, "report")


def highlight_references(bv: Any, addr: int) -> None:
    """Highlight References Here: color each referencing instruction by its access kind."""
    options = read_options()
    choice = _choose_target(bv, addr)
    if choice is not None:
        _run(bv, choice.target, options, "highlight", notes=choice.notes, empty_hint=choice.empty_hint, field=choice.field)


def _clear(bv: Any, sites: set[tuple[int, int]] | None, target: Target | None) -> None:
    with _LEDGER_LOCK:
        try:
            ledger, warning = adapter.load_ledger(bv)
        except adapter.LedgerReadOnly:
            _message(NEWER_LEDGER_MESSAGE, error=True)
            return
        if warning:
            adapter.log_warn(warning)
        if len(ledger) == 0:
            _message("There are no Xref Inspector highlights to clear.")
            return
        outcome = adapter.clear_highlights(bv, ledger, sites)
        adapter.save_ledger(bv, outcome.ledger)
    if target is not None and outcome.skipped == len(ledger):
        _message(f"None of the {plural(len(ledger), 'recorded highlight')} belongs to the references to {target.name}.")
        return
    about = f" of references to {target.name}" if target is not None else ""
    parts = [f"Cleared {plural(outcome.cleared, 'highlight')}{about}."]
    if outcome.changed == 1:
        parts.append("1 highlight you changed since was left as it is and is no longer tracked.")
    elif outcome.changed:
        parts.append(f"{outcome.changed} highlights you changed since were left as they are and are no longer tracked.")
    if outcome.missing:
        parts.append(f"Skipped {plural(outcome.missing, 'highlight')} in functions that no longer exist.")
    if outcome.failed:
        parts.append(
            f"Could not clear {plural(outcome.failed, 'highlight')}; "
            + ("it stays recorded." if outcome.failed == 1 else "they stay recorded.")
        )
    if target is not None and outcome.skipped:
        parts.append(f"{plural(outcome.skipped, 'other highlight')} " + ("stays recorded." if outcome.skipped == 1 else "stay recorded."))
    _message(" ".join(parts))


def clear_all_highlights(bv: Any) -> None:
    """Clear All Highlights: remove the highlights set by Xref Inspector that still have its colors."""

    def work(task: _Task) -> None:
        _clear(bv, None, None)

    _Task(f"{TITLE}: clearing highlights", work).start()


def clear_highlights_here(bv: Any, addr: int) -> None:
    """Clear Highlights Here: remove only the highlights of the references to the target (a type field too)."""
    options = read_options()
    choice = _choose_target(bv, addr)
    if choice is not None:
        _run(bv, choice.target, options, "clear", field=choice.field)


def _ask_format() -> str | None:
    index = _ask_choice("Export format", [label for label, _, _ in _FORMATS.values()])
    return None if index is None else list(_FORMATS)[index]


def export_references(bv: Any, addr: int) -> None:
    """Export References Here...: write every classified reference to a JSON or CSV file."""
    options = read_options()
    fmt = _ask_format()
    if fmt is None:
        return
    choice = _choose_target(bv, addr)
    if choice is None:
        return
    path = _ask_export_path(choice.target, fmt)
    if path is None:
        return
    _run(bv, choice.target, options, fmt, notes=choice.notes, path=path, field=choice.field)


def export_references_range(bv: Any, start: int, length: int) -> None:
    """Export References to Selection...: write the references to every address of the selection."""
    options = read_options()
    fmt = _ask_format()
    if fmt is None:
        return
    target = adapter.range_target(bv, start, length)
    path = _ask_export_path(target, fmt)
    if path is not None:
        _run(bv, target, options, fmt, path=path)


def _ask_large_choice(prompt: str, labels: list[str]) -> int | None:
    """Choose from a long list in Binary Ninja's filterable list (``None``: unavailable, cancelled or invalid)."""
    try:
        index = bn.get_large_choice_input(prompt, TITLE, [_choice_label(label) for label in labels])
    except Exception:  # NotImplementedError without an interaction handler
        return None
    if index is None or isinstance(index, bool):
        return None
    try:
        index = int(index)
    except (TypeError, ValueError):
        return None
    return index if 0 <= index < len(labels) else None


def _pick_by_name(prompt: str, names: list[str]) -> int | None:
    """Choose one of ``names``.

    Lists longer than :data:`MAX_CHOICES` are shown in the filterable large
    list; when that is unavailable (or gives no answer) the name is typed and
    searched (exact, then case-insensitive, then part of a name).
    """
    if len(names) <= MAX_CHOICES:
        return _ask_choice(prompt, names)
    picked = _ask_large_choice(prompt, names)
    if picked is not None:
        return picked
    typed = _ask_text(f"{prompt} (type the name or part of it)")
    if typed is None:
        return None
    typed = typed.strip()
    if typed in names:
        return names.index(typed)
    folded = typed.casefold()
    exact = [index for index, name in enumerate(names) if name.casefold() == folded]
    if len(exact) == 1:
        return exact[0]
    partial = exact or [index for index, name in enumerate(names) if folded and folded in name.casefold()]
    if len(partial) == 1:
        return partial[0]
    if not partial:
        _message(f"Nothing is called {clean_text(typed, 80)!r}.", error=True)
        return None
    if len(partial) > MAX_CHOICES:
        _message(f"{len(partial)} names contain {clean_text(typed, 80)!r}; type more of the name.", error=True)
        return None
    index = _ask_choice(f"{prompt} ({len(partial)} names contain {clean_text(typed, 80)!r})", [names[i] for i in partial])
    return None if index is None else partial[index]


STRUCT_LISTING_TEXT = f"{TITLE}: listing structure types"


def show_type_field_references(bv: Any) -> None:
    """Show Type Field References...: classify the accesses to one member of a structure type, through any pointer.

    Listing the types of a large database takes a while, so the listing and the
    questions run in a background task; the search then runs in a task of its own.
    """
    options = read_options()

    def work(task: _Task) -> None:
        try:
            structs = adapter.list_structures(bv, cancelled=task.is_cancelled)
        except adapter.ListingCancelled:
            return
        if not structs:
            _message("This view defines no structure types.")
            return
        struct_index = _pick_by_name("Structure", [info.name for info in structs])
        if struct_index is None:
            return
        info = structs[struct_index]
        if not info.members:
            _message(f"{info.name} has no members.")
            return
        labels = [f"{name} (+{format_address(offset)}, {_size_text(width)})" for name, offset, width in info.members]
        member_index = _pick_by_name("Member", labels)
        if member_index is None:
            return
        member, offset, width = info.members[member_index]
        index = _ask_choice("Output", [label for _, label in _FIELD_OUTPUTS])
        if index is None:
            return
        output = _FIELD_OUTPUTS[index][0]
        type_field = adapter.TypeField(info.name, member, offset, width, info.qualified)
        target = type_field.target
        path = ""
        if output in _FORMATS:
            path = _ask_export_path(target, output) or ""
            if not path:
                return
        _run(bv, target, options, output, path=path, empty_hint=_type_field_hint(target.name), field=type_field)

    _Task(STRUCT_LISTING_TEXT, work).start()


@dataclass(frozen=True)
class _EnumChoice:
    info: adapter.EnumInfo
    member: str
    value: int | None


def _choose_enum_member(bv: Any, cancelled: Callable[[], bool] | None = None) -> _EnumChoice | None:
    try:
        enums = adapter.list_enums(bv, cancelled=cancelled)
    except adapter.ListingCancelled:
        return None
    if not enums:
        _message("This view defines no enumeration types.")
        return None
    enum_index = _pick_by_name("Enumeration", [info.name for info in enums])
    if enum_index is None:
        return None
    info = enums[enum_index]
    if not info.members:
        _message(f"{info.name} has no members.")
        return None
    member_labels = [f"{name} = {format_address(value)}" for name, value in info.members]
    if len(info.members) > MAX_CHOICES:
        member_labels = [name for name, _ in info.members]
    member_index = _pick_by_name("Member", ["All members"] + member_labels)
    if member_index is None:
        return None
    if member_index == 0:
        return _EnumChoice(info, "", None)
    name, value = info.members[member_index - 1]
    return _EnumChoice(info, name, value)


def _enum_search(
    task: _Task, bv: Any, choice: _EnumChoice, options: Options, efilter: EnumFilter | None = None
) -> tuple[adapter.EnumCollection, EnumScan, list[str]]:
    """Run the enumeration search; with ``efilter`` only its functions (and, if it keeps them, data variables) are read."""
    info = choice.info
    members = dict(info.members)
    matcher = EnumMatcher(
        choice.value,
        members,
        flags=options.flags,
        width=info.width,
        enum_name=info.name,
        preferred=choice.member,
        composites=options.enum_composites,
    )
    functions = efilter.functions if efilter is not None else None
    scan_data = options.enum_data and (efilter is None or efilter.reads_data)
    collection = adapter.collect_enum_constants(
        bv,
        matcher,
        max_instructions=options.max_instructions,
        use_il=options.enum_il,
        scan_data=scan_data,
        enum_name=info.name,
        functions=functions,
        progress=task.report,
        cancelled=task.is_cancelled,
        progress_detail=True,
    )
    scan = scan_enum_constants(
        choice.value,
        members,
        collection.constants,
        flags=options.flags,
        width=info.width,
        enum_name=info.name,
        overrides=collection.overrides,
        preferred=choice.member,
        composites=options.enum_composites,
        matcher=matcher,  # built with the same arguments; its cache already holds most constants
        cancelled=task.is_cancelled,
    )
    which = "chosen function" if functions is not None else "function"
    read = f"Scanned {plural(collection.instructions, 'instruction')} in {plural(collection.function_count, which)}"
    if options.enum_il:
        read += f", {plural(collection.il_instructions, 'MLIL instruction')}"
    if scan_data:
        read += f" and {plural(collection.data_variables, 'data variable')}"
    notes = [read + "."]
    if not options.enum_il:
        notes.append(f"IL was not read ({_setting_ref(KEY_ENUM_IL)}).")
    if efilter is not None and options.enum_data and not scan_data:
        if efilter.include_data:
            notes.append("Data variables were not read: uses in data belong to no function, so a function list leaves them out.")
        else:
            notes.append("Data variables were not read (the filter leaves uses in data out).")
    if choice.value is None:
        notes.append("All members: constants equal to a member (other than 0) or, for flags, an OR of members.")
    if choice.value in (0, 1):
        notes.append(
            f"The searched value is {choice.value}, which many unrelated constants also have (counters, booleans, "
            "NULL, return codes), so many of these uses may be coincidental. Limit the search to some functions "
            "with Find Enum Member Uses (Filter)..., or look for the uses marked 'shown as this enum'."
        )
    if collection.data_truncated:
        notes.append(f"At most {adapter.MAX_DATA_VARS} data variables were read; there may be more uses in data.")
        adapter.log_warn(
            f"the search for uses of {_enum_subject(choice)} read at most {adapter.MAX_DATA_VARS} data variables; "
            "there may be more uses in data"
        )
    elif collection.truncated:
        notes.append(f"The search stopped after {options.max_instructions} instructions ({_setting_ref(KEY_MAX_INSTRUCTIONS)}).")
        where = f" ({collection.stopped_in})" if collection.stopped_in else ""
        notes.append(
            f"It stopped in function {collection.stopped_at} of {collection.function_total}{where}; "
            "the functions after it were not read."
        )
        adapter.log_warn(
            f"the search for uses of {_enum_subject(choice)} stopped after {options.max_instructions} instructions "
            f"({KEY_MAX_INSTRUCTIONS}), in function {collection.stopped_at} of {collection.function_total}"
        )
    if collection.cancelled or scan.cancelled:
        notes.append("The search was cancelled; the results are incomplete.")
    if scan.truncated:
        notes.append(f"The list stops at {plural(scan.max_results, 'match', 'matches')}; there may be more.")
        adapter.log_warn(f"the uses of {_enum_subject(choice)} were cut at {scan.max_results} matches; there may be more")
    if info.dropped:
        notes.append(f"At least {plural(info.dropped, 'member')} of {info.name} not searched (could not be read or used).")
    if collection.token_truncated:
        notes.append(
            f"At least {plural(collection.token_truncated, 'instruction')} had more text tokens than are read;"
            " the constants past that point were not searched."
        )
    if scan.exhausted:
        adapter.log_warn("the flag decomposition budget was used up; ORs of members were not searched after that point")
        notes.append("The flag decomposition budget was used up; constants that are ORs of members may be missing.")
    if collection.errors:
        what = "function, instruction or variable" if collection.errors == 1 else "functions, instructions or variables"
        notes.append(f"{collection.errors} {what} could not be read.")
    return collection, scan, notes


def _enum_subject(choice: _EnumChoice) -> str:
    return choice.member or choice.info.name


def _shown_enum_matches(collection: adapter.EnumCollection, scan: EnumScan, efilter: EnumFilter | None) -> tuple:
    if efilter is None or not efilter.active:
        return scan.matches
    return efilter.apply(scan.matches, collection.functions, collection.data_addresses)


def _enum_report(bv: Any, task: _Task, choice: _EnumChoice, options: Options, efilter: EnumFilter | None, extra: tuple[str, ...]) -> None:
    collection, scan, notes = _enum_search(task, bv, choice, options, efilter)
    filtered = efilter is not None and efilter.active
    report = EnumReport(
        enum_name=choice.info.name,
        member=choice.member,
        value=choice.value,
        matches=_shown_enum_matches(collection, scan, efilter),
        functions=dict(collection.functions),
        names=dict(collection.names),
        flags=scan.flags,
        notes=extra + tuple(notes),
        data_addresses=frozenset(collection.data_addresses),
        filters=tuple(efilter.describe()) if efilter is not None and filtered else (),
        found=len(scan.matches) if filtered else None,
        incomplete=collection.truncated or collection.cancelled or scan.cancelled or scan.truncated,
    )
    title = f"{TITLE}: {_enum_subject(choice)}"
    _show_report(bv, title, render_enum_markdown(report), render_enum_text(report))


def _ask_enum_export_path(choice: _EnumChoice, fmt: str) -> str | None:
    label, extension, file_filter = _FORMATS[fmt]
    subject = _enum_subject(choice)
    stem = "enum_" + (re.sub(r"[^A-Za-z0-9_.-]+", "_", subject)[:64].strip("._-") or "uses")
    typed = _ask_save(f"Export uses of {subject} as {label}", file_filter, stem + extension)
    if typed is None:
        return None
    path = _with_extension(typed, extension)
    if path != typed and os.path.exists(path) and not _confirm(f"{path} already exists. Replace it?"):
        return None
    return path


def _enum_export(
    bv: Any,
    task: _Task,
    choice: _EnumChoice,
    options: Options,
    fmt: str,
    path: str,
    efilter: EnumFilter | None,
    extra: tuple[str, ...],
) -> None:
    collection, scan, notes = _enum_search(task, bv, choice, options, efilter)
    if collection.cancelled and not _confirm(f"The search was cancelled. Write the partial results to {path}?"):
        _message("The search was cancelled; nothing was written.")
        return
    filtered = efilter is not None and efilter.active
    matches = _shown_enum_matches(collection, scan, efilter)
    complete = not (
        collection.truncated
        or collection.cancelled
        or scan.truncated
        or collection.errors
        or scan.exhausted
        or collection.token_truncated
        or choice.info.dropped
    )
    filter_lines = tuple(f"Filter: {line}" for line in efilter.describe()) if efilter is not None and filtered else ()
    arguments = dict(
        enum_name=choice.info.name,
        member=choice.member,
        value=choice.value,
        functions=collection.functions,
        names=collection.names,
        data_addresses=collection.data_addresses,
        complete=complete,
        notes=filter_lines + extra + tuple(notes),
        generator=GENERATOR,
    )
    text = dumps_enum_json(matches, **arguments) if fmt == "json" else dumps_enum_csv(matches, **arguments)
    _write_atomic(path, text)
    parts = [f"Exported {plural(len(matches), 'use')} of {_enum_subject(choice)} to {path}."]
    if filtered:
        parts.append(f"Only the uses matching the filter were written ({plural(len(scan.matches), 'use')} found).")
    if not complete:
        parts.append("The file is marked incomplete.")
    _message(" ".join(parts + list(extra) + notes))


ENUM_LISTING_TEXT = f"{TITLE}: listing enumeration types"


def find_enum_member_uses(bv: Any) -> None:
    """Find Enum Member Uses...: list the constants that use one enumeration member (or all of them).

    The enumerations are listed, the member chosen and the search run in one
    background task.
    """
    options = read_options()

    def work(task: _Task) -> None:
        choice = _choose_enum_member(bv, task.is_cancelled)
        if choice is None:
            return
        task.report(f"{TITLE}: uses of {_enum_subject(choice)}")
        _enum_report(bv, task, choice, options, None, ())

    _Task(ENUM_LISTING_TEXT, work).start()


_ENUM_OUTPUTS = (("report", "Show the report"), ("json", "Export to JSON..."), ("csv", "Export to CSV..."))


def _enum_filter_form(bv: Any, cancelled: Callable[[], bool] | None = None) -> tuple[EnumFilter, str, tuple[str, ...]] | None:
    """Ask for the enumeration filter and the output in one dialog (``None``: cancelled or invalid)."""
    boxes = [bn.CheckboxField(FORM_NAMES[form], True) for form in FORMS]
    functions = bn.TextLineField("Only in these functions (names or 0x addresses, comma separated; empty for all)")
    data = bn.CheckboxField("Include uses in data variables", True)
    text = bn.TextLineField("Only labels containing (empty for all)")
    output = bn.ChoiceField("Output", [label for _, label in _ENUM_OUTPUTS], 0)
    fields: list[Any] = ["Uses"] + boxes + [None, functions, data, text, None, output]
    if not bn.get_form_input(fields, f"{TITLE}: Filter Enum Member Uses"):
        return None
    parsed = _function_list(bv, functions.result, cancelled)
    if parsed is None:
        return None
    starts, labels, notes = parsed
    forms = frozenset(form for form, box in zip(FORMS, boxes) if box.result)
    needle = clean_text(_as_text(text.result) or "", MAX_ENUM_FILTER_TEXT)
    efilter = EnumFilter(starts, labels, forms, bool(data.result), needle)
    return efilter, _ENUM_OUTPUTS[_choice_index(output.result, len(_ENUM_OUTPUTS))][0], notes


def find_enum_member_uses_filtered(bv: Any) -> None:
    """Find Enum Member Uses (Filter)...: the enumeration search limited to some functions, forms, data or text."""
    options = read_options()

    def work(task: _Task) -> None:
        choice = _choose_enum_member(bv, task.is_cancelled)
        if choice is None:
            return
        form = _enum_filter_form(bv, task.is_cancelled)
        if form is None:
            return
        efilter, output, notes = form
        subject = _enum_subject(choice)
        if output == "report":
            task.report(f"{TITLE}: uses of {subject}")
            _enum_report(bv, task, choice, options, efilter, notes)
            return
        path = _ask_enum_export_path(choice, output)
        if path is not None:
            task.report(f"{TITLE}: exporting uses of {subject}")
            _enum_export(bv, task, choice, options, output, path, efilter, notes)

    _Task(ENUM_LISTING_TEXT, work).start()


def export_enum_member_uses(bv: Any) -> None:
    """Export Enum Member Uses...: write the constants that use one enumeration member to a JSON or CSV file."""
    options = read_options()

    def work(task: _Task) -> None:
        choice = _choose_enum_member(bv, task.is_cancelled)
        if choice is None:
            return
        fmt = _ask_format()
        if fmt is None:
            return
        path = _ask_enum_export_path(choice, fmt)
        if path is None:
            return
        task.report(f"{TITLE}: exporting uses of {_enum_subject(choice)}")
        _enum_export(bv, task, choice, options, fmt, path, None, ())

    _Task(ENUM_LISTING_TEXT, work).start()


# --------------------------------------------------------------- registration


def _valid_view(bv: Any) -> bool:
    return bv is not None


def _valid_address(bv: Any, addr: int) -> bool:
    return bv is not None and _is_address(addr) and bool(bv.is_valid_offset(addr))


def _valid_range(bv: Any, start: int, length: int) -> bool:
    return (
        _valid_address(bv, start)
        and isinstance(length, int)
        and not isinstance(length, bool)
        and 1 <= length <= adapter.MAX_RANGE_LENGTH
    )


def _guarded(action: Callable[..., None]) -> Callable[..., None]:
    @functools.wraps(action)
    def wrapper(*args: Any) -> None:
        try:
            action(*args)
        except Exception as exc:
            _report_exception(exc)

    return wrapper


def _guarded_check(check: Callable[..., bool]) -> Callable[..., bool]:
    @functools.wraps(check)
    def wrapper(*args: Any) -> bool:
        try:
            return bool(check(*args))
        except Exception:
            return False

    return wrapper


COMMANDS: tuple[tuple[str, str, str, Callable[..., None], Callable[..., bool]], ...] = (
    (
        "Show References Here",
        "address",
        "List the references to the variable, field or function at the cursor (or to the operand or structure "
        "field under the cursor, or what the instruction at the cursor references), classified by access kind.",
        show_references,
        _valid_address,
    ),
    (
        "Show References Here (Filter)...",
        "address",
        "Like Show References Here, but first choose access kinds, functions, offsets or fields, text, and whether "
        "to show, highlight or export the result.",
        show_references_filtered,
        _valid_address,
    ),
    (
        "Show References to Selection",
        "range",
        "List the references to any address of the selected range, classified by access kind.",
        show_references_range,
        _valid_range,
    ),
    (
        "Highlight References Here",
        "address",
        "Highlight every instruction that references the target with the color of its access kind.",
        highlight_references,
        _valid_address,
    ),
    (
        "Clear Highlights Here",
        "address",
        "Remove the Xref Inspector highlights of the references to the target only (a structure field too).",
        clear_highlights_here,
        _valid_address,
    ),
    (
        "Clear All Highlights",
        "global",
        "Remove every instruction highlight set by Xref Inspector.",
        clear_all_highlights,
        _valid_view,
    ),
    (
        "Export References Here...",
        "address",
        "Write every classified reference to the target to a JSON or CSV file.",
        export_references,
        _valid_address,
    ),
    (
        "Export References to Selection...",
        "range",
        "Write every classified reference to the selected range to a JSON or CSV file.",
        export_references_range,
        _valid_range,
    ),
    (
        "Show Type Field References...",
        "global",
        "Choose a structure type and a member, then classify every access to that member through any pointer "
        "(and show, highlight, export, or clear the highlights of those accesses).",
        show_type_field_references,
        _valid_view,
    ),
    (
        "Find Enum Member Uses...",
        "global",
        "Find the constants that use one member of an enumeration (or any member), including OR-ed flag values.",
        find_enum_member_uses,
        _valid_view,
    ),
    (
        "Find Enum Member Uses (Filter)...",
        "global",
        "Like Find Enum Member Uses, but first choose the functions to read, the kinds of use, whether to include "
        "data variables, text the label must contain, and whether to show or export the result.",
        find_enum_member_uses_filtered,
        _valid_view,
    ),
    (
        "Export Enum Member Uses...",
        "global",
        "Like Find Enum Member Uses, but write the uses to a JSON or CSV file.",
        export_enum_member_uses,
        _valid_view,
    ),
)

_REGISTRARS = {"address": "register_for_address", "range": "register_for_range", "global": "register"}


def register() -> bool:
    """Register settings and commands once; later calls do nothing and return False."""
    global _REGISTERED
    with _REGISTER_LOCK:
        if _REGISTERED:
            return False
        _REGISTERED = True
    try:
        _register_settings()
    except Exception as exc:
        adapter.log_error(f"{TITLE}: could not register settings: {exc}")
    for name, kind, description, action, check in COMMANDS:
        try:
            register_command = getattr(bn.PluginCommand, _REGISTRARS[kind])
            register_command(MENU + name, description, _guarded(action), _guarded_check(check))
        except Exception as exc:
            adapter.log_error(f"{TITLE}: could not register command {name!r}: {exc}")
    return True
