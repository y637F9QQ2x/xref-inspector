"""Binary Ninja side of Xref Inspector.

Reads views, functions, IL and types into the core models, and applies results
back (instruction highlights and the highlight record in the view metadata).
Every Binary Ninja call that can fail on unusual input is contained, so one bad
function, IL instruction or type never aborts a whole search; failures are
counted and reported instead.
"""

from __future__ import annotations

import functools
import hashlib
import os
import time
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Callable, Iterator

import binaryninja as bn

from .core.classifier import VALUE_SOURCE_OPS
from .core.enum_xref import (
    FORM_PLAIN,
    MAX_MEMBERS,
    UNREADABLE,
    DisplayKind,
    DisplayOverride,
    EnumMatcher,
    combine_overrides,
    display_kind_from_name,
    extract_token_constants,
    resolve_members,
)
from .core.errors import NewerVersionError, ParseError
from .core.export import BinaryInfo, SearchInfo, Target
from .core.filters import FunctionFilter, site_kinds, summarize
from .core.iltree import (
    TIER_CONSTANT,
    TIER_VALUE,
    NodeInfo,
    TreeLimits,
    build_tree,
    find_field_accesses,
    find_references,
    tree_constants,
)
from .core.layout import FieldInfo, Layout, Member, field_at, field_by_path, field_label, field_named
from .core.ledger import COLOR_BY_KIND, MAX_LEDGER_ENTRIES, HighlightEntry, HighlightLedger
from .core.models import (
    MAX_ADDRESS,
    MAX_EXPR_TEXT,
    MAX_NAME_TEXT,
    NO_FUNCTION,
    AccessKind,
    XrefResult,
    clean_text,
    format_address,
)

__all__ = [
    "LEDGER_KEY",
    "LEGACY_LEDGER_KEY",
    "LOGGER_NAME",
    "ClearOutcome",
    "Collection",
    "EnumCollection",
    "EnumInfo",
    "HighlightOutcome",
    "LedgerReadOnly",
    "Resolution",
    "SiteAccess",
    "StructInfo",
    "TypeField",
    "address_bits",
    "apply_highlights",
    "binary_info",
    "classify_site",
    "clear_highlights",
    "collect_enum_constants",
    "collect_type_field_xrefs",
    "collect_xrefs",
    "cursor_type_fields",
    "describe_il",
    "describe_il_values",
    "function_name",
    "list_enums",
    "list_structures",
    "load_ledger",
    "resolve",
    "resolve_function_filter",
    "resolve_target",
    "save_ledger",
    "search_info",
    "symbol_name",
    "type_layout",
]

LOGGER_NAME = "Xref Inspector"
LEDGER_KEY = "xref_inspector.state"
"""View metadata key of the plugin's per-view state: the highlight record (versioned JSON, see ``core.ledger``)."""
LEGACY_LEDGER_KEY = "xref_inspector.highlights"
"""Key under which earlier versions of Xref Inspector stored the same record: still read, and carried over to
:data:`LEDGER_KEY` (then removed) the next time the record is saved, so no recorded highlight is lost."""
MAX_TARGET_LENGTH = 16 << 20
"""Largest data variable taken as a whole when the cursor is inside it."""
MAX_RANGE_LENGTH = 1 << 32
"""Largest selection Show References to Selection accepts."""
MAX_LLILS_PER_SITE = 16
MAX_MLILS_PER_LLIL = 64
MAX_OPERANDS = 64
MAX_LIST_OPERAND = 256
MAX_TYPE_SCAN = 1_000_000
MAX_ENUMS = MAX_TYPE_SCAN
MAX_STRUCTS = MAX_TYPE_SCAN
MAX_FUNCTION_SCAN = 2_000_000
MAX_TOKENS = 512
MAX_REFERENCED = 16
MAX_TYPE_NAME_PARTS = 64
MAX_LAYOUT_NODES = 100_000
MAX_LAYOUT_MEMBERS = 4096
MAX_DATA_VARS = 1_000_000
MAX_DATA_SLOTS = 65_536
ENUM_CANCEL_POLL = 256
ENUM_CANCEL_SECONDS = 1.0
"""The enumeration constant scan polls for cancellation every 4096 instructions, and every
``ENUM_CANCEL_POLL`` once ``ENUM_CANCEL_SECONDS`` have passed since the last poll: classifying
one constant of a large flag enumeration can take milliseconds."""
CANCEL_POLL = 1024
"""Types or functions between two cancellation polls of the listings."""
MAX_HASH_BYTES = 1 << 30
TREE_LIMITS = TreeLimits()
ENUM_TREE_LIMITS = TreeLimits(max_nodes=4096, max_references=1)
CASE_TREE_LIMITS = TreeLimits(max_nodes=200_000, max_depth=1024, max_children=65_536, max_references=1)

Progress = Callable[[str], None]
Cancelled = Callable[[], bool]


# ------------------------------------------------------------------- helpers


def _safe(func: Callable[[], Any], default: Any = None) -> Any:
    try:
        return func()
    except Exception:
        return default


def _attr(obj: Any, name: str, default: Any = None) -> Any:
    """``getattr`` that also contains errors other than ``AttributeError`` (stale API objects)."""
    try:
        return getattr(obj, name)
    except Exception:
        return default


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_address(value: object) -> bool:
    return _is_int(value) and 0 <= value <= MAX_ADDRESS  # type: ignore[operator]


def _enum_name(value: Any) -> str:
    """``value.name`` of an enum member (or of an int that converts to one), else ``""``."""
    name = _attr(value, "name")
    return name if isinstance(name, str) else ""


def _log(level: str, message: str) -> None:
    func = getattr(bn, f"log_{level}", None)
    if not callable(func):
        return
    try:
        func(message, LOGGER_NAME)
    except TypeError:
        _safe(lambda: func(message))
    except Exception:
        pass


def log_info(message: str) -> None:
    _log("info", message)


def log_warn(message: str) -> None:
    _log("warn", message)


def log_error(message: str) -> None:
    _log("error", message)


def address_bits(bv: Any) -> int:
    """Width of addresses in ``bv`` in bits (64 when unknown)."""
    size = _safe(lambda: bv.address_size)
    if _is_int(size) and 1 <= size <= 8:
        return size * 8
    return 64


def _name_attribute(obj: Any, attributes: tuple[str, ...]) -> str:
    for attribute in attributes:
        value = _safe(lambda: getattr(obj, attribute))
        if isinstance(value, str):
            text = clean_text(value, MAX_NAME_TEXT)
            if text:
                return text
    return ""


def _function_start(func: Any) -> int:
    if func is None:
        return NO_FUNCTION
    start = _safe(lambda: func.start)
    return start if _is_address(start) else NO_FUNCTION


def function_name(func: Any) -> str:
    """Display name of ``func`` (its start address when it has no usable name)."""
    name = _name_attribute(func, ("name",))
    if name:
        return name
    start = _function_start(func)
    return format_address(start) if start != NO_FUNCTION else "?"


def symbol_name(bv: Any, addr: int) -> str:
    """Name of the symbol at ``addr``, or ``""``."""
    symbol = _safe(lambda: bv.get_symbol_at(addr))
    if symbol is None:
        return ""
    return _name_attribute(symbol, ("full_name", "name"))


def _target_name(bv: Any, addr: int) -> str:
    name = symbol_name(bv, addr)
    if name:
        return name
    func = _safe(lambda: bv.get_function_at(addr))
    if func is not None:
        return function_name(func)
    return format_address(addr)


def _arch_name(arch: Any) -> str:
    name = _attr(arch, "name")
    if isinstance(name, str) and name.isascii() and name.isprintable() and len(name) <= 64:
        return name
    return ""


# ---------------------------------------------------------------------- types


def _type_class(typ: Any) -> str:
    type_class = _safe(lambda: typ.type_class)
    name = _enum_name(type_class)
    if name:
        return name
    if _is_int(type_class):
        return _enum_name(_safe(lambda: bn.TypeClass(type_class)))
    return ""


def _type_width(typ: Any) -> int:
    width = _safe(lambda: int(typ.width))
    if not _is_int(width):
        width = _safe(lambda: len(typ))
    return width if _is_int(width) and 0 <= width < (1 << 62) else 0


def _resolve_named(bv: Any, typ: Any) -> Any:
    """The type a named type reference stands for (``typ`` itself for anything else)."""
    for _ in range(8):
        if _type_class(typ) != "NamedTypeReferenceClass":
            return typ
        target = _safe(lambda: typ.target(bv))
        if target is None:
            name = _safe(lambda: typ.name)
            target = _safe(lambda: bv.get_type_by_name(name)) if name is not None else None
        if target is None:
            return typ
        typ = target
    return typ


def type_layout(bv: Any, typ: Any) -> Layout | None:
    """The :class:`~xref_inspector.core.layout.Layout` of ``typ`` (``None`` for a type without structure)."""
    budget = [MAX_LAYOUT_NODES]

    def build(current: Any, depth: int) -> Layout:
        budget[0] -= 1
        current = _resolve_named(bv, current)
        width = _type_width(current)
        if depth >= 32 or budget[0] <= 0:
            return Layout(width)
        kind = _type_class(current)
        if kind == "StructureTypeClass":
            members = []
            for member in (_safe(lambda: list(current.members), []) or [])[:MAX_LAYOUT_MEMBERS]:
                offset = _safe(lambda: member.offset)
                if not _is_int(offset) or offset < 0:
                    continue
                name = clean_text(_safe(lambda: member.name, ""), MAX_NAME_TEXT)
                members.append(Member(name, offset, build(_safe(lambda: member.type), depth + 1)))
            return Layout(width, tuple(members)) if members else Layout(width)
        if kind == "ArrayTypeClass":
            count = _safe(lambda: int(current.count))
            element = _safe(lambda: current.element_type)
            if _is_int(count) and count > 0 and element is not None:
                return Layout(width, element=build(element, depth + 1), count=count)
        return Layout(width)

    if typ is None:
        return None
    layout = _safe(lambda: build(typ, 0))
    if layout is None or not (layout.is_struct or layout.is_array):
        return None
    return layout


# -------------------------------------------------------------------- targets


def _data_var_containing(bv: Any, addr: int) -> tuple[int, int, Any] | None:
    """``(start, length, variable)`` of the data variable that contains ``addr``."""

    def contains(var: Any) -> tuple[int, int, Any] | None:
        start = _safe(lambda: var.address)
        length = _safe(lambda: len(var))
        if _is_address(start) and _is_int(length) and length >= 1 and start <= addr < start + length:
            if start + length <= MAX_ADDRESS + 1:
                return start, length, var
        return None

    var = _safe(lambda: bv.get_data_var_at(addr))
    found = contains(var) if var is not None else None
    if found is not None:
        return found
    # Some API versions only return the variable that starts exactly at the address.
    previous = _safe(lambda: bv.get_previous_data_var_start_before(addr))
    if _is_address(previous) and previous < addr:
        var = _safe(lambda: bv.get_data_var_at(previous))
        if var is not None:
            return contains(var)
    return None


@dataclass(frozen=True)
class Resolution:
    """What the address under the cursor can stand for.

    ``target`` is the default: the data variable containing the address, else
    the address itself.  ``variable`` is that whole variable and ``field`` the
    member (or array element) at the address when it lies inside a structured
    variable but not at its start.  For an address inside a function,
    ``instruction`` is the instruction itself, ``referenced`` what it references
    and ``instruction_has_refs`` whether anything references the instruction.
    At the start of a function, ``function`` is the function (the default
    target) and ``referenced`` what its first instruction references, so the
    operand under the cursor can still be inspected.
    """

    target: Target
    notes: tuple[str, ...] = ()
    variable: Target | None = None
    field: Target | None = None
    instruction: Target | None = None
    referenced: tuple[Target, ...] = ()
    instruction_has_refs: bool = False
    function: Target | None = None


def _variable_target(bv: Any, addr: int) -> tuple[Target | None, Target | None, str]:
    """(whole variable, member at ``addr``, note) for the data variable containing ``addr``."""
    found = _data_var_containing(bv, addr)
    if found is None:
        return None, None, ""
    start, length, var = found
    name = _target_name(bv, start)
    if length > MAX_TARGET_LENGTH:
        note = (
            f"{name} is {length} bytes, more than the {MAX_TARGET_LENGTH >> 20} MiB limit for a whole variable, so "
            f"only the byte at {format_address(addr)} is inspected. Select the part you want and use "
            "Show References to Selection to inspect more."
        )
        return None, None, clean_text(note, MAX_NAME_TEXT)
    variable = Target(start, start + length, name)
    member: Target | None = None
    if addr != start:
        layout = type_layout(bv, _safe(lambda: var.type))
        info = field_at(layout, addr - start)
        if info is not None and (info.start, info.end) != (0, length):
            member = Target(
                start + info.start, start + min(info.end, length), clean_text(f"{name}.{info.path}", MAX_NAME_TEXT)
            )
    return variable, member, ""


def _referenced_targets(bv: Any, addr: int) -> tuple[Target, ...]:
    found: list[Target] = []
    seen: set[int] = set()
    for value in (_safe(lambda: list(bv.get_code_refs_from(addr)), []) or [])[:256]:
        if not _is_address(value) or value in seen or len(found) >= MAX_REFERENCED:
            continue
        seen.add(value)
        variable, _, _ = _variable_target(bv, value)
        target = variable if variable is not None else Target(value, value + 1, _target_name(bv, value))
        if target not in found:
            found.append(target)
    return tuple(found)


def _has_references(bv: Any, addr: int) -> bool:
    for call in (lambda: bv.get_code_refs(addr, None, 1), lambda: bv.get_code_refs(addr)):
        try:
            iterator = iter(call())
        except TypeError:
            continue
        except Exception:
            return False
        return _safe(lambda: next(iterator, None)) is not None
    return False


def resolve(bv: Any, addr: int) -> Resolution:
    """Everything the address under the cursor can stand for (see :class:`Resolution`)."""
    if not _is_address(addr):
        raise ValueError("not a valid address")
    variable, member, note = _variable_target(bv, addr)
    notes = (note,) if note else ()
    if variable is not None:
        return Resolution(variable, notes, variable, member)
    single = Target(addr, addr + 1, _target_name(bv, addr))
    if note:
        return Resolution(single, notes)
    if _safe(lambda: bv.get_function_at(addr)) is not None:
        return Resolution(single, notes, referenced=_referenced_targets(bv, addr), function=single)
    if not _safe(lambda: list(bv.get_functions_containing(addr)), []):
        return Resolution(single, notes)
    return Resolution(
        single,
        notes,
        instruction=single,
        referenced=_referenced_targets(bv, addr),
        instruction_has_refs=_has_references(bv, addr),
    )


def resolve_target(bv: Any, addr: int) -> Target:
    """The range inspected for ``addr``: the data variable containing it, else the single address."""
    return resolve(bv, addr).target


def range_target(bv: Any, start: int, length: int) -> Target:
    """The selection ``[start, start + length)`` as a target named after its start."""
    if not _is_address(start) or not _is_int(length) or not 1 <= length <= MAX_RANGE_LENGTH:
        raise ValueError("not a valid range")
    end = min(start + length, MAX_ADDRESS + 1)
    name = _target_name(bv, start)
    if end - start == 1:
        return Target(start, end, name)
    span = f"{format_address(start)}-{format_address(end - 1)}"
    label = span if name == format_address(start) else f"{name} ({span})"
    return Target(start, end, clean_text(label, MAX_NAME_TEXT))


def _target_layout(bv: Any, target: Target) -> tuple[Layout | None, int]:
    """The layout of the data variable containing the target start, and that variable's start."""
    if target.is_type_field:
        return None, 0
    found = _data_var_containing(bv, target.start)
    if found is None:
        return None, 0
    start, length, var = found
    if length > MAX_TARGET_LENGTH:
        return None, 0
    return type_layout(bv, _safe(lambda: var.type)), start


# ------------------------------------------------------------------------- IL


def _is_il(value: object) -> bool:
    cls = type(value)
    return hasattr(cls, "operation") and hasattr(cls, "detailed_operands")


_HLIL_CONTROL_OPS = frozenset(
    "HLIL_" + name
    for name in "BLOCK IF WHILE WHILE_SSA DO_WHILE DO_WHILE_SSA FOR FOR_SSA SWITCH CASE LABEL".split()
)
_NESTED_STATEMENT_ROLES = frozenset({"body", "true", "false", "cases", "default"})
_VALUE_TYPES = frozenset({"ConstantValue", "ConstantPointerValue", "ExternalPointerValue"})
_FIELD_TYPE_OPERANDS = MappingProxyType(
    {
        "HLIL_DEREF_FIELD": ("src", True),
        "HLIL_DEREF_FIELD_SSA": ("src", True),
        "HLIL_STRUCT_FIELD": ("src", False),
        "MLIL_LOAD_STRUCT": ("src", True),
        "MLIL_LOAD_STRUCT_SSA": ("src", True),
        "MLIL_STORE_STRUCT": ("dest", True),
        "MLIL_STORE_STRUCT_SSA": ("dest", True),
    }
)
"""Field accesses: the operand that holds the structure (or a pointer to it, when ``True``)."""


def _type_name_of(value: Any) -> str:
    """Name of a structure type (a named reference or a registered type), else ``""``."""
    kind = _enum_name(_attr(value, "type_class"))
    if kind == "NamedTypeReferenceClass":
        name = _attr(value, "name")
    elif kind == "StructureTypeClass":
        name = _attr(_attr(value, "registered_name"), "name")
    else:
        return ""
    text = _safe(lambda: str(name), "") if name is not None else ""
    return clean_text(text, 256) if isinstance(text, str) else ""


def _accessed_type_name(children: list[tuple[str, Any]], op: str) -> str:
    """Name of the structure type that a field access accesses, else ``""``.

    ``children`` are the access's ``(role, expression)`` operands; the type comes
    from the ``expr_type`` of the operand holding the structure or its address.
    """
    role, pointer = _FIELD_TYPE_OPERANDS[op]
    operand = next((child for name, child in children if name == role), None)
    value = _attr(operand, "expr_type")
    if pointer:
        if _enum_name(_attr(value, "type_class")) != "PointerTypeClass":
            return ""
        value = _attr(value, "target")
    return _type_name_of(value)


def _register_value(value: Any) -> int | None:
    """The address a ``RegisterValue`` holds, when it is a constant (pointer) or an external pointer."""
    kind = _enum_name(_attr(value, "type"))
    if kind not in _VALUE_TYPES:
        return None
    number = _attr(value, "value")
    if not _is_int(number):
        return None
    if kind == "ExternalPointerValue":
        offset = _attr(value, "offset")
        number += offset if _is_int(offset) else 0
    return number


def _expression_value(obj: Any) -> int | None:
    value = _register_value(_attr(obj, "value"))
    if value is not None:
        return value
    possible = _attr(obj, "possible_values")
    return _register_value(possible) if possible is not None else None


def describe_il(obj: Any, *, values: bool = False) -> NodeInfo | None:
    """Describe one Binary Ninja IL expression for :func:`~xref_inspector.core.iltree.build_tree`.

    With ``values`` the run-time value Binary Ninja's data flow knows for a
    variable, arithmetic or load expression is recorded too.  The nested
    statements of an HLIL control statement (``if`` bodies, loop bodies, switch
    cases) are not described: each of them is an instruction of its own.
    """
    if not _is_il(obj):
        return None
    op = _safe(lambda: obj.operation.name)
    if not isinstance(op, str):
        return None
    children: list[tuple[str, Any]] = []
    ints: list[tuple[str, int]] = []
    skip_nested = op in _HLIL_CONTROL_OPS
    operands = _safe(lambda: list(obj.detailed_operands), [])
    for entry in operands[:MAX_OPERANDS]:
        if not isinstance(entry, (tuple, list)) or len(entry) < 2 or not isinstance(entry[0], str):
            continue
        role, value = entry[0], entry[1]
        if skip_nested and role in _NESTED_STATEMENT_ROLES:
            continue
        if _is_il(value):
            children.append((role, value))
        elif isinstance(value, (list, tuple)):
            children.extend((role, item) for item in value[:MAX_LIST_OPERAND] if _is_il(item))
        elif _is_int(value):
            ints.append((role, value))
    if op.endswith("_CONST_DATA"):
        # constant data read from memory: only plain ConstantDataValue data carries its address
        data = _safe(lambda: obj.constant_data)
        address = _attr(data, "value")
        if _enum_name(_attr(data, "type")) == "ConstantDataValue" and _is_int(address):
            ints.append(("constant", address))
    if hasattr(type(obj), "output_exprs"):
        # Call outputs stored to memory (MLIL_STORE_OUTPUT) are only reachable here.
        outputs = _safe(lambda: list(obj.output_exprs), [])
        children.extend(("output", item) for item in outputs[:MAX_LIST_OPERAND] if _is_il(item))
    addr = _safe(lambda: obj.address)
    size = _safe(lambda: obj.size)
    label = ""
    if "INTRINSIC" in op:
        name = _safe(lambda: obj.intrinsic.name)
        label = clean_text(name, 256) if isinstance(name, str) else ""
    elif op in _FIELD_TYPE_OPERANDS:
        label = _accessed_type_name(children, op)
    value = _expression_value(obj) if values and op in VALUE_SOURCE_OPS else None
    return NodeInfo(
        op,
        tuple(children),
        tuple(ints),
        addr if _is_address(addr) else None,
        value if _is_int(value) and -(1 << 63) <= value < (1 << 64) else None,
        size if _is_int(size) and 0 <= size <= 1 << 16 else None,
        label,
    )


describe_il_values = functools.partial(describe_il, values=True)
"""``describe_il`` that also records data-flow values (for the value search tier)."""


def _llils_at(func: Any, addr: int, arch: Any) -> list[Any]:
    getter = _attr(func, "get_llils_at")
    if callable(getter):
        found = _safe(lambda: list(getter(addr, arch)))
        if found is not None:
            return [item for item in found[:MAX_LLILS_PER_SITE] if item is not None]
    single = _safe(lambda: func.get_llil_at(addr, arch))
    return [single] if single is not None else []


def _containing_instruction(expr: Any) -> Any:
    index = _safe(lambda: expr.instr_index)
    il_function = _safe(lambda: expr.function)
    if _is_int(index) and il_function is not None:
        root = _safe(lambda: il_function[index])
        if root is not None and _is_il(root):
            return root
    return expr


def _root_key(root: Any) -> tuple[Any, Any]:
    return (_safe(lambda: root.instr_index), _safe(lambda: root.expr_index, id(root)))


def _mapped_roots(llils: list[Any], plural_name: str, single_name: str) -> list[Any]:
    """The instructions containing the expressions mapped from ``llils`` (``mlils`` or ``hlils``), unique, in order."""
    roots: list[Any] = []
    seen: set[tuple[Any, Any]] = set()
    for llil in llils:
        exprs = _safe(lambda: list(getattr(llil, plural_name)))
        if exprs is None:
            single = _safe(lambda: getattr(llil, single_name))
            exprs = [single] if single is not None else []
        for expr in exprs[:MAX_MLILS_PER_LLIL]:
            if not _is_il(expr):
                continue
            root = _containing_instruction(expr)
            key = _root_key(root)
            if key not in seen:
                seen.add(key)
                roots.append(root)
    return roots


def _mlil_roots(llils: list[Any]) -> list[Any]:
    return _mapped_roots(llils, "mlils", "mlil")


def _hlil_roots(llils: list[Any]) -> list[Any]:
    return _mapped_roots(llils, "hlils", "hlil")


@dataclass(frozen=True)
class SiteAccess:
    """One way the instruction at a reference site uses the target."""

    kind: AccessKind
    text: str
    offset: int | None = None
    size: int | None = None
    il_level: str = ""


@dataclass
class _SiteSearch:
    accesses: list[SiteAccess] = field(default_factory=list)
    pruned: bool = False
    seen: set[tuple[AccessKind, int | None]] = field(default_factory=set)

    def add(self, access: SiteAccess) -> None:
        key = (access.kind, access.offset)
        if key not in self.seen:
            self.seen.add(key)
            self.accesses.append(access)


def _search_roots(
    search: _SiteSearch,
    roots: list[Any],
    target: Target,
    bits: int,
    site: int,
    tier: str,
    level: str,
) -> None:
    describe = describe_il_values if tier == TIER_VALUE else describe_il
    for root in roots:
        tree = build_tree(root, describe, TREE_LIMITS)
        result = find_references(
            tree, target.start, target.end, address_bits=bits, site=site, strict_site=True, limits=TREE_LIMITS, tier=tier
        )
        search.pruned = search.pruned or result.truncated
        if not result.references:
            continue
        text = clean_text(_safe(lambda: str(root), ""), MAX_EXPR_TEXT)
        for reference in result.references:
            for kind in reference.kinds:
                search.add(SiteAccess(kind, text, reference.value - target.start, reference.access_size, level))


def classify_site(
    bv: Any,
    func: Any,
    arch: Any,
    addr: int,
    target: Target,
    bits: int,
    *,
    data_flow: bool = True,
) -> tuple[list[SiteAccess], bool, bool]:
    """How the code reference at ``addr`` uses the target: the accesses, whether IL matched, whether IL was pruned.

    The MLIL instructions mapped from the LLIL at the site are searched first for
    a constant in the target, then the LLIL itself; then (with ``data_flow``) the
    MLIL and the LLIL for an expression whose value Binary Ninja's data flow
    resolved into the target (``adrp``/``add``, ``lui``/``addiu``, ``$gp``- or
    ``ebx``-relative addresses).  Only expressions generated from ``addr`` (or of
    unknown origin) count: when MLIL folded this instruction into another one,
    what came from the other instructions is not attributed to this site.  When
    nothing matches, the reference is reported once as ``UNKNOWN`` with its
    disassembly text.  The third value tells whether an IL tree was too large to
    be searched completely.
    """
    search = _SiteSearch()
    if func is not None:
        llils = _llils_at(func, addr, arch)
        mlils = _mlil_roots(llils)
        tiers = [(TIER_CONSTANT, mlils, "MLIL"), (TIER_CONSTANT, llils, "LLIL")]
        if data_flow:
            tiers += [(TIER_VALUE, mlils, "MLIL data flow"), (TIER_VALUE, llils, "LLIL data flow")]
        for tier, roots, level in tiers:
            _search_roots(search, roots, target, bits, addr, tier, level)
            if search.accesses:
                return search.accesses, True, search.pruned
    return [SiteAccess(AccessKind.UNKNOWN, _disassembly(bv, addr, arch), None, None, "disassembly")], False, search.pruned


def _disassembly(bv: Any, addr: int, arch: Any) -> str:
    text = _safe(lambda: bv.get_disassembly(addr, arch))
    return clean_text(text, MAX_EXPR_TEXT) if isinstance(text, str) else ""


def _data_text(bv: Any, addr: int) -> str:
    found = _data_var_containing(bv, addr)
    base = found[0] if found is not None else addr
    name = symbol_name(bv, base)
    if not name:
        return "pointer in data"
    label = name if base == addr else f"{name}+{addr - base:#x}"
    return clean_text(f"pointer in data: {label}", MAX_EXPR_TEXT)


def _pointer_value(bv: Any, addr: int) -> int | None:
    value = _safe(lambda: bv.read_pointer(addr))
    return value if _is_address(value) else None


@dataclass
class Collection:
    """Result of :func:`collect_xrefs` and :func:`collect_type_field_xrefs`."""

    target: Target
    results: list[XrefResult] = field(default_factory=list)
    names: dict[int, str] = field(default_factory=dict)
    code_sites: int = 0
    data_sites: int = 0
    unresolved: int = 0
    """Code references whose IL held nothing that matched (reported as UNKNOWN with their disassembly)."""
    data_flow_sites: int = 0
    """Code references resolved through data flow rather than a constant."""
    pruned: int = 0
    """Code references whose IL was too large to be searched completely."""
    errors: int = 0
    truncated: bool = False
    cancelled: bool = False
    include_data: bool = True
    data_flow: bool = True
    max_refs: int = 0
    archs: dict[tuple[int, int], Any] = field(default_factory=dict)
    """``(function, address) -> architecture`` of each code site (for highlights)."""
    data_skipped: bool = False
    """Data references were asked for but not searched: the code pass stopped early (limit or cancel)."""


def search_info(collection: Collection, filter_lines: tuple[str, ...] = ()) -> SearchInfo:
    """The :class:`~xref_inspector.core.export.SearchInfo` of a collection, for exports."""
    counts = summarize(collection.results)
    return SearchInfo(
        truncated=collection.truncated,
        cancelled=collection.cancelled,
        errors=collection.errors,
        unresolved=collection.unresolved,
        pruned=collection.pruned,
        code_sites=collection.code_sites,
        data_sites=collection.data_sites,
        include_data=collection.include_data,
        data_flow=collection.data_flow,
        max_references=collection.max_refs or None,
        counts=tuple(counts.items()),
        filter=tuple(clean_text(line, MAX_NAME_TEXT) for line in filter_lines[:32]),
    )


def _references(call: Callable[[], Any]) -> Iterator[Any]:
    iterable = call()
    return iter(iterable)


def _code_refs(bv: Any, target: Target, limit: int) -> Iterator[Any]:
    length = target.length if target.length > 1 else None
    try:
        return _references(lambda: bv.get_code_refs(target.start, length, limit))
    except TypeError:  # API without max_items
        return _references(lambda: bv.get_code_refs(target.start, length))


def _data_refs(bv: Any, target: Target, limit: int) -> Iterator[Any]:
    length = target.length if target.length > 1 else None
    try:
        return _references(lambda: bv.get_data_refs(target.start, length, limit))
    except TypeError:
        return _references(lambda: bv.get_data_refs(target.start, length))


class _Collector:
    """Shared bookkeeping of the reference collectors."""

    def __init__(self, out: Collection, max_refs: int, progress: Progress | None, cancelled: Cancelled | None) -> None:
        if not _is_int(max_refs) or max_refs < 1:
            raise ValueError("max_refs must be a positive integer")
        out.max_refs = max_refs
        self.out = out
        self.max_refs = max_refs
        self.progress = progress
        self.cancelled = cancelled
        self.seen: set[tuple[int, int, AccessKind, int | None]] = set()
        self.visited: set[tuple[str, int, int]] = set()
        self.sites = 0
        # Ask the core for a bounded number of raw references; duplicates of a site
        # are rare, so twice the site limit is plenty.  Reaching the bound means the
        # list may have been cut, which is reported as truncation.
        self.raw_limit = 2 * max_refs + 1

    def add(self, result: XrefResult) -> None:
        if result.key not in self.seen:
            self.seen.add(result.key)
            self.out.results.append(result)

    def stop(self) -> bool:
        if self.cancelled is not None and _safe(self.cancelled, False):
            self.out.cancelled = True
        return self.out.cancelled

    def references(self, open_iterator: Callable[[], Iterator[Any]]) -> Iterator[Any]:
        try:
            iterator = open_iterator()
        except Exception:
            self.out.errors += 1
            return
        count = 0
        while not self.stop():
            if count >= self.raw_limit:
                self.out.truncated = True
                return
            try:
                item = next(iterator)
            except StopIteration:
                return
            except Exception:
                self.out.errors += 1
                return
            count += 1
            yield item

    def visit(self, kind: str, func_addr: int, addr: int) -> bool:
        """Count a new site; False when it was seen before or the site limit is reached."""
        key = (kind, func_addr, addr)
        if key in self.visited:
            return False
        if self.sites >= self.max_refs:
            self.out.truncated = True
            return False
        self.visited.add(key)
        self.sites += 1
        if self.progress is not None and self.sites % 256 == 0:
            sites = self.sites
            _safe(lambda: self.progress(f"Xref Inspector: {sites} references examined"))  # type: ignore[misc]
        return True

    def remember_function(self, func_addr: int, func: Any) -> None:
        if func_addr != NO_FUNCTION and func_addr not in self.out.names:
            self.out.names[func_addr] = function_name(func)


def collect_xrefs(
    bv: Any,
    target: Target,
    *,
    include_data: bool = True,
    max_refs: int = 10_000,
    data_flow: bool = True,
    progress: Progress | None = None,
    cancelled: Cancelled | None = None,
) -> Collection:
    """Classify every code reference (and, optionally, data reference) to ``target``.

    At most ``max_refs`` distinct reference sites are examined; ``truncated``
    tells when more may exist.  A site listed several times (one instruction that
    references several addresses of the target) is examined once.  ``data_flow``
    allows the data-flow tier of :func:`classify_site`.  ``progress`` receives
    status text and ``cancelled`` is polled between sites.
    """
    out = Collection(target, include_data=include_data, data_flow=data_flow)
    collector = _Collector(out, max_refs, progress, cancelled)
    bits = address_bits(bv)
    layout, base = _target_layout(bv, target)

    def field_name(offset: int | None, size: int | None) -> str:
        if layout is None or offset is None:
            return ""
        return field_label(layout, target.start + offset - base, size)

    for ref in collector.references(lambda: _code_refs(bv, target, collector.raw_limit)):
        addr = _safe(lambda: ref.address)
        if not _is_address(addr):
            out.errors += 1
            continue
        func = _safe(lambda: ref.function)
        arch = _safe(lambda: ref.arch)
        func_addr = _function_start(func)
        if ("code", func_addr, addr) in collector.visited:
            continue
        if not collector.visit("code", func_addr, addr):
            break
        out.code_sites += 1
        try:
            accesses, matched, pruned = classify_site(bv, func, arch, addr, target, bits, data_flow=data_flow)
        except Exception:
            out.errors += 1
            accesses, matched, pruned = [SiteAccess(AccessKind.UNKNOWN, "", None, None, "disassembly")], False, False
        if not matched:
            out.unresolved += 1
        elif accesses[0].il_level.endswith("data flow"):
            out.data_flow_sites += 1
        if pruned:
            out.pruned += 1
        if func_addr != NO_FUNCTION and arch is not None:
            out.archs[(func_addr, addr)] = arch
        for access in accesses:
            collector.add(
                XrefResult(
                    addr,
                    func_addr,
                    access.kind,
                    access.text,
                    access.offset,
                    access.size,
                    field_name(access.offset, access.size),
                    access.il_level,
                )
            )
        collector.remember_function(func_addr, func)
    if not include_data:
        return out
    if out.truncated or out.cancelled:
        out.data_skipped = True
        return out
    for pointer in collector.references(lambda: _data_refs(bv, target, collector.raw_limit)):
        if not _is_address(pointer):
            out.errors += 1
            continue
        if ("data", NO_FUNCTION, pointer) in collector.visited:
            continue
        if not collector.visit("data", NO_FUNCTION, pointer):
            break
        out.data_sites += 1
        value = _pointer_value(bv, pointer)
        offset = value - target.start if value is not None and target.start <= value < target.end else None
        collector.add(
            XrefResult(
                pointer, NO_FUNCTION, AccessKind.ADDR_TAKEN, _data_text(bv, pointer), offset, None, field_name(offset, None), "data"
            )
        )
    return out


# ---------------------------------------------------------------- type fields


@dataclass(frozen=True)
class StructInfo:
    """A structure or union type: its name, width and members ``(name, offset, width)``."""

    name: str
    width: int
    members: tuple[tuple[str, int, int], ...]
    qualified: Any = field(default=None, compare=False)
    """The type's own name object (a ``QualifiedName`` keeps namespaces apart), for queries."""


class ListingCancelled(Exception):
    """A listing (types, functions) stopped because its ``cancelled`` callback said so."""


def _stop_listing(count: int, cancelled: Cancelled | None) -> bool:
    """Raise :class:`ListingCancelled` at item ``count`` when ``cancelled`` (polled every :data:`CANCEL_POLL`) says so."""
    if cancelled is not None and count % CANCEL_POLL == 0 and _safe(cancelled, False):
        raise ListingCancelled("the listing was cancelled")
    return False


def list_structures(bv: Any, limit: int = MAX_STRUCTS, cancelled: Cancelled | None = None) -> list[StructInfo]:
    """The first ``limit`` structure and union types defined in ``bv``, sorted by name.

    ``cancelled`` is polled every :data:`CANCEL_POLL` types; when it says so,
    :class:`ListingCancelled` is raised.
    """
    types = _safe(lambda: bv.types)
    items = _safe(lambda: list(types.items()), []) if types is not None else []
    result: list[StructInfo] = []
    for count, item in enumerate(items or []):
        if count >= MAX_TYPE_SCAN or _stop_listing(count + 1, cancelled):
            break
        if not isinstance(item, tuple) or len(item) != 2:
            continue
        name, typ = item
        if _type_class(typ) != "StructureTypeClass":
            continue
        struct_name = clean_text(_safe(lambda: str(name), ""), MAX_NAME_TEXT)
        if not struct_name:
            continue
        members = []
        for member in (_safe(lambda: list(typ.members), []) or [])[:MAX_LAYOUT_MEMBERS]:
            offset = _safe(lambda: member.offset)
            member_name = clean_text(_safe(lambda: member.name, ""), MAX_NAME_TEXT)
            if not _is_int(offset) or offset < 0 or not member_name:
                continue
            members.append((member_name, offset, _type_width(_safe(lambda: member.type))))
        result.append(StructInfo(struct_name, _type_width(typ), tuple(members), name))
    result.sort(key=lambda info: (info.name.casefold(), info.name))
    return result[:limit]


@dataclass(frozen=True)
class TypeField:
    """A member of a structure type, as searched by :func:`collect_type_field_xrefs`.

    ``member`` is the member's path inside the type (``timeout``, ``inner.y``) and
    ``offset`` its offset from the start of the type; ``type_key`` is the name
    object to query Binary Ninja with (the display name ``type_name`` when
    ``None``).
    """

    type_name: str
    member: str
    offset: int
    width: int
    type_key: Any = field(default=None, compare=False)

    @property
    def target(self) -> Target:
        name = clean_text(f"{self.type_name}.{self.member}" if self.member else self.type_name, MAX_NAME_TEXT)
        return Target(self.offset, self.offset + max(1, self.width), name, "type-field")

    @property
    def query(self) -> Any:
        return self.type_name if self.type_key is None else self.type_key


def _name_parts(type_names: Any) -> list[str]:
    """The components of a token's ``typeNames`` (strings or UTF-8 bytes), cleaned; ``[]`` when unusable."""
    if isinstance(type_names, (str, bytes)) or type_names is None:
        type_names = [type_names] if type_names else []
    parts: list[str] = []
    for item in (_safe(lambda: list(type_names), []) or [])[:MAX_TYPE_NAME_PARTS]:
        if isinstance(item, bytes):
            item = item.decode("utf-8", errors="replace")
        text = clean_text(item, MAX_NAME_TEXT) if isinstance(item, str) else ""
        if not text:
            return []
        parts.append(text)
    return parts


def _qualified(parts: list[str]) -> Any:
    """A ``QualifiedName`` for ``parts`` (their ``::`` join when the API has none)."""
    maker = getattr(bn, "QualifiedName", None)
    made = _safe(lambda: maker(parts)) if callable(maker) else None
    return made if made is not None else "::".join(parts)


def _struct_layout(bv: Any, key: Any) -> Layout | None:
    """The layout of the structure (or union) type called ``key``; ``None`` for anything else."""
    typ = _safe(lambda: bv.get_type_by_name(key))
    if typ is None and not isinstance(key, str):
        typ = _safe(lambda: bv.get_type_by_name(str(key)))
    typ = _resolve_named(bv, typ) if typ is not None else None
    if typ is None or _type_class(typ) != "StructureTypeClass":
        return None
    layout = type_layout(bv, typ)
    return layout if layout is not None and layout.is_struct else None


def _type_field(type_name: str, info: FieldInfo, key: Any) -> TypeField:
    return TypeField(clean_text(type_name, MAX_NAME_TEXT), info.path, info.start, info.end - info.start, key)


def _recorded_type_fields(bv: Any, addr: int) -> list[tuple[Any, int]]:
    """``(type name, offset)`` of the type fields Binary Ninja records as accessed by the code at ``addr``."""
    getter = _attr(bv, "get_code_refs_for_type_fields_from")
    if not callable(getter):
        return []
    found = []
    for ref in (_safe(lambda: list(getter(addr)), []) or [])[:MAX_LIST_OPERAND]:
        name = _attr(ref, "name")
        offset = _attr(ref, "offset")
        if name is not None and _is_int(offset) and 0 <= offset <= MAX_ADDRESS:
            found.append((name, offset))
    return found


def _type_field_from_names(bv: Any, parts: list[str], value: Any, offset_token: bool, size: Any) -> TypeField | None:
    """The member a field token's own ``typeNames`` (outer type, then member names) describes."""
    members = parts[:-1] if offset_token else parts
    # the longest prefix of the names that is a structure type; a field token needs a member name after it
    for split in range(len(members) if offset_token else len(members) - 1, 0, -1):
        layout = _struct_layout(bv, _qualified(parts[:split]))
        if layout is None:
            continue
        type_name = "::".join(parts[:split])
        if not offset_token:
            info = field_by_path(layout, members[split:])
            return _type_field(type_name, info, _qualified(parts[:split])) if info is not None else None
        # .__offset(0x8).q: an access at ``value`` inside the member reached by the names, or inside the type
        base = field_by_path(layout, members[split:]) if members[split:] else FieldInfo("", 0, layout.width)
        if base is None or not _is_int(value) or not 0 <= value <= MAX_ADDRESS:
            return None
        offset = base.start + value
        width = size if _is_int(size) and 1 <= size <= 1 << 16 else 1
        if offset + width > MAX_ADDRESS + 1:  # e.g. a negative offset in two's complement
            return None
        label = field_label(layout, offset, width) or f"+{format_address(offset)}"
        return TypeField(clean_text(type_name, MAX_NAME_TEXT), clean_text(label, MAX_NAME_TEXT), offset, width, _qualified(parts[:split]))
    return None


def cursor_type_fields(
    bv: Any, addr: int, type_names: Any, value: Any, text: Any, *, offset_token: bool = False, size: Any = None
) -> list[TypeField]:
    """The structure members a field token under the cursor (``p->timeout``) stands for.

    ``type_names``, ``value``, ``text`` and ``size`` are the token's ``typeNames``,
    ``value``, ``text`` and ``size``; ``offset_token`` tells a ``StructOffsetToken``
    (``.__offset(0x8).q``, no member name) from a ``FieldNameToken``.  The type
    fields Binary Ninja records as accessed by the code at ``addr``
    (``get_code_refs_for_type_fields_from``) whose member has the token's name (or,
    for an offset token, whose offset is the token's) are preferred, since those
    are what :func:`collect_type_field_xrefs` finds; the token's own
    ``typeNames`` (the outer type, then the member names) are the fallback.
    Several entries come back when the access is recorded for several types
    (an outer structure and the inner one).
    """
    parts = _name_parts(type_names)
    member = "" if offset_token or not isinstance(text, str) else clean_text(text, MAX_NAME_TEXT).lstrip(".").strip()
    if not member and not offset_token:
        member = parts[-1] if parts else ""
    from_names = _type_field_from_names(bv, parts, value, offset_token, size) if len(parts) >= 2 else None
    matched: list[TypeField] = []
    for key, offset in _recorded_type_fields(bv, addr) if _is_address(addr) else []:
        layout = _struct_layout(bv, key)
        type_name = clean_text(_safe(lambda: str(key), ""), MAX_NAME_TEXT)
        if layout is None or not type_name:
            continue
        info: FieldInfo | None = None
        if member:
            info = field_named(layout, offset, member)
        elif from_names is not None:
            if offset == from_names.offset and type_name == from_names.type_name:
                info = FieldInfo(from_names.member, offset, offset + max(1, from_names.width))
        elif offset == value:
            width = size if _is_int(size) and 1 <= size <= 1 << 16 else 1
            if not _is_int(offset) or not 0 <= offset <= MAX_ADDRESS + 1 - width:
                continue
            label = field_label(layout, offset, width) or f"+{format_address(offset)}"
            info = FieldInfo(clean_text(label, MAX_NAME_TEXT), offset, offset + width)
        candidate = _type_field(type_name, info, key) if info is not None else None
        if candidate is not None and candidate not in matched:
            matched.append(candidate)
    if from_names is not None and from_names in matched:
        return [from_names]
    if matched:
        return matched[:MAX_REFERENCED]
    return [from_names] if from_names is not None else []


def _type_field_refs(bv: Any, type_name: Any, offset: int, limit: int) -> Iterator[Any]:
    try:
        return _references(lambda: bv.get_code_refs_for_type_field(type_name, offset, limit))
    except TypeError:
        return _references(lambda: bv.get_code_refs_for_type_field(type_name, offset))


def _classify_field_site(
    func: Any, arch: Any, addr: int, offset: int, type_name: str | None = None
) -> tuple[list[SiteAccess], bool]:
    search = _SiteSearch()
    llils = _llils_at(func, addr, arch) if func is not None else []
    for roots, level in ((_hlil_roots(llils), "HLIL"), (_mlil_roots(llils), "MLIL")):
        for root in roots:
            tree = build_tree(root, describe_il, TREE_LIMITS)
            result = find_field_accesses(
                tree, offset, site=addr, strict_site=True, limits=TREE_LIMITS, type_name=type_name
            )
            search.pruned = search.pruned or result.truncated
            if not result.references:
                continue
            text = clean_text(_safe(lambda: str(root), ""), MAX_EXPR_TEXT)
            for reference in result.references:
                for kind in reference.kinds:
                    search.add(SiteAccess(kind, text, 0, reference.access_size, level))
        if search.accesses:
            break
    return search.accesses, search.pruned


def collect_type_field_xrefs(
    bv: Any,
    type_name: str,
    member: str,
    offset: int,
    width: int,
    *,
    type_key: Any = None,
    max_refs: int = 10_000,
    progress: Progress | None = None,
    cancelled: Cancelled | None = None,
) -> Collection:
    """Classify every code reference to the member at ``offset`` of the structure type ``type_name``.

    ``type_key`` is the name object to query with (``StructInfo.qualified``); the
    display name ``type_name`` is used when it is ``None``.

    The sites come from ``get_code_refs_for_type_field``; each one is classified
    from the HLIL (then MLIL) field access at that offset, so ``p->field = x`` is a
    ``WRITE`` and ``x = p->field`` a ``READ``.  A site whose IL shows no such
    access is ``UNKNOWN`` with its disassembly.
    """
    if not _is_int(offset) or offset < 0 or not _is_int(width):
        raise ValueError("offset and width must be non-negative integers")
    target = TypeField(type_name, member, offset, width).target
    out = Collection(target, include_data=False, data_flow=False)
    collector = _Collector(out, max_refs, progress, cancelled)
    member_label = clean_text(member, MAX_NAME_TEXT)
    query = type_name if type_key is None else type_key
    searched_type = clean_text(_safe(lambda: str(query), "") or "", 256) or None
    for ref in collector.references(lambda: _type_field_refs(bv, query, offset, collector.raw_limit)):
        addr = _safe(lambda: ref.address)
        if not _is_address(addr):
            out.errors += 1
            continue
        func = _safe(lambda: ref.func)
        if func is None:
            func = _safe(lambda: ref.function)
        arch = _safe(lambda: ref.arch)
        func_addr = _function_start(func)
        if ("code", func_addr, addr) in collector.visited:
            continue
        if not collector.visit("code", func_addr, addr):
            break
        out.code_sites += 1
        size = _safe(lambda: ref.size)
        size = size if _is_int(size) and 1 <= size <= 1 << 16 else None
        try:
            accesses, pruned = _classify_field_site(func, arch, addr, offset, searched_type)
        except Exception:
            out.errors += 1
            accesses, pruned = [], False
        if pruned:
            out.pruned += 1
        if not accesses:
            out.unresolved += 1
            accesses = [SiteAccess(AccessKind.UNKNOWN, _disassembly(bv, addr, arch), 0, size, "disassembly")]
        if func_addr != NO_FUNCTION and arch is not None:
            out.archs[(func_addr, addr)] = arch
        for access in accesses:
            collector.add(
                XrefResult(addr, func_addr, access.kind, access.text, 0, access.size or size, member_label, access.il_level)
            )
        collector.remember_function(func_addr, func)
    return out


# ------------------------------------------------------------ function filter


def _candidate_names(func: Any) -> set[str]:
    names = set()
    for value in (
        _safe(lambda: func.name),
        _safe(lambda: func.symbol.short_name),
        _safe(lambda: func.symbol.full_name),
        _safe(lambda: func.symbol.raw_name),
    ):
        if isinstance(value, str) and value:
            names.add(value)
    return names


def resolve_function_filter(
    bv: Any, spec: FunctionFilter, cancelled: Cancelled | None = None
) -> tuple[set[int], list[str]]:
    """Start addresses of the functions named by ``spec`` and the items that matched nothing.

    An address selects every function containing it.  A name is looked up with
    ``get_functions_by_name`` and then compared with each function's name and
    symbol names.  ``cancelled`` is polled every :data:`CANCEL_POLL` functions of
    that comparison; when it says so, :class:`ListingCancelled` is raised.
    """
    starts: set[int] = set()
    unresolved: list[str] = []
    for address in spec.addresses:
        funcs = _safe(lambda: list(bv.get_functions_containing(address)), []) or []
        if not funcs:
            single = _safe(lambda: bv.get_function_at(address))
            funcs = [single] if single is not None else []
        found = {start for start in map(_function_start, funcs) if start != NO_FUNCTION}
        if found:
            starts |= found
        else:
            unresolved.append(format_address(address))
    missing: list[str] = []
    for name in spec.names:
        funcs = _safe(lambda: list(bv.get_functions_by_name(name)), []) or []
        found = {start for start in map(_function_start, funcs) if start != NO_FUNCTION}
        if found:
            starts |= found
        else:
            missing.append(name)
    if missing:
        wanted = set(missing)
        matched: dict[str, set[int]] = {}
        for count, func in enumerate(_safe(lambda: list(bv.functions), []) or []):
            if count >= MAX_FUNCTION_SCAN or _stop_listing(count + 1, cancelled):
                break
            start = _function_start(func)
            if start == NO_FUNCTION:
                continue
            for name in _candidate_names(func) & wanted:
                matched.setdefault(name, set()).add(start)
        for name in missing:
            if matched.get(name):
                starts |= matched[name]
            else:
                unresolved.append(name)
    return starts, unresolved


# ------------------------------------------------------------------ highlights


def _standard_color_name(color: Any) -> str | None:
    """Name of a standard highlight color (``"NoHighlightColor"`` for none); None for custom colors."""
    if color is None:
        return None
    style = _safe(lambda: color.style)
    if style is not None:
        style_name = _attr(style, "name")
        if not isinstance(style_name, str) and _is_int(style):
            style_name = _safe(lambda: bn.HighlightColorStyle(style).name)
        if style_name != "StandardHighlightColor":
            return None
    standard = _safe(lambda: color.color)
    name = _attr(standard, "name")
    if not isinstance(name, str) and _is_int(standard):
        name = _safe(lambda: bn.HighlightStandardColor(standard).name)
    return name if isinstance(name, str) else None


def _in_undo_group(bv: Any, work: Callable[[], None]) -> None:
    """Run ``work`` inside ``bv.undoable_transaction()`` when the view provides one.

    A transaction that cannot be opened or committed does not stop the work; the
    changes are then just not grouped into one undo step.
    """
    factory = _attr(bv, "undoable_transaction")
    context = _safe(factory) if callable(factory) else None
    try:
        type(context).__enter__(context)
    except Exception:
        work()
        return
    try:
        work()
    except BaseException as exc:
        _safe(lambda: type(context).__exit__(context, type(exc), exc, exc.__traceback__))
        raise
    try:
        type(context).__exit__(context, None, None, None)
    except Exception:
        log_warn("could not commit the undo transaction; the changes were kept")


def _function_for(bv: Any, func_addr: int, arch_name: str) -> Any:
    """The function starting at ``func_addr``, preferring the one of architecture ``arch_name``."""
    funcs = _safe(lambda: list(bv.get_functions_at(func_addr)), []) or []
    if arch_name:
        for func in funcs:
            if _arch_name(_safe(lambda: func.arch)) == arch_name:
                return func
    if funcs:
        return funcs[0]
    return _safe(lambda: bv.get_function_at(func_addr))


def _arch_by_name(name: str, func: Any) -> Any:
    if name:
        found = _safe(lambda: bn.Architecture[name])
        if found is not None:
            return found
    return _safe(lambda: func.arch)


def _get_highlight(func: Any, addr: int, arch: Any) -> Any:
    if arch is not None:
        color = _safe(lambda: func.get_instr_highlight(addr, arch))
        if color is not None:
            return color
    return _safe(lambda: func.get_instr_highlight(addr))


def _set_highlight(func: Any, addr: int, color: Any, arch: Any) -> None:
    if arch is not None:
        func.set_user_instr_highlight(addr, color, arch)
    else:
        func.set_user_instr_highlight(addr, color)


@dataclass
class HighlightOutcome:
    applied: int = 0
    foreign: int = 0
    """Sites already highlighted by someone else; left unchanged."""
    failed: int = 0
    over_limit: int = 0
    """Sites not highlighted because the highlight record is full."""
    data_pointers: int = 0
    """Pointers in data among the results: not code, so not highlighted."""
    applied_by_kind: dict[AccessKind, int] = field(default_factory=lambda: {kind: 0 for kind in COLOR_BY_KIND})
    ledger: HighlightLedger = field(default_factory=HighlightLedger)


def apply_highlights(
    bv: Any, results: list[XrefResult], ledger: HighlightLedger, archs: dict[tuple[int, int], Any] | None = None
) -> HighlightOutcome:
    """Highlight each referencing instruction with the color of its most significant access.

    Instructions that already carry a highlight not set by Xref Inspector are
    left alone.  ``archs`` gives the architecture of each ``(function,
    address)`` site (ARM and Thumb instructions differ).  Returns the updated
    highlight record (not yet stored).
    """
    outcome = HighlightOutcome(ledger=ledger)
    known = ledger.lookup()
    sites = site_kinds(results)
    outcome.data_pointers = len({result.addr for result in results if not result.in_function})
    entries: list[HighlightEntry] = []
    arch_map = archs or {}

    def work() -> None:
        room = MAX_LEDGER_ENTRIES - len(ledger)
        for (func_addr, addr), kind in sites.items():
            entry = known.get((func_addr, addr))
            if entry is None and room <= 0:
                outcome.over_limit += 1
                continue
            arch = arch_map.get((func_addr, addr))
            arch_name = _arch_name(arch) or (entry.arch if entry is not None else "")
            func = _function_for(bv, func_addr, arch_name)
            if func is None:
                outcome.failed += 1
                continue
            if arch is None and arch_name:
                arch = _arch_by_name(arch_name, func)
            current = _standard_color_name(_get_highlight(func, addr, arch))
            ours = entry is not None and current == entry.color
            if current != "NoHighlightColor" and not ours:
                outcome.foreign += 1
                continue
            color_name = COLOR_BY_KIND[kind]
            try:
                _set_highlight(func, addr, bn.HighlightStandardColor[color_name], arch)
            except Exception:
                outcome.failed += 1
                continue
            outcome.applied += 1
            outcome.applied_by_kind[kind] = outcome.applied_by_kind.get(kind, 0) + 1
            entries.append(HighlightEntry(func_addr, addr, color_name, arch_name or _arch_name(_safe(lambda: func.arch))))
            if entry is None:
                room -= 1

    _in_undo_group(bv, work)
    outcome.ledger = ledger.merged(entries)
    return outcome


@dataclass
class ClearOutcome:
    cleared: int = 0
    changed: int = 0
    """Highlights changed since Xref Inspector set them; left unchanged and no longer tracked."""
    missing: int = 0
    """Functions that no longer exist."""
    failed: int = 0
    skipped: int = 0
    """Recorded highlights outside the requested sites; kept."""
    ledger: HighlightLedger = field(default_factory=HighlightLedger)
    """What is left to clear (the sites that failed, and those not requested)."""


def clear_highlights(bv: Any, ledger: HighlightLedger, sites: set[tuple[int, int]] | None = None) -> ClearOutcome:
    """Remove the highlights recorded in ``ledger`` that still have the recorded color.

    With ``sites``, only the recorded highlights at those ``(function, address)``
    sites are removed; the others stay recorded.
    """
    outcome = ClearOutcome()
    kept: list[HighlightEntry] = []

    def work() -> None:
        for entry in ledger.entries:
            if sites is not None and entry.site not in sites:
                outcome.skipped += 1
                kept.append(entry)
                continue
            func = _function_for(bv, entry.func_addr, entry.arch)
            if func is None:
                outcome.missing += 1
                continue
            arch = _arch_by_name(entry.arch, func) if entry.arch else None
            current = _standard_color_name(_get_highlight(func, entry.addr, arch))
            if current != entry.color:
                outcome.changed += 1
                continue
            try:
                _set_highlight(func, entry.addr, bn.HighlightStandardColor.NoHighlightColor, arch)
            except Exception:
                outcome.failed += 1
                kept.append(entry)
                continue
            outcome.cleared += 1

    _in_undo_group(bv, work)
    outcome.ledger = HighlightLedger.of(kept)
    return outcome


class LedgerReadOnly(Exception):
    """The stored highlight record was written by a newer Xref Inspector: it must be neither used nor replaced."""


def _read_ledger(bv: Any, key: str, what: str) -> tuple[HighlightLedger | None, str | None]:
    """The record stored under ``key`` (``None`` when there is none or it is unusable) and a warning.

    Raises :class:`LedgerReadOnly` for a record written by a newer Xref Inspector.
    """
    try:
        raw = bv.query_metadata(key)
    except KeyError:
        return None, None
    except Exception as exc:
        return None, f"could not read {what} ({type(exc).__name__})"
    if isinstance(raw, (bytes, bytearray)):
        data: str | bytes = bytes(raw)
    elif isinstance(raw, str):
        data = raw
    else:
        return None, f"{what} has an unexpected type and was ignored"
    try:
        return HighlightLedger.from_json(data), None
    except NewerVersionError as exc:
        raise LedgerReadOnly(str(exc)) from None
    except ParseError as exc:
        return None, f"{what} is damaged and was ignored ({exc})"


def load_ledger(bv: Any) -> tuple[HighlightLedger, str | None]:
    """The stored highlight record and a warning when (part of) it had to be ignored.

    The record of an earlier version (:data:`LEGACY_LEDGER_KEY`) is read too and
    merged in (an entry under :data:`LEDGER_KEY` wins for the same site), so
    highlights recorded before an upgrade can still be cleared; :func:`save_ledger`
    then moves the merged record to :data:`LEDGER_KEY`.

    Raises :class:`LedgerReadOnly` when a newer Xref Inspector wrote either record,
    so that the caller leaves both unchanged instead of overwriting them.
    """
    current, warning = _read_ledger(bv, LEDGER_KEY, "the stored highlight record")
    legacy, legacy_warning = _read_ledger(bv, LEGACY_LEDGER_KEY, f"the highlight record of an earlier version ({LEGACY_LEDGER_KEY})")
    warnings = [text for text in (warning, legacy_warning) if text]
    ledger = current if current is not None else HighlightLedger()
    if legacy is not None and len(legacy):
        known = ledger.lookup()
        extra = [entry for entry in legacy.entries if entry.site not in known]
        room = MAX_LEDGER_ENTRIES - len(ledger)
        if len(extra) > room:
            warnings.append(
                f"{len(extra) - room} highlights of the record of an earlier version could not be carried over "
                "(the highlight record is full)"
            )
            extra = extra[: max(room, 0)]
        ledger = ledger.merged(extra)
    return ledger, ("; ".join(warnings) or None)


def _remove_metadata_key(bv: Any, key: str) -> None:
    remove = _attr(bv, "remove_metadata")
    if callable(remove):
        try:
            remove(key)
        except KeyError:
            pass


def _has_metadata_key(bv: Any, key: str) -> bool:
    try:
        bv.query_metadata(key)
    except KeyError:
        return False
    except Exception:
        return True  # unreadable, but present: still removed after a migration
    return True


def save_ledger(bv: Any, ledger: HighlightLedger) -> None:
    """Store ``ledger`` in the view metadata (an empty record removes the key).

    The record has then been carried over from :data:`LEGACY_LEDGER_KEY` (see
    :func:`load_ledger`), so that key is removed, but only after the new record
    was stored.
    """
    if len(ledger) == 0:
        _remove_metadata_key(bv, LEDGER_KEY)
    else:
        bv.store_metadata(LEDGER_KEY, ledger.to_json())
    if _has_metadata_key(bv, LEGACY_LEDGER_KEY):
        try:
            _remove_metadata_key(bv, LEGACY_LEDGER_KEY)
        except Exception as exc:
            log_warn(f"could not remove the highlight record of an earlier version ({type(exc).__name__})")


# ------------------------------------------------------------------ provenance


HASH_CHUNK = 1 << 20
HASH_PROGRESS_CHUNKS = 16
"""Hashing reports its progress every this many chunks (16 MiB)."""


def _file_sha256(path: str, progress: Progress | None = None, cancelled: Cancelled | None = None) -> str | None:
    """SHA-256 of the local file ``path`` (``""`` when it cannot or must not be read; ``None`` when ``cancelled`` stopped it).

    ``progress`` receives ``"hashing <file> (N MiB of M MiB)"`` every
    :data:`HASH_PROGRESS_CHUNKS` chunks; ``cancelled`` is polled before every chunk
    that is still to be read (a file read to its end always gets its digest). At most the
    size seen at the start is read; a file that grew meanwhile gets ``""``.
    """
    if path.replace("\\", "/").startswith("//"):
        return ""  # UNC or device path: never reach the network
    try:
        if not os.path.isfile(path):
            return ""
        total = os.path.getsize(path)
        if total > MAX_HASH_BYTES:
            return ""
        name = clean_text(path.replace("\\", "/").rsplit("/", 1)[-1], MAX_NAME_TEXT)
        total_mib = (total + (1 << 20) - 1) >> 20
        digest = hashlib.sha256()
        chunks = 0
        read = 0
        with open(path, "rb") as handle:
            while read < total:
                if cancelled is not None and _safe(cancelled, False):
                    return None
                chunk = handle.read(min(HASH_CHUNK, total - read))
                if not chunk:
                    break
                digest.update(chunk)
                read += len(chunk)
                chunks += 1
                if progress is not None and chunks % HASH_PROGRESS_CHUNKS == 0:
                    done = (chunks * HASH_CHUNK) >> 20
                    _safe(lambda: progress(f"Xref Inspector: hashing {name} ({done} MiB of {total_mib} MiB)"))
            if handle.read(1):
                return ""  # the file grew while it was hashed: no digest, and never read past its starting size
        return digest.hexdigest()
    except (OSError, ValueError):
        return ""


def describe_binary(
    bv: Any, *, hash_file: bool = True, progress: Progress | None = None, cancelled: Cancelled | None = None
) -> tuple[BinaryInfo, bool]:
    """:func:`binary_info`, and whether ``cancelled`` stopped the hashing (``sha256`` is then empty)."""
    path = _safe(lambda: bv.file.original_filename) or _safe(lambda: bv.file.filename) or ""
    path = path if isinstance(path, str) else ""
    platform = _safe(lambda: bv.platform)
    digest = _file_sha256(path, progress, cancelled) if path and hash_file else ""
    stopped = digest is None
    if stopped:
        log_warn("the SHA-256 of the file was not computed: hashing was cancelled; binary.sha256 is empty")
    info = BinaryInfo(
        file=clean_text(path.replace("\\", "/").rsplit("/", 1)[-1], MAX_NAME_TEXT),
        sha256=digest or "",
        view_type=clean_text(_safe(lambda: str(bv.view_type), ""), MAX_NAME_TEXT),
        arch=clean_text(_arch_name(_safe(lambda: bv.arch)), MAX_NAME_TEXT),
        platform=clean_text(_name_attribute(platform, ("name",)) if platform is not None else "", MAX_NAME_TEXT),
    )
    return info, stopped


def binary_info(bv: Any, *, hash_file: bool = True) -> BinaryInfo:
    """Where the results come from: the file name (and SHA-256 of the file on disk), view type, architecture and platform."""
    return describe_binary(bv, hash_file=hash_file)[0]


# -------------------------------------------------------------------- enums


@dataclass(frozen=True)
class EnumInfo:
    name: str
    members: tuple[tuple[str, int], ...]
    """Member names and resolved values, in declaration order."""
    width: int
    dropped: int = 0
    """Members not listed: values or names that could not be read or used, repeated names,
    and members beyond :data:`MAX_MEMBERS`."""


def _is_enumeration(typ: Any) -> bool:
    type_class = _safe(lambda: typ.type_class)
    name = _attr(type_class, "name")
    if isinstance(name, str):
        return name == "EnumerationTypeClass"
    return _safe(lambda: type_class == bn.TypeClass.EnumerationTypeClass, False) is True


def list_enums(bv: Any, limit: int = MAX_ENUMS, cancelled: Cancelled | None = None) -> list[EnumInfo]:
    """The first ``limit`` enumeration types defined in ``bv``, sorted by name (``cancelled``: see :func:`list_structures`)."""
    types = _safe(lambda: bv.types)
    items = _safe(lambda: list(types.items()), []) if types is not None else []
    result: list[EnumInfo] = []
    for count, item in enumerate(items or []):
        if count >= MAX_TYPE_SCAN or _stop_listing(count + 1, cancelled):
            break
        if not isinstance(item, tuple) or len(item) != 2:
            continue
        name, typ = item
        if not _is_enumeration(typ):
            continue
        width = _safe(lambda: int(typ.width))
        if not _is_int(width) or not 1 <= width <= 8:
            continue
        raw_members = _safe(lambda: list(typ.members), []) or []
        pairs = [
            (_safe(lambda: member.name), _safe(lambda: member.value, UNREADABLE)) for member in raw_members[:MAX_MEMBERS]
        ]
        enum_name = clean_text(_safe(lambda: str(name), ""), MAX_NAME_TEXT)
        if not enum_name:
            continue
        resolved = resolve_members(pairs, width)
        dropped = resolved.skipped + max(0, len(raw_members) - MAX_MEMBERS)
        if dropped:
            log_warn(f"{enum_name}: at least {dropped} members could not be read or used; they are not searched")
        result.append(EnumInfo(enum_name, tuple(resolved.values.items()), width, dropped))
    result.sort(key=lambda info: (info.name, info.width, info.members))
    return result[:limit]


def _token_type_name(token: Any) -> str:
    kind = _safe(lambda: token.type)
    name = _attr(kind, "name")
    if isinstance(name, str):
        return name
    if _is_int(kind):
        name = _safe(lambda: bn.InstructionTextTokenType(kind).name)
        if isinstance(name, str):
            return name
    return ""


def _display_override(bv: Any, func: Any, addr: int, value: int, operand: int) -> DisplayOverride | None:
    display = _safe(lambda: func.get_int_display_type(addr, value, operand))
    if display is None:
        return None
    display_name = _attr(display, "name")
    if not isinstance(display_name, str) and _is_int(display):
        display_name = _safe(lambda: bn.IntegerDisplayType(display).name)
    kind = display_kind_from_name(display_name)
    enum_name = ""
    if kind is DisplayKind.ENUM:
        type_id = _safe(lambda: func.get_int_enum_display_typeid(addr, value, operand))
        if isinstance(type_id, str) and type_id:
            qualified = _safe(lambda: bv.get_type_name_by_id(type_id))
            if qualified is not None:
                enum_name = clean_text(_safe(lambda: str(qualified), ""), MAX_NAME_TEXT)
    return DisplayOverride(kind, enum_name)


@dataclass
class EnumCollection:
    """Candidate constants gathered by :func:`collect_enum_constants`."""

    constants: list[tuple[int, int, str]] = field(default_factory=list)
    """``(address, constant, form)`` entries."""
    overrides: dict[tuple[int, int], DisplayOverride] = field(default_factory=dict)
    functions: dict[int, int] = field(default_factory=dict)
    """Instruction address -> function start."""
    names: dict[int, str] = field(default_factory=dict)
    data_addresses: set[int] = field(default_factory=set)
    """Addresses of the constants read from data variables."""
    instructions: int = 0
    il_instructions: int = 0
    function_count: int = 0
    data_variables: int = 0
    errors: int = 0
    truncated: bool = False
    cancelled: bool = False
    token_truncated: int = 0
    """Instructions whose text had more tokens than are read; the constants past the cap were not searched."""
    function_total: int = 0
    """Functions the search was to read (all of them, or those ``functions`` selects)."""
    stopped_in: str = ""
    """Name of the function being read when the instruction limit stopped the search."""
    stopped_at: int = 0
    """Position (1-based, of ``function_total``) of that function."""
    data_truncated: bool = False
    """The data variables were cut at :data:`MAX_DATA_VARS` (``truncated`` is set too)."""

    def add(self, addr: int, value: int, form: str, seen: set[tuple[int, int, str]]) -> bool:
        key = (addr, value, form)
        if key in seen:
            return False
        seen.add(key)
        self.constants.append(key)
        return True


class _CancelPoll:
    """Decides when a scan step polls ``cancelled`` (see :data:`ENUM_CANCEL_SECONDS`)."""

    def __init__(self, cancelled: Cancelled | None) -> None:
        self.cancelled = cancelled
        self.last = time.monotonic()

    def stop(self, count: int) -> bool:
        """Whether the scan stops after step ``count`` (1-based) because it was cancelled."""
        if self.cancelled is None:
            return False
        if count % 4096:
            if count % ENUM_CANCEL_POLL or time.monotonic() - self.last < ENUM_CANCEL_SECONDS:
                return False
        self.last = time.monotonic()
        return bool(_safe(self.cancelled, False))


def collect_enum_constants(
    bv: Any,
    matcher: EnumMatcher,
    *,
    max_instructions: int,
    use_il: bool = False,
    scan_data: bool = False,
    enum_name: str = "",
    functions: frozenset[int] | None = None,
    progress: Progress | None = None,
    cancelled: Cancelled | None = None,
    progress_detail: bool = False,
) -> EnumCollection:
    """Integer constants that ``matcher`` accepts, with their display overrides.

    The disassembly of every function is read (constants inside memory operands
    are skipped).  With ``use_il`` the MLIL of each function (constants Binary
    Ninja built from several instructions, ``AND`` masks that clear bits, bit
    tests) and the case values of its HLIL switches are read too.  With
    ``scan_data``, the members of data variables typed with the enumeration
    ``enum_name`` are read.  With ``functions`` (start addresses), only those
    functions are read.  At most ``max_instructions`` disassembly instructions
    (and as many IL instructions) are read.  With ``progress_detail`` the
    progress text also says which function of how many is being read.
    """
    out = EnumCollection()
    seen: set[tuple[int, int, str]] = set()
    poll = _CancelPoll(cancelled)
    all_functions = _safe(lambda: list(bv.functions), []) or []
    if functions is None:
        out.function_total = len(all_functions)
    else:
        out.function_total = sum(1 for func in all_functions if _function_start(func) in functions)
    position = 0
    for func in all_functions:
        if cancelled is not None and _safe(cancelled, False):
            out.cancelled = True
            break
        start = _function_start(func)
        if functions is not None and start not in functions:
            continue
        position += 1
        iterator = _safe(lambda: iter(func.instructions)) if start != NO_FUNCTION else None
        if iterator is None:
            out.errors += 1
            continue
        out.function_count += 1
        while True:
            try:
                item = next(iterator)
            except StopIteration:
                break
            except Exception:
                out.errors += 1
                break
            if out.instructions >= max_instructions:
                out.truncated = True
                out.stopped_in, out.stopped_at = function_name(func), position
                break
            out.instructions += 1
            if out.instructions % 4096 == 0 and progress is not None:
                text = f"Xref Inspector: {out.instructions} instructions scanned"
                if progress_detail:
                    text += f" (function {position} of {out.function_total})"
                _safe(lambda: progress(text))
            if poll.stop(out.instructions):
                out.cancelled = True
                break
            try:
                _collect_instruction(bv, func, start, item, matcher, out, seen)
            except Exception:
                out.errors += 1
        if use_il and not (out.truncated or out.cancelled):
            _collect_il(func, start, matcher, out, seen, max_instructions, cancelled)
            if out.truncated and not out.stopped_at:
                out.stopped_in, out.stopped_at = function_name(func), position
        if out.truncated or out.cancelled:
            break
    if scan_data and enum_name and not (out.truncated or out.cancelled):
        _collect_data(bv, matcher, enum_name, out, seen, cancelled)
    if out.token_truncated:
        log_warn(
            f"{out.token_truncated} instructions had more than {MAX_TOKENS} text tokens;"
            " the constants past that point were not searched"
        )
    return out


def _collect_instruction(
    bv: Any,
    func: Any,
    start: int,
    item: Any,
    matcher: EnumMatcher,
    out: EnumCollection,
    seen: set[tuple[int, int, str]],
) -> None:
    tokens, addr = item
    if not _is_address(addr):
        return
    token_list = list(tokens)
    triples = [
        (_token_type_name(token), _safe(lambda: token.value), _safe(lambda: token.operand))
        for token in token_list[:MAX_TOKENS]
    ]
    constants, cut = extract_token_constants(triples)
    if cut or len(token_list) > MAX_TOKENS:
        out.token_truncated += 1
    for value, operand in constants:
        if matcher.label_for(value) is None:
            continue
        key = (addr, value)
        override = _display_override(bv, func, addr, value, operand)
        if override is not None:
            existing = out.overrides.get(key)
            merged = combine_overrides([override] if existing is None else [existing, override], matcher.enum_name)
            if merged is not None:
                out.overrides[key] = merged
        if out.add(addr, value, FORM_PLAIN, seen):
            out.functions.setdefault(addr, start)
            if start not in out.names:
                out.names[start] = function_name(func)


def _il_instructions(il_function: Any) -> Iterator[Any]:
    instructions = _attr(il_function, "instructions")
    if instructions is None:
        return iter(())
    return iter(instructions)


def _describe_cases(obj: Any) -> NodeInfo | None:
    """Only the statement structure of an HLIL function and the values of its switch cases."""
    info = describe_il(obj)
    if info is None:
        return None
    op = info.op
    if op in ("HLIL_BLOCK", "HLIL_IF", "HLIL_WHILE", "HLIL_DO_WHILE", "HLIL_FOR", "HLIL_SWITCH", "HLIL_CASE"):
        children = []
        for entry in _safe(lambda: list(obj.detailed_operands), [])[:MAX_OPERANDS]:
            if not isinstance(entry, (tuple, list)) or len(entry) < 2 or entry[0] not in (_NESTED_STATEMENT_ROLES | {"values"}):
                continue
            role, value = entry[0], entry[1]
            items = value[:MAX_LIST_OPERAND * 256] if isinstance(value, (list, tuple)) else [value]
            children.extend((role, item) for item in items if _is_il(item))
        return NodeInfo(op, tuple(children), (), info.addr)
    if op in ("HLIL_CONST", "HLIL_CONST_PTR"):
        return info
    return NodeInfo(op, (), (), info.addr)


CASE_WALK_POLL = 1024
"""The HLIL switch-case walk polls ``cancelled`` every this many nodes."""


class _CaseWalk:
    """:func:`_describe_cases` that stops describing nodes once ``cancelled`` says so.

    :func:`~xref_inspector.core.iltree.build_tree` contains exceptions raised by
    ``describe``, so a cancelled walk is ended by describing every remaining node
    as unknown (no children); ``stopped`` then tells the tree is incomplete.
    """

    def __init__(self, cancelled: Cancelled | None) -> None:
        self.cancelled = cancelled
        self.count = 0
        self.stopped = False

    def describe(self, obj: Any) -> NodeInfo | None:
        if self.stopped:
            return None
        self.count += 1
        if self.cancelled is not None and self.count % CASE_WALK_POLL == 0 and _safe(self.cancelled, False):
            self.stopped = True
            return None
        return _describe_cases(obj)


def _collect_il(
    func: Any,
    start: int,
    matcher: EnumMatcher,
    out: EnumCollection,
    seen: set[tuple[int, int, str]],
    max_instructions: int,
    cancelled: Cancelled | None,
) -> None:
    def record(addr: int | None, fallback: int, value: int, form: str) -> None:
        site = addr if addr is not None else fallback
        if not _is_address(site) or matcher.classify(value, form) is None:
            return
        if out.add(site, value, form, seen):
            out.functions.setdefault(site, start)
            if start not in out.names:
                out.names[start] = function_name(func)

    poll = _CancelPoll(cancelled)
    mlil = _safe(lambda: func.mlil_if_available)
    if mlil is not None:
        try:
            for instruction in _il_instructions(mlil):
                if out.il_instructions >= max_instructions:
                    out.truncated = True
                    return
                out.il_instructions += 1
                if poll.stop(out.il_instructions):
                    out.cancelled = True
                    return
                fallback = _safe(lambda: instruction.address)
                constants, _ = tree_constants(build_tree(instruction, describe_il, ENUM_TREE_LIMITS), limits=ENUM_TREE_LIMITS)
                for constant in constants:
                    record(constant.addr, fallback, constant.value, constant.form)
        except Exception:
            out.errors += 1
    if cancelled is not None and _safe(cancelled, False):
        out.cancelled = True
        return
    hlil = _safe(lambda: func.hlil_if_available)
    root = _safe(lambda: hlil.root) if hlil is not None else None
    if root is not None:
        walk = _CaseWalk(cancelled)
        try:
            tree = build_tree(root, walk.describe, CASE_TREE_LIMITS)
            if walk.stopped:
                out.cancelled = True
                return
            constants, _ = tree_constants(tree, limits=CASE_TREE_LIMITS)
            fallback = _safe(lambda: root.address)
            for constant in constants:
                record(constant.addr, fallback, constant.value, constant.form)
        except Exception:
            out.errors += 1


def _type_enum_name(bv: Any, typ: Any) -> str:
    """Name of the enumeration ``typ`` is (or refers to), or ``""``."""
    if _type_class(typ) == "NamedTypeReferenceClass":
        name = _safe(lambda: str(typ.name), "")
        if name and _is_enumeration(_resolve_named(bv, typ)):
            return name
        return ""
    if _is_enumeration(typ):
        registered = _safe(lambda: typ.registered_name)
        return _safe(lambda: str(registered.name), "") if registered is not None else ""
    return ""


def _enum_slots(
    bv: Any, typ: Any, enum_name: str, base: int, limit: int, cancelled: Cancelled | None = None
) -> list[tuple[int, int]]:
    """``(address, width)`` of every slot of type ``enum_name`` inside a variable of type ``typ`` at ``base``.

    The elements of an array are only expanded when they can hold a slot: the
    enumeration itself, a structure or an array (a ``char[N]`` string is never
    walked element by element).  ``cancelled`` is polled every 1024 steps.
    """
    slots: list[tuple[int, int]] = []
    stack: list[tuple[Any, int, int]] = [(typ, base, 0)]
    budget = MAX_LAYOUT_NODES
    while stack and len(slots) < limit and budget > 0:
        budget -= 1
        if budget % 1024 == 0 and cancelled is not None and _safe(cancelled, False):
            break
        current, address, depth = stack.pop()
        if _type_enum_name(bv, current) == enum_name:
            width = _type_width(_resolve_named(bv, current))
            if 1 <= width <= 8:
                slots.append((address, width))
            continue
        if depth >= 16:
            continue
        resolved = _resolve_named(bv, current)
        kind = _type_class(resolved)
        if kind == "StructureTypeClass":
            for member in (_safe(lambda: list(resolved.members), []) or [])[:MAX_LAYOUT_MEMBERS]:
                offset = _safe(lambda: member.offset)
                member_type = _safe(lambda: member.type)
                if _is_int(offset) and offset >= 0 and member_type is not None:
                    stack.append((member_type, address + offset, depth + 1))
        elif kind == "ArrayTypeClass":
            element = _safe(lambda: resolved.element_type)
            count = _safe(lambda: int(resolved.count))
            width = _type_width(_resolve_named(bv, element)) if element is not None else 0
            if element is not None and _is_int(count) and width > 0:
                # A scalar element that is not the enumeration yields no slot: skip the
                # whole array instead of popping each element (same result, less work).
                if _type_enum_name(bv, element) != enum_name and _type_class(_resolve_named(bv, element)) not in (
                    "StructureTypeClass",
                    "ArrayTypeClass",
                ):
                    continue
                for index in range(min(count, limit - len(slots))):
                    stack.append((element, address + index * width, depth + 1))
    return slots


def _collect_data(
    bv: Any,
    matcher: EnumMatcher,
    enum_name: str,
    out: EnumCollection,
    seen: set[tuple[int, int, str]],
    cancelled: Cancelled | None,
) -> None:
    data_vars = _safe(lambda: bv.data_vars)
    items = _safe(lambda: list(data_vars.items()), []) if data_vars is not None else []
    little = "Big" not in _enum_name(_safe(lambda: bv.endianness))
    for count, item in enumerate(items or []):
        if count >= MAX_DATA_VARS:
            out.truncated = True
            out.data_truncated = True
            break
        if cancelled is not None and _safe(cancelled, False):
            out.cancelled = True
            break
        if not isinstance(item, tuple) or len(item) != 2 or not _is_address(item[0]):
            continue
        address, var = item
        typ = _safe(lambda: var.type)
        if typ is None:
            continue
        out.data_variables += 1
        try:
            slots = _enum_slots(bv, typ, enum_name, address, MAX_DATA_SLOTS, cancelled)
        except Exception:
            out.errors += 1
            continue
        for slot, width in slots:
            raw = _safe(lambda: bv.read(slot, width))
            if not isinstance(raw, (bytes, bytearray)) or len(raw) != width:
                continue
            value = int.from_bytes(bytes(raw), "little" if little else "big")
            if matcher.label_for(value) is not None and out.add(slot, value, FORM_PLAIN, seen):
                out.data_addresses.add(slot)
    else:
        # _enum_slots stops early when cancelled: a cut last variable must not look complete.
        if cancelled is not None and _safe(cancelled, False):
            out.cancelled = True
