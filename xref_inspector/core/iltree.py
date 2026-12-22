"""Bounded IL expression trees and the search for references inside them.

The adapter turns Binary Ninja IL instructions into :class:`ILNode` trees with
:func:`build_tree`, passing a *describe* callback that reads one IL object and
returns a :class:`NodeInfo`.  :func:`find_references` then locates the
expressions that point into an address range and records, for each one, the
chain of ``(operation, role)`` pairs up to the root, ready for
:func:`~xref_inspector.core.classifier.classify_reference`.

There are two search tiers:

``"constant"``
    Constant leaves (``CONST``, ``CONST_PTR``, ``EXTERN_PTR``, ``IMPORT``,
    ``CONST_DATA``) whose value, or whose value plus the ``offset`` of the
    ``LOAD_STRUCT``/``STORE_STRUCT`` that uses it as its address, is in range.
``"value"``
    Expressions whose run-time value is known (``ILNode.value``, filled from
    Binary Ninja's data flow) or is the sum or difference of two constants, and
    lies in range: a register holding the address built by ``adrp``/``add`` or
    ``lui``/``addiu``, a ``$gp``-relative or ``ebx``-relative address, ``A + 0x20``
    landing in the next variable.  The search does not descend below a match.

:func:`find_field_accesses` finds structure member accesses by offset (for
references to a type field) and :func:`tree_constants` lists the integer
constants of a tree that are not part of an address computation (for
enumeration member uses).

Every walk is iterative and bounded by :class:`TreeLimits`; nothing here
recurses, so deeply nested or very large inputs cannot exhaust the stack.
Whatever a describe callback returns (or raises) is sanitized: a broken IL object
becomes an opaque node and the tree is marked ``truncated``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

from .classifier import (
    DEREF_OPS,
    FIELD_ACCESS_OPS,
    IMPLICIT_LOAD_LEAF_OPS,
    LOAD_OPS,
    REFERENCE_LEAF_OPS,
    STORE_OPS,
    STRUCT_ADDRESS_ROLES,
    VALUE_SOURCE_OPS,
    classify_reference,
    decisive_step,
    normalize_op,
    normalize_role,
)
from .models import MAX_ACCESS_SIZE, MAX_ADDRESS, AccessKind, fit_unsigned

__all__ = (
    "DEFAULT_LIMITS",
    "FORM_BIT",
    "FORM_CLEAR",
    "FORM_PLAIN",
    "MAX_INTS_PER_NODE",
    "MAX_LABEL",
    "TIERS",
    "TIER_BEST",
    "TIER_CONSTANT",
    "TIER_VALUE",
    "ILNode",
    "NodeInfo",
    "Reference",
    "SearchResult",
    "TreeConstant",
    "TreeLimits",
    "build_tree",
    "classify_tree",
    "find_field_accesses",
    "find_references",
    "tree_constants",
)

MAX_INTS_PER_NODE = 16
MAX_LABEL = 256
"""Longer operation names, roles or labels are treated as unknown."""

_MIN_VALUE = -(1 << 63)
_MAX_VALUE = (1 << 64) - 1

TIER_CONSTANT = "constant"
TIER_VALUE = "value"
TIER_BEST = "best"
"""Constants when any match, else values."""
TIERS = (TIER_CONSTANT, TIER_VALUE, TIER_BEST)

FORM_PLAIN = ""
FORM_CLEAR = "clear"
"""The constant is the mask of an ``AND``; its complement names the bits cleared."""
FORM_BIT = "bit"
"""The constant is a bit index (``TEST_BIT``); the value is ``1 << index``."""


@dataclass(frozen=True)
class TreeLimits:
    """Hard caps for building and searching one tree."""

    max_nodes: int = 2048
    max_depth: int = 64
    max_children: int = 256
    max_references: int = 64

    def __post_init__(self) -> None:
        for name in ("max_nodes", "max_depth", "max_children", "max_references"):
            value = getattr(self, name)
            if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= 1_000_000:
                raise ValueError(f"{name} must be an integer between 1 and 1000000")


DEFAULT_LIMITS = TreeLimits()


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


@dataclass(frozen=True)
class ILNode:
    """One IL expression: operation name, operand sub-expressions and integer operands.

    ``operands`` holds ``(role, child)`` pairs in operand order (a list operand such
    as call parameters contributes one pair per element, all with the same role).
    ``ints`` holds integer operands such as ``("constant", 0x404000)``.  ``addr`` is
    the address the expression was generated from, when known.  ``truncated`` marks
    a node whose description failed or whose operands were cut by a limit.
    ``value`` is the expression's run-time value when data flow knows it,
    ``size`` its width in bytes (0 or ``None`` when it has none) and ``label`` a
    name that refines the operation (an intrinsic's name).
    """

    op: str
    operands: tuple[tuple[str, ILNode], ...] = ()
    ints: tuple[tuple[str, int], ...] = ()
    addr: int | None = None
    truncated: bool = False
    value: int | None = None
    size: int | None = None
    label: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.op, str):
            raise TypeError("op must be a str")
        if not isinstance(self.operands, tuple):
            raise TypeError("operands must be a tuple")
        for entry in self.operands:
            if not (
                isinstance(entry, tuple)
                and len(entry) == 2
                and isinstance(entry[0], str)
                and isinstance(entry[1], ILNode)
            ):
                raise TypeError("operands must be (role, ILNode) pairs")
        if not isinstance(self.ints, tuple):
            raise TypeError("ints must be a tuple")
        for entry in self.ints:
            if not (isinstance(entry, tuple) and len(entry) == 2 and isinstance(entry[0], str) and _is_int(entry[1])):
                raise TypeError("ints must be (name, int) pairs")
        if self.addr is not None:
            if not _is_int(self.addr):
                raise TypeError("addr must be an int or None")
            if not 0 <= self.addr <= MAX_ADDRESS:
                raise ValueError("addr is outside the 64-bit address space")
        if not isinstance(self.truncated, bool):
            raise TypeError("truncated must be a bool")
        if self.value is not None:
            if not _is_int(self.value):
                raise TypeError("value must be an int or None")
            if not _MIN_VALUE <= self.value <= _MAX_VALUE:
                raise ValueError("value does not fit in 64 bits")
        if self.size is not None:
            if not _is_int(self.size):
                raise TypeError("size must be an int or None")
            if not 0 <= self.size <= MAX_ACCESS_SIZE:
                raise ValueError(f"size must be between 0 and {MAX_ACCESS_SIZE}")
        if not isinstance(self.label, str):
            raise TypeError("label must be a str")
        if len(self.label) > MAX_LABEL:
            raise ValueError(f"label is longer than {MAX_LABEL} characters")

    def int_value(self, name: str) -> int | None:
        """The first integer operand called ``name``, or ``None``."""
        for key, value in self.ints:
            if key == name:
                return value
        return None


@dataclass(frozen=True)
class NodeInfo:
    """What a describe callback reports about one IL object.

    ``children`` are ``(role, object)`` pairs; each object is described in turn.
    """

    op: str
    children: tuple[tuple[str, Any], ...] = ()
    ints: tuple[tuple[str, int], ...] = ()
    addr: int | None = None
    value: int | None = None
    size: int | None = None
    label: str = ""


class _Frame:
    __slots__ = ("addr", "built", "children", "ints", "label", "next", "op", "role", "size", "truncated", "value")

    def __init__(
        self,
        op: str,
        children: list[tuple[str, Any]],
        ints: tuple[tuple[str, int], ...],
        addr: int | None,
        role: str,
        truncated: bool,
        value: int | None = None,
        size: int | None = None,
        label: str = "",
    ) -> None:
        self.op = op
        self.children = children
        self.ints = ints
        self.addr = addr
        self.role = role
        self.truncated = truncated
        self.value = value
        self.size = size
        self.label = label
        self.next = 0
        self.built: list[tuple[str, ILNode]] = []


def _label(value: object) -> str:
    if isinstance(value, str) and len(value) <= MAX_LABEL:
        return value
    return ""


def _optional_int(value: object, low: int, high: int) -> int | None:
    return value if _is_int(value) and low <= value <= high else None  # type: ignore[operator, return-value]


def _describe(obj: object, role: str, describe: Callable[[Any], Any], limits: TreeLimits) -> _Frame:
    try:
        info = describe(obj)
    except Exception:
        return _Frame("", [], (), None, role, True)
    if info is None:
        return _Frame("", [], (), None, role, False)
    truncated = False
    try:
        op = _label(getattr(info, "op", ""))
        children_source = getattr(info, "children", ())
        ints_source = getattr(info, "ints", ())
        addr = getattr(info, "addr", None)
        value = getattr(info, "value", None)
        size = getattr(info, "size", None)
        label = _label(getattr(info, "label", ""))
    except Exception:
        return _Frame("", [], (), None, role, True)
    children: list[tuple[str, Any]] = []
    try:
        for entry in children_source:
            if len(children) >= limits.max_children:
                truncated = True
                break
            if isinstance(entry, tuple) and len(entry) == 2 and isinstance(entry[0], str):
                children.append((_label(entry[0]), entry[1]))
    except Exception:
        truncated = True
    ints: list[tuple[str, int]] = []
    try:
        for entry in ints_source:
            if len(ints) >= MAX_INTS_PER_NODE:
                break
            if isinstance(entry, tuple) and len(entry) == 2 and isinstance(entry[0], str) and _is_int(entry[1]):
                ints.append((_label(entry[0]), entry[1]))
    except Exception:
        truncated = True
    return _Frame(
        op,
        children,
        tuple(ints),
        _optional_int(addr, 0, MAX_ADDRESS),
        role,
        truncated,
        _optional_int(value, _MIN_VALUE, _MAX_VALUE),
        _optional_int(size, 0, MAX_ACCESS_SIZE),
        label,
    )


def build_tree(obj: object, describe: Callable[[Any], Any], limits: TreeLimits = DEFAULT_LIMITS) -> ILNode:
    """Build an :class:`ILNode` tree from ``obj`` by calling ``describe`` on every object.

    ``describe(obj)`` returns a :class:`NodeInfo` (or any object with the same
    attributes), or ``None`` for an object it does not understand.  Exceptions it
    raises are contained.  At most ``limits.max_nodes`` objects are described,
    the tree is at most ``limits.max_depth`` levels deep and each node keeps at
    most ``limits.max_children`` operands; nodes cut by a limit are ``truncated``.
    """
    if not callable(describe):
        raise TypeError("describe must be callable")
    if not isinstance(limits, TreeLimits):
        raise TypeError("limits must be a TreeLimits")
    budget = limits.max_nodes - 1
    stack = [_describe(obj, "", describe, limits)]
    while True:
        frame = stack[-1]
        if frame.next < len(frame.children):
            role, child = frame.children[frame.next]
            frame.next += 1
            if len(stack) >= limits.max_depth or budget <= 0:
                frame.truncated = True
                continue
            budget -= 1
            stack.append(_describe(child, role, describe, limits))
            continue
        stack.pop()
        node = ILNode(
            frame.op, tuple(frame.built), frame.ints, frame.addr, frame.truncated, frame.value, frame.size, frame.label
        )
        if not stack:
            return node
        stack[-1].built.append((frame.role, node))


@dataclass(frozen=True)
class Reference:
    """An expression inside a tree that points into the searched range."""

    value: int
    """The referenced address (normalized to the address width)."""
    leaf_op: str
    """Normalized operation of the matching expression."""
    path: tuple[tuple[str, str], ...]
    """``(operation, role)`` pairs from the containing expression up to the root."""
    addr: int | None
    """Address the matching expression was generated from, when known."""
    tier: str = TIER_CONSTANT
    """How it matched: :data:`TIER_CONSTANT` or :data:`TIER_VALUE`."""
    positions: tuple[int, ...] = field(default=(), compare=False)
    """``positions[i]``: position of the child among the operands of ``path[i]`` sharing its role."""
    labels: tuple[str, ...] = field(default=(), compare=False)
    """``labels[i]``: label (intrinsic name) of the expression of ``path[i]``."""
    sizes: tuple[int | None, ...] = field(default=(), compare=False)
    """``sizes[i]``: width of the expression of ``path[i]``."""
    leaf_size: int | None = field(default=None, compare=False)
    """Width of the matching expression itself."""

    @property
    def kinds(self) -> tuple[AccessKind, ...]:
        """Every access kind (two for an atomic read-modify-write)."""
        return classify_reference(self.path, leaf_op=self.leaf_op, positions=self.positions, labels=self.labels)

    @property
    def access(self) -> AccessKind:
        return self.kinds[0]

    @property
    def access_size(self) -> int | None:
        """Width in bytes of the load or store that accesses the address, when there is one."""
        if self.leaf_op in IMPLICIT_LOAD_LEAF_OPS or self.leaf_op in FIELD_ACCESS_OPS:
            return self.leaf_size or None
        index = decisive_step(self.path)
        if index < 0 or index >= len(self.sizes):
            return None
        op, role = self.path[index]
        sized = (
            op in LOAD_OPS
            or (op in STORE_OPS and normalize_role(role) == "dest")
            or (op in DEREF_OPS and normalize_role(role) == "src")
        )
        return (self.sizes[index] or None) if sized else None


@dataclass(frozen=True)
class SearchResult:
    references: tuple[Reference, ...]
    truncated: bool
    """True when part of the tree was not searched (a limit was hit or the tree was incomplete)."""


def _check_range(lo: object, hi: object, address_bits: object, site: object) -> None:
    if not _is_int(lo) or not _is_int(hi):
        raise TypeError("lo and hi must be ints")
    if not 0 <= lo < hi <= MAX_ADDRESS + 1:  # type: ignore[operator]
        raise ValueError("expected 0 <= lo < hi <= 2**64")
    if not _is_int(address_bits) or not 1 <= address_bits <= 64:  # type: ignore[operator]
        raise ValueError("address_bits must be between 1 and 64")
    if site is not None and not _is_int(site):
        raise TypeError("site must be an int or None")


def _check_common(root: object, limits: object, strict_site: object) -> None:
    if not isinstance(root, ILNode):
        raise TypeError("root must be an ILNode")
    if not isinstance(limits, TreeLimits):
        raise TypeError("limits must be a TreeLimits")
    if not isinstance(strict_site, bool):
        raise TypeError("strict_site must be a bool")


def _filter_site(references: list[Reference], site: int, strict: bool) -> list[Reference]:
    local = [reference for reference in references if reference.addr == site]
    if local:
        return local
    if strict:
        return [reference for reference in references if reference.addr is None]
    return references


class _Walk:
    """Iterative pre-order walk that remembers each node's parent, role and position."""

    def __init__(self, root: ILNode, limits: TreeLimits) -> None:
        self.limits = limits
        self.nodes: list[tuple[ILNode, int, str, int]] = []
        self.stack: list[tuple[ILNode, int, str, int, int]] = [(root, -1, "", 0, 1)]
        self.truncated = False

    def next(self) -> tuple[int, ILNode, int] | None:
        """``(index, node, depth)`` of the next node, or ``None`` at the end (or when the budget is spent)."""
        if not self.stack:
            return None
        if len(self.nodes) >= self.limits.max_nodes:
            self.truncated = True
            return None
        node, parent, role, position, depth = self.stack.pop()
        index = len(self.nodes)
        self.nodes.append((node, parent, role, position))
        if node.truncated:
            self.truncated = True
        return index, node, depth

    def descend(self, index: int, node: ILNode, depth: int) -> None:
        if not node.operands:
            return
        if depth >= self.limits.max_depth:
            self.truncated = True
            return
        operands = node.operands
        if len(operands) > self.limits.max_children:
            self.truncated = True
            operands = operands[: self.limits.max_children]
        seen: dict[str, int] = {}
        entries = []
        for child_role, child in operands:
            position = seen.get(child_role, 0)
            seen[child_role] = position + 1
            entries.append((child, index, child_role, position, depth + 1))
        self.stack.extend(reversed(entries))

    def parent(self, index: int) -> tuple[ILNode, str] | None:
        _, parent, role, _ = self.nodes[index]
        return None if parent < 0 else (self.nodes[parent][0], role)

    def make_reference(self, index: int, value: int, leaf_op: str, tier: str) -> Reference:
        path, positions, labels, sizes = [], [], [], []
        current = index
        while True:
            _, parent, role, position = self.nodes[current]
            if parent < 0:
                break
            parent_node = self.nodes[parent][0]
            path.append((parent_node.op, role))
            positions.append(position)
            labels.append(parent_node.label)
            sizes.append(parent_node.size)
            current = parent
        node = self.nodes[index][0]
        return Reference(
            value, leaf_op, tuple(path), node.addr, tier, tuple(positions), tuple(labels), tuple(sizes), node.size
        )


def _struct_offset(walk: _Walk, index: int) -> int | None:
    """The ``offset`` of the ``LOAD_STRUCT``/``STORE_STRUCT`` using the node at ``index`` as its address."""
    parent = walk.parent(index)
    if parent is None:
        return None
    parent_node, role = parent
    wanted = STRUCT_ADDRESS_ROLES.get(normalize_op(parent_node.op))
    if wanted is None or normalize_role(role) != wanted:
        return None
    return parent_node.int_value("offset")


def _in_range(candidates: list[int], lo: int, hi: int, bits: int) -> int | None:
    for candidate in candidates:
        address = fit_unsigned(candidate, bits)
        if address is not None and lo <= address < hi:
            return address
    return None


def _candidates(base: int, extra: int | None, struct_offset: int | None) -> list[int]:
    """Possible addresses: the effective address (with offsets) first, then the base itself."""
    total = base + (extra or 0)
    found = []
    if struct_offset:
        found.append(total + struct_offset)
    found.append(total)
    if extra:
        found.append(base)
    return found


_PLAIN_CONSTANT_SUFFIXES = ("_CONST", "_CONST_PTR")


def _folded(node: ILNode) -> int | None:
    """``a + b`` or ``a - b`` of two known operands, the value of a node with no data-flow value.

    An operand is known when it is a plain constant or carries a data-flow
    ``value`` (``gp + 0x10`` with ``gp`` resolved).
    """
    if len(node.operands) != 2:
        return None
    op = normalize_op(node.op)
    if not op.endswith(("_ADD", "_SUB")):
        return None
    values = []
    for _, child in node.operands:
        constant = child.int_value("constant") if normalize_op(child.op).endswith(_PLAIN_CONSTANT_SUFFIXES) else None
        known = constant if constant is not None else child.value
        if known is None:
            return None
        values.append(known)
    return values[0] + values[1] if op.endswith("_ADD") else values[0] - values[1]


def _search(root: ILNode, lo: int, hi: int, bits: int, limits: TreeLimits, tier: str) -> tuple[list[Reference], bool]:
    walk = _Walk(root, limits)
    references: list[Reference] = []
    full = False
    while True:
        step = walk.next()
        if step is None:
            break
        index, node, depth = step
        op = normalize_op(node.op)
        matched: int | None = None
        if tier == TIER_CONSTANT and op in REFERENCE_LEAF_OPS:
            constant = node.int_value("constant")
            if constant is not None:
                extra = node.int_value("offset") if op.endswith("_EXTERN_PTR") else None
                matched = _in_range(_candidates(constant, extra, _struct_offset(walk, index)), lo, hi, bits)
        elif tier == TIER_VALUE and index > 0 and op in VALUE_SOURCE_OPS:
            value = node.value if node.value is not None else _folded(node)
            if value is not None:
                matched = _in_range(_candidates(value, None, _struct_offset(walk, index)), lo, hi, bits)
        if matched is not None:
            if len(references) >= limits.max_references:
                full = True
                break
            references.append(walk.make_reference(index, matched, op, tier))
            if tier == TIER_VALUE:
                continue  # the matching value already accounts for everything below it
        walk.descend(index, node, depth)
    return references, walk.truncated or full


def find_references(
    root: ILNode,
    lo: int,
    hi: int,
    *,
    address_bits: int = 64,
    site: int | None = None,
    strict_site: bool = False,
    limits: TreeLimits = DEFAULT_LIMITS,
    tier: str = TIER_CONSTANT,
) -> SearchResult:
    """Find the expressions in ``root`` that point into ``[lo, hi)``.

    With ``tier="constant"`` (the default) these are the expressions in
    :data:`~xref_inspector.core.classifier.REFERENCE_LEAF_OPS` with a ``constant``
    integer operand (for ``*_EXTERN_PTR`` also ``constant + offset``, and for the
    address operand of a ``LOAD_STRUCT``/``STORE_STRUCT`` also ``constant +
    offset`` of that access).  With ``tier="value"`` they are the expressions in
    :data:`~xref_inspector.core.classifier.VALUE_SOURCE_OPS` (other than the root)
    whose ``value``, or folded constant sum, is in range; the search does not
    descend below them.  ``tier="best"`` gives the constant references when there
    are any (after the site filter) and the value references otherwise.
    Negative or sign-extended values are read as ``address_bits``-wide unsigned
    numbers.  References are returned in pre-order.

    ``site`` attributes references to one instruction address: when some
    references were generated from ``site``, only those are returned.  Otherwise
    all are returned, or, with ``strict_site``, only those whose address is
    unknown (references known to come from another instruction are dropped).
    """
    _check_common(root, limits, strict_site)
    _check_range(lo, hi, address_bits, site)
    if tier not in TIERS:
        raise ValueError(f"tier must be one of {', '.join(TIERS)}")
    order = [TIER_CONSTANT, TIER_VALUE] if tier == TIER_BEST else [tier]
    truncated = False
    references: list[Reference] = []
    for current in order:
        found, cut = _search(root, lo, hi, address_bits, limits, current)
        truncated = truncated or cut
        if site is not None:
            found = _filter_site(found, site, strict_site)
        references = found
        if references:
            break
    return SearchResult(tuple(references), truncated)


def classify_tree(
    root: ILNode,
    lo: int,
    hi: int,
    *,
    address_bits: int = 64,
    site: int | None = None,
    strict_site: bool = False,
    limits: TreeLimits = DEFAULT_LIMITS,
    tier: str = TIER_CONSTANT,
) -> tuple[tuple[AccessKind, ...], bool]:
    """Access kinds of the references in ``root`` (unique, first-seen order) and the truncation flag."""
    result = find_references(
        root, lo, hi, address_bits=address_bits, site=site, strict_site=strict_site, limits=limits, tier=tier
    )
    kinds: list[AccessKind] = []
    for reference in result.references:
        for kind in reference.kinds:
            if kind not in kinds:
                kinds.append(kind)
    return tuple(kinds), result.truncated


# -------------------------------------------------------------- type fields


_HLIL_FIELD_OPS = frozenset(op for op in FIELD_ACCESS_OPS if op.startswith("HLIL_"))


def _effective_access(node: ILNode, limits: TreeLimits) -> tuple[int, str] | None:
    """Offset of an HLIL field access from the start of the outermost structure it is in.

    ``a->inner.x`` is ``STRUCT_FIELD(DEREF_FIELD(a, inner), x)``: the outer
    expression accesses offset ``inner + x`` of ``*a``.  Returns ``(offset,
    label)`` with the label of the outermost access: the label of a field access
    names the structure type it accesses (empty when unknown), so this is the
    type that the offset is in.
    """
    total = node.int_value("offset")
    if total is None:
        return None
    current = node
    for _ in range(limits.max_depth):
        if normalize_op(current.op) != "HLIL_STRUCT_FIELD":
            break
        source = next((child for role, child in current.operands if normalize_role(role) == "src"), None)
        if source is None or normalize_op(source.op) not in _HLIL_FIELD_OPS:
            break
        inner = source.int_value("offset")
        if inner is None:
            break
        total += inner
        current = source
    return total, current.label


def find_field_accesses(
    root: ILNode,
    offset: int,
    *,
    site: int | None = None,
    strict_site: bool = False,
    limits: TreeLimits = DEFAULT_LIMITS,
    type_name: str | None = None,
) -> SearchResult:
    """Find the structure member accesses in ``root`` at ``offset``.

    These are the expressions in
    :data:`~xref_inspector.core.classifier.FIELD_ACCESS_OPS` whose ``offset``
    operand equals ``offset`` (for a nested ``HLIL_STRUCT_FIELD``, also the sum
    of the offsets down to the dereference).  Each :class:`Reference` has the
    access as ``leaf_op`` and ``value == offset``; its kinds come from its context
    (:func:`~xref_inspector.core.classifier.classify_reference`).  ``site`` and
    ``strict_site`` work as for :func:`find_references`.

    ``type_name`` is the structure type searched for.  A field access's ``label``
    names the type it accesses (empty when unknown).  When some access at
    ``offset`` is labelled ``type_name``, the accesses labelled with another type
    are dropped (``a->timeout = b->count`` with both members at the same offset
    is only a write of ``A.timeout``); otherwise every access is kept.
    """
    _check_common(root, limits, strict_site)
    if not _is_int(offset) or not 0 <= offset <= MAX_ADDRESS:
        raise ValueError("offset must be a non-negative 64-bit integer")
    if site is not None and not _is_int(site):
        raise TypeError("site must be an int or None")
    if type_name is not None and not isinstance(type_name, str):
        raise TypeError("type_name must be a str or None")
    walk = _Walk(root, limits)
    matches: list[tuple[Reference, frozenset[str]]] = []
    full = False
    while True:
        step = walk.next()
        if step is None:
            break
        index, node, depth = step
        op = normalize_op(node.op)
        if op in FIELD_ACCESS_OPS:
            types = set()
            if node.int_value("offset") == offset:
                types.add(node.label)
            effective = _effective_access(node, limits)
            if effective is not None and effective[0] == offset:
                types.add(effective[1])
            if types:
                if len(matches) >= limits.max_references:
                    full = True
                    break
                matches.append((walk.make_reference(index, offset, op, TIER_CONSTANT), frozenset(types)))
        walk.descend(index, node, depth)
    if type_name and any(type_name in types for _, types in matches):
        matches = [(reference, types) for reference, types in matches if type_name in types or "" in types]
    references = [reference for reference, _ in matches]
    found = references if site is None else _filter_site(references, site, strict_site)
    return SearchResult(tuple(found), walk.truncated or full)


# ------------------------------------------------------------ enum constants


@dataclass(frozen=True)
class TreeConstant:
    """An integer constant of a tree: ``value`` read with ``form`` (see :data:`FORM_CLEAR`, :data:`FORM_BIT`)."""

    value: int
    form: str
    addr: int | None


_ADDRESS_ARITHMETIC = ("_ADD", "_SUB", "_ZX", "_SX", "_LOW_PART")


def _is_address_computation(walk: _Walk, index: int) -> bool:
    """True when the node at ``index`` is (part of) the address operand of a memory access."""
    current = index
    for _ in range(walk.limits.max_depth):
        parent = walk.parent(current)
        if parent is None:
            return False
        parent_node, role = parent
        op = normalize_op(parent_node.op)
        role = normalize_role(role)
        if op in LOAD_OPS or (op in STORE_OPS and role == "dest") or (op in DEREF_OPS and role == "src"):
            return True
        if not op.endswith(_ADDRESS_ARITHMETIC):
            return False
        current = walk.nodes[current][1]
    return False


def tree_constants(root: ILNode, *, limits: TreeLimits = DEFAULT_LIMITS) -> tuple[tuple[TreeConstant, ...], bool]:
    """The integer constants of ``root`` that are values, and the truncation flag.

    ``*_CONST`` and ``*_CONST_PTR`` leaves are listed, except displacements and
    addresses inside the address operand of a load, store or dereference.  The
    mask of an ``AND`` is listed twice, as itself and as :data:`FORM_CLEAR` (its
    complement names the bits it clears).  The bit index operand of ``TEST_BIT``
    is listed as :data:`FORM_BIT` with ``value = 1 << index`` (indices 0 to 63).
    """
    if not isinstance(root, ILNode):
        raise TypeError("root must be an ILNode")
    if not isinstance(limits, TreeLimits):
        raise TypeError("limits must be a TreeLimits")
    walk = _Walk(root, limits)
    found: list[TreeConstant] = []
    # A node adds at most two entries (an AND mask), so this budget is only a
    # safety net; reaching it still reports the result as truncated.
    budget = 2 * limits.max_nodes
    full = False

    def add(item: TreeConstant) -> None:
        nonlocal full
        if len(found) < budget:
            found.append(item)
        else:  # pragma: no cover - the walk visits at most max_nodes nodes
            full = True

    while True:
        step = walk.next()
        if step is None:
            break
        index, node, depth = step
        op = normalize_op(node.op)
        constant = node.int_value("constant")
        if op.endswith(_PLAIN_CONSTANT_SUFFIXES) and constant is not None:
            parent = walk.parent(index)
            parent_op = normalize_op(parent[0].op) if parent else ""
            parent_role = normalize_role(parent[1]) if parent else ""
            if parent_op.endswith("_TEST_BIT") and parent_role == "right":
                if 0 <= constant < 64:
                    add(TreeConstant(1 << constant, FORM_BIT, node.addr))
            elif not _is_address_computation(walk, index):
                add(TreeConstant(constant, FORM_PLAIN, node.addr))
                if parent_op.endswith("_AND"):
                    add(TreeConstant(constant, FORM_CLEAR, node.addr))
        walk.descend(index, node, depth)
    return tuple(found), walk.truncated or full
