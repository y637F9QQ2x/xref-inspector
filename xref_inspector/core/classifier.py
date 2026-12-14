"""Classify how an IL expression uses a referenced address.

The classifier works on Binary Ninja IL operation *names* (``"MLIL_LOAD"``) and
operand *roles* (``"src"``, ``"dest"``, ``"params"`` ...), so it needs nothing from
the Binary Ninja API.  There are two entry points:

:func:`classify_xref`
    One step: the reference is (inside) operand ``role`` of an expression whose
    operation is ``op``.
:func:`classify_path`
    The chain of ``(op, role)`` pairs from the expression that directly contains
    the reference up to the root instruction.  Pointer arithmetic (``ADD``,
    ``SUB`` minuend, ``SX``/``ZX``/``LOW_PART``) and call-parameter wrappers are
    looked through, and an HLIL dereference becomes a read or a write depending on
    whether it is the destination of an assignment.

Rules (``*`` means any role):

=================================  =================================================
operation family                   result
=================================  =================================================
loads (``MLIL_LOAD`` ...)          ``READ``
stores (``MLIL_STORE`` ...)        ``dest``: ``WRITE``, ``src``: ``ADDR_TAKEN``,
                                   other roles: ``UNKNOWN``
address-of                         ``ADDR_TAKEN``
calls and tail calls               ``params``/``stack``: ``ADDR_TAKEN``, *: ``CALL``
jumps (``*_JUMP``, ``*_JUMP_TO``,  ``CALL``
``LLIL_RET``)
system calls                       ``ADDR_TAKEN`` (every operand is an argument)
HLIL assignments                   ``dest``: ``WRITE``, ``src``: ``ADDR_TAKEN``,
                                   other roles: ``UNKNOWN``
HLIL dereferences                  ``index``: ``ADDR_TAKEN``, *: ``UNKNOWN``
value uses (assignments to         ``ADDR_TAKEN``
variables, arithmetic, compares,
returns, branches, pushes ...)
constants (the reference itself)   ``ADDR_TAKEN``
intrinsics                         by intrinsic name and parameter
                                   (:func:`classify_intrinsic`), else ``UNKNOWN``
``*_UNIMPL_MEM``, anything unknown ``UNKNOWN``
=================================  =================================================

Two leaf operations carry an implicit load: ``*_IMPORT`` (the value stored in an
import table slot, so the slot is read) and ``*_CONST_DATA`` (constant data
read from memory).  A reference found as such a leaf is a ``READ`` of the
referenced address, whatever uses the loaded value (:func:`classify_reference`).
"""

from __future__ import annotations

import itertools
import re
from types import MappingProxyType
from typing import Iterable

from .models import AccessKind

__all__ = (
    "ADDRESS_OF_OPS",
    "ASSIGN_OPS",
    "CALL_OPS",
    "DEREF_OPS",
    "FIELD_ACCESS_OPS",
    "IMPLICIT_LOAD_LEAF_OPS",
    "INTRINSIC_OPS",
    "JUMP_OPS",
    "KNOWN_OPS",
    "LEAF_OPS",
    "LOAD_OPS",
    "MAX_OP_LENGTH",
    "MAX_PATH_LENGTH",
    "MAX_ROLE_LENGTH",
    "REFERENCE_LEAF_OPS",
    "STORE_OPS",
    "STRUCT_ADDRESS_ROLES",
    "SYSCALL_OPS",
    "UNDETERMINED_OPS",
    "VALUE_OPS",
    "VALUE_SOURCE_OPS",
    "classify_intrinsic",
    "classify_path",
    "classify_reference",
    "classify_xref",
    "decisive_step",
    "is_known_op",
    "is_transparent",
    "normalize_op",
    "normalize_role",
)

MAX_OP_LENGTH = 64
MAX_ROLE_LENGTH = 64
MAX_PATH_LENGTH = 256
"""Entries of a path beyond this many are ignored."""

_MAX_RAW_LENGTH = 256


def _ops(level: str, names: str) -> frozenset[str]:
    return frozenset(f"{level}_{name}" for name in names.split())


_ARITHMETIC = (
    "ADD ADC SUB SBB AND OR XOR LSL LSR ASR ROL RLC ROR RRC MUL MULU_DP MULS_DP "
    "DIVU DIVU_DP DIVS DIVS_DP MODU MODU_DP MODS MODS_DP NEG NOT SX ZX LOW_PART "
    "ADD_OVERFLOW BSWAP POPCNT CLZ CTZ RBIT CLS MINS MAXS MINU MAXU ABS"
)
_COMPARISONS = "CMP_E CMP_NE CMP_SLT CMP_ULT CMP_SLE CMP_ULE CMP_SGE CMP_UGE CMP_SGT CMP_UGT TEST_BIT BOOL_TO_INT"

LOAD_OPS = _ops("MLIL", "LOAD LOAD_STRUCT LOAD_SSA LOAD_STRUCT_SSA") | _ops("LLIL", "LOAD LOAD_SSA")
STORE_OPS = _ops("MLIL", "STORE STORE_STRUCT STORE_SSA STORE_STRUCT_SSA STORE_OUTPUT") | _ops(
    "LLIL", "STORE STORE_SSA"
)
ADDRESS_OF_OPS = _ops("MLIL", "ADDRESS_OF ADDRESS_OF_FIELD") | _ops("HLIL", "ADDRESS_OF")
CALL_OPS = (
    _ops(
        "MLIL",
        "CALL CALL_UNTYPED CALL_SSA CALL_UNTYPED_SSA TAILCALL TAILCALL_UNTYPED TAILCALL_SSA TAILCALL_UNTYPED_SSA",
    )
    | _ops("LLIL", "CALL CALL_STACK_ADJUST TAILCALL CALL_SSA TAILCALL_SSA")
    | _ops("HLIL", "CALL TAILCALL CALL_SSA")
)
SYSCALL_OPS = (
    _ops("MLIL", "SYSCALL SYSCALL_UNTYPED SYSCALL_SSA SYSCALL_UNTYPED_SSA")
    | _ops("LLIL", "SYSCALL SYSCALL_SSA")
    | _ops("HLIL", "SYSCALL SYSCALL_SSA")
)
JUMP_OPS = _ops("MLIL", "JUMP JUMP_TO") | _ops("LLIL", "JUMP JUMP_TO RET") | _ops("HLIL", "JUMP")
ASSIGN_OPS = _ops("HLIL", "ASSIGN ASSIGN_UNPACK ASSIGN_MEM_SSA ASSIGN_UNPACK_MEM_SSA")
DEREF_OPS = _ops("HLIL", "DEREF DEREF_SSA DEREF_FIELD DEREF_FIELD_SSA ARRAY_INDEX ARRAY_INDEX_SSA")
UNDETERMINED_OPS = _ops("MLIL", "UNIMPL_MEM") | _ops("LLIL", "UNIMPL_MEM") | _ops("HLIL", "UNIMPL_MEM")
"""Known operations whose use of an address cannot be told from the operation alone."""

LEAF_OPS = (
    _ops("MLIL", "CONST CONST_PTR EXTERN_PTR IMPORT CONST_DATA")
    | _ops("LLIL", "CONST CONST_PTR EXTERN_PTR")
    | _ops("HLIL", "CONST CONST_PTR EXTERN_PTR IMPORT CONST_DATA")
)
"""Constant expressions: the reference itself."""

REFERENCE_LEAF_OPS = LEAF_OPS
"""Constant expressions that carry an integer which can be a referenced address.

For ``*_CONST_DATA`` the integer is the address the constant data was read from
(the adapter only reports it for plain ``ConstantDataValue`` data)."""

IMPLICIT_LOAD_LEAF_OPS = frozenset(op for op in LEAF_OPS if op.endswith(("_IMPORT", "_CONST_DATA")))
"""Leaves that stand for a value loaded from the address they carry: a reference is a ``READ``."""

INTRINSIC_OPS = (
    _ops("MLIL", "INTRINSIC INTRINSIC_SSA MEMORY_INTRINSIC_SSA")
    | _ops("LLIL", "INTRINSIC INTRINSIC_SSA MEMORY_INTRINSIC_SSA")
    | _ops("HLIL", "INTRINSIC INTRINSIC_SSA")
)
"""Intrinsic calls; their parameters are classified by intrinsic name (:func:`classify_intrinsic`).

Without a name (:func:`classify_xref`, :func:`classify_path`) they give ``UNKNOWN``."""

STRUCT_ADDRESS_ROLES = MappingProxyType(
    {
        "MLIL_LOAD_STRUCT": "src",
        "MLIL_LOAD_STRUCT_SSA": "src",
        "MLIL_STORE_STRUCT": "dest",
        "MLIL_STORE_STRUCT_SSA": "dest",
    }
)
"""Operations that access ``address operand + offset``, with the role of the address operand."""

_FIELD_KINDS = MappingProxyType(
    {
        **{op: AccessKind.READ for op in _ops("MLIL", "LOAD_STRUCT LOAD_STRUCT_SSA VAR_FIELD VAR_SSA_FIELD VAR_ALIASED_FIELD")},
        **{op: AccessKind.WRITE for op in _ops("MLIL", "STORE_STRUCT STORE_STRUCT_SSA SET_VAR_FIELD SET_VAR_SSA_FIELD SET_VAR_ALIASED_FIELD")},
        "MLIL_ADDRESS_OF_FIELD": AccessKind.ADDR_TAKEN,
    }
)
FIELD_ACCESS_OPS = _ops("HLIL", "DEREF_FIELD DEREF_FIELD_SSA STRUCT_FIELD") | frozenset(_FIELD_KINDS)
"""Expressions that access a structure member at an ``offset`` operand (used for type-field references).

The MLIL ones have a fixed access (a load or a variable-field read is ``READ``, a
store or a variable-field assignment ``WRITE``, ``ADDRESS_OF_FIELD``
``ADDR_TAKEN``); the HLIL ones depend on their context."""

_VAR_READS = (
    _ops("MLIL", "VAR VAR_FIELD VAR_SPLIT VAR_SSA VAR_SSA_FIELD VAR_ALIASED VAR_ALIASED_FIELD VAR_SPLIT_SSA")
    | _ops("LLIL", "REG REG_SPLIT REG_SSA REG_SSA_PARTIAL REG_SPLIT_SSA REG_STACK_REL REG_STACK_REL_SSA POP")
    | _ops("HLIL", "VAR VAR_SSA")
)
VALUE_SOURCE_OPS = _VAR_READS | _ops("MLIL", _ARITHMETIC) | _ops("LLIL", _ARITHMETIC) | _ops("HLIL", _ARITHMETIC) | LOAD_OPS | _ops(
    "HLIL", "DEREF DEREF_SSA"
)
"""Expressions whose run-time value (resolved by data flow) can be a referenced address.

Variables and registers, arithmetic and loads; statements, calls and constants
are not in this set (constants are matched directly)."""

VALUE_OPS = (
    _ops(
        "MLIL",
        f"{_ARITHMETIC} {_COMPARISONS} SET_VAR SET_VAR_FIELD SET_VAR_SPLIT SET_VAR_SSA SET_VAR_SSA_FIELD "
        "SET_VAR_SPLIT_SSA SET_VAR_ALIASED SET_VAR_ALIASED_FIELD RET IF PASS_BY_REF RETURN_BY_REF "
        "CALL_PARAM CALL_PARAM_SSA SEPARATE_PARAM_LIST SHARED_PARAM_SLOT",
    )
    | _ops(
        "LLIL",
        f"{_ARITHMETIC} {_COMPARISONS} SET_REG SET_REG_SPLIT SET_REG_SSA SET_REG_SSA_PARTIAL SET_REG_SPLIT_SSA "
        "SET_REG_STACK_REL SET_REG_STACK_REL_SSA SET_REG_STACK_ABS_SSA REG_STACK_PUSH SET_FLAG SET_FLAG_SSA "
        "PUSH IF CALL_PARAM SEPARATE_PARAM_LIST_SSA SHARED_PARAM_SLOT_SSA",
    )
    | _ops(
        "HLIL",
        f"{_ARITHMETIC} {_COMPARISONS} VAR_INIT VAR_INIT_SSA RET IF WHILE WHILE_SSA DO_WHILE DO_WHILE_SSA "
        "FOR FOR_SSA SWITCH CASE PASS_BY_REF RETURN_BY_REF STRUCT_INIT STRUCT_INIT_FIELD",
    )
)
"""Operations that use their operands as values: an address found there is taken."""

KNOWN_OPS = (
    LOAD_OPS
    | STORE_OPS
    | ADDRESS_OF_OPS
    | CALL_OPS
    | SYSCALL_OPS
    | JUMP_OPS
    | ASSIGN_OPS
    | DEREF_OPS
    | UNDETERMINED_OPS
    | LEAF_OPS
    | VALUE_OPS
    | INTRINSIC_OPS
)
"""Every operation name with an explicit rule; all other names classify as ``UNKNOWN``."""

_TRANSPARENT_PAIRS = frozenset(
    (f"{level}_{name}", role)
    for level in ("LLIL", "MLIL", "HLIL")
    for name, roles in (
        ("ADD", ("left", "right")),
        ("SUB", ("left",)),
        ("SX", ("src",)),
        ("ZX", ("src",)),
        ("LOW_PART", ("src",)),
    )
    for role in roles
)
_TRANSPARENT_ANY_ROLE = _ops("MLIL", "CALL_PARAM CALL_PARAM_SSA SEPARATE_PARAM_LIST SHARED_PARAM_SLOT") | _ops(
    "LLIL", "CALL_PARAM SEPARATE_PARAM_LIST_SSA SHARED_PARAM_SLOT_SSA"
)
_LVALUE_PROPAGATING = frozenset(
    {("HLIL_STRUCT_FIELD", "src"), ("HLIL_ARRAY_INDEX", "src"), ("HLIL_ARRAY_INDEX_SSA", "src")}
)

_ROLE_ALIASES = MappingProxyType(
    {
        "dst": "dest",
        "destination": "dest",
        "source": "src",
        "param": "params",
        "parameter": "params",
        "parameters": "params",
        "arg": "params",
        "args": "params",
        "argument": "params",
        "arguments": "params",
        "lhs": "left",
        "rhs": "right",
        "cond": "condition",
    }
)

_OP_RE = re.compile(r"[A-Z][A-Z0-9_]*")
_ROLE_RE = re.compile(r"[a-z][a-z0-9_]*")
_REPR_RE = re.compile(r"<\s*([A-Za-z_][A-Za-z0-9_.]*)\s*(?::\s*-?[0-9]+\s*)?>")
_INDEX_SUFFIX_RE = re.compile(r"\[\s*[0-9]*\s*\]$")


def normalize_op(il_op: object) -> str:
    """Canonical operation name, or ``""`` when ``il_op`` is not a plausible name.

    Accepts ``"MLIL_LOAD"``, ``"mlil_load"``, ``"MediumLevelILOperation.MLIL_LOAD"``
    and the ``repr`` form ``"<MediumLevelILOperation.MLIL_LOAD: 6>"``.  Only ASCII
    is accepted so that Unicode case mapping cannot forge a name.
    """
    if not isinstance(il_op, str) or len(il_op) > _MAX_RAW_LENGTH:
        return ""
    text = il_op.strip()
    match = _REPR_RE.fullmatch(text)
    if match:
        text = match.group(1)
    if "." in text:
        text = text.rsplit(".", 1)[1]
    if not text.isascii():
        return ""
    text = text.upper()
    if len(text) > MAX_OP_LENGTH or not _OP_RE.fullmatch(text):
        return ""
    return text


def normalize_role(role: object) -> str:
    """Canonical operand role (``"dest"``, ``"src"``, ``"params"`` ...), or ``""``.

    Lower-cases, strips a trailing list index (``"params[2]"``) and maps common
    aliases (``"dst"`` to ``"dest"``, ``"args"`` to ``"params"`` ...).
    """
    if not isinstance(role, str) or len(role) > _MAX_RAW_LENGTH:
        return ""
    text = _INDEX_SUFFIX_RE.sub("", role.strip()).strip()
    if not text.isascii():
        return ""
    text = text.lower()
    if len(text) > MAX_ROLE_LENGTH or not _ROLE_RE.fullmatch(text):
        return ""
    return _ROLE_ALIASES.get(text, text)


def is_known_op(il_op: object) -> bool:
    """True when the classifier has an explicit rule for ``il_op``."""
    return normalize_op(il_op) in KNOWN_OPS


def is_transparent(il_op: object, operand_role: object) -> bool:
    """True when :func:`classify_path` looks through this step (pointer arithmetic, parameter lists)."""
    op = normalize_op(il_op)
    return op in _TRANSPARENT_ANY_ROLE or (op, normalize_role(operand_role)) in _TRANSPARENT_PAIRS


def _classify(op: str, role: str) -> AccessKind:
    if op in LOAD_OPS:
        return AccessKind.READ
    if op in STORE_OPS or op in ASSIGN_OPS:
        if role == "dest":
            return AccessKind.WRITE
        if role == "src":
            return AccessKind.ADDR_TAKEN
        return AccessKind.UNKNOWN
    if op in ADDRESS_OF_OPS:
        return AccessKind.ADDR_TAKEN
    if op in CALL_OPS:
        if role in ("params", "stack"):
            return AccessKind.ADDR_TAKEN
        return AccessKind.CALL
    if op in JUMP_OPS:
        return AccessKind.CALL
    if op in SYSCALL_OPS:
        return AccessKind.ADDR_TAKEN
    if op in DEREF_OPS:
        return AccessKind.ADDR_TAKEN if role == "index" else AccessKind.UNKNOWN
    if op in VALUE_OPS or op in LEAF_OPS:
        return AccessKind.ADDR_TAKEN
    return AccessKind.UNKNOWN


def classify_xref(il_op: object, operand_role: object = "") -> AccessKind:
    """Classify a reference found in operand ``operand_role`` of an ``il_op`` expression.

    Never raises: unknown or malformed operation names give ``AccessKind.UNKNOWN``.

    >>> classify_xref("MLIL_LOAD", "src").name
    'READ'
    >>> classify_xref("MLIL_STORE", "dst").name
    'WRITE'
    """
    return _classify(normalize_op(il_op), normalize_role(operand_role))


def _steps(path: Iterable[object]) -> list[tuple[str, str]]:
    """Normalized steps; a path that cannot be iterated completely yields no steps."""
    steps: list[tuple[str, str]] = []
    try:
        entries = list(itertools.islice(iter(path), MAX_PATH_LENGTH))
    except Exception:
        return steps
    for entry in entries:
        if isinstance(entry, (tuple, list)) and len(entry) == 2:
            steps.append((normalize_op(entry[0]), normalize_role(entry[1])))
        else:
            steps.append(("", ""))
    return steps


def _transparent(step: tuple[str, str]) -> bool:
    return step[0] in _TRANSPARENT_ANY_ROLE or step in _TRANSPARENT_PAIRS


def _lvalue_context(steps: list[tuple[str, str]], index: int) -> AccessKind:
    while index < len(steps) and steps[index] in _LVALUE_PROPAGATING:
        index += 1
    if index >= len(steps):
        return AccessKind.READ
    op, role = steps[index]
    if op in ASSIGN_OPS and role == "dest":
        return AccessKind.WRITE
    if op in ADDRESS_OF_OPS:
        return AccessKind.ADDR_TAKEN
    return AccessKind.READ


def classify_path(path: Iterable[object]) -> AccessKind:
    """Classify a reference from its ``(op, role)`` chain, innermost first.

    ``path[0]`` is the expression that directly contains the reference and
    ``path[-1]`` the root instruction.  Never raises; an empty or malformed path
    gives ``AccessKind.UNKNOWN``.

    >>> classify_path([("MLIL_ADD", "left"), ("MLIL_LOAD", "src"), ("MLIL_SET_VAR", "src")]).name
    'READ'
    >>> classify_path([("HLIL_DEREF", "src"), ("HLIL_ASSIGN", "dest")]).name
    'WRITE'
    """
    steps = _steps(path)
    if not steps:
        return AccessKind.UNKNOWN
    index = 0
    while index < len(steps) - 1 and _transparent(steps[index]):
        index += 1
    op, role = steps[index]
    if op in DEREF_OPS and role == "src":
        return _lvalue_context(steps, index + 1)
    return _classify(op, role)


# ------------------------------------------------------------------ intrinsics

_R = (AccessKind.READ,)
_W = (AccessKind.WRITE,)
_RW = (AccessKind.READ, AccessKind.WRITE)
_V = (AccessKind.ADDR_TAKEN,)
_U = (AccessKind.UNKNOWN,)

_IntrinsicRule = tuple["re.Pattern[str]", tuple[tuple[int, tuple[AccessKind, ...]], ...], tuple[AccessKind, ...]]

_INTRINSIC_RULES: tuple[_IntrinsicRule, ...] = (
    # copies: (dest, src, n)
    (
        re.compile(
            r"_*(?:builtin_)?(?:memcpy|memmove|mempcpy|wmemcpy|wmemmove|wmempcpy|strcpy|strncpy|stpcpy|stpncpy|"
            r"wcscpy|wcsncpy|wcpcpy|strlcpy)(?:_chk)?"
        ),
        ((0, _W), (1, _R)),
        _V,
    ),
    # concatenation reads the destination to find its end, then writes it
    (re.compile(r"_*(?:builtin_)?(?:strcat|strncat|wcscat|wcsncat|strlcat)(?:_chk)?"), ((0, _RW), (1, _R)), _V),
    # fills: (dest, value, n)
    (re.compile(r"_*(?:builtin_)?(?:memset|wmemset|bzero|explicit_bzero)(?:_chk)?"), ((0, _W),), _V),
    # comparisons and scans read their pointer arguments
    (
        re.compile(
            r"_*(?:builtin_)?(?:memcmp|bcmp|strcmp|strncmp|strcasecmp|strncasecmp|wcscmp|wcsncmp|wmemcmp|strlen|"
            r"strnlen|wcslen|wcsnlen|memchr|strchr|strrchr|wcschr|strstr|wcsstr)"
        ),
        ((0, _R), (1, _R)),
        _V,
    ),
    # read-modify-write atomics (ARM LSE, compare-and-swap, swap, Interlocked*, compiler builtins)
    (
        re.compile(
            r"_*(?:(?:ld|st)(?:add|clr|eor|set|smax|smin|umax|umin)(?:a|l|al)?[bhwx]?|casp?(?:a|l|al)?[bh]?|"
            r"swp(?:a|l|al)?[bh]?|interlocked\w*|atomic\w*|sync_\w*|xchg\w*|cmpxchg\w*|xadd\w*)"
        ),
        (),
        _RW,
    ),
    # store-exclusive / store-release
    (re.compile(r"_*(?:stl?xr[bh]?|stl?xp|stlr[bh]?|stllr[bh]?|stlur[bh]?)"), (), _W),
    # load-exclusive / load-acquire
    (re.compile(r"_*(?:ldx[rp][bh]?|ldax[rp][bh]?|ldar[bh]?|ldapr[bh]?|ldlar[bh]?|ldapur[bh]?)"), (), _R),
    # x86 vector loads and stores whose pointer is not the first parameter (Intel signatures):
    # _mm_mask_loadu_epi8(src, k, mem), _mm512_maskz_load_ps(k, mem), _mm_loadh_pi(a, mem),
    # _mm_maskmoveu_si128(a, mask, mem)
    (re.compile(r"_mm\d*_mask_loadu?_\w+"), ((2, _R),), _V),
    (re.compile(r"_mm\d*_maskz_loadu?_\w+"), ((1, _R),), _V),
    (re.compile(r"_mm_load[hl]_p[di]"), ((1, _R),), _V),
    (re.compile(r"_mm_maskmoveu_si128|_m_maskmovq"), ((2, _W),), _V),
    # x86 vector stores and loads through a pointer (first parameter)
    (re.compile(r"_mm\d*_(?:mask_)?(?:store|storeu|stream|storel|storeh|maskstore|maskmoveu)\w*"), ((0, _W),), _V),
    (re.compile(r"_mm\d*_(?:mask_)?(?:load|loadu|loadl|loadh|lddqu|stream_load|maskload)\w*"), ((0, _R),), _V),
)
_MAX_INTRINSIC_NAME = 128


def classify_intrinsic(name: object, param_index: object) -> tuple[AccessKind, ...]:
    """Access kinds of a reference passed as parameter ``param_index`` of the intrinsic ``name``.

    Known families: the memory builtins Binary Ninja outlines (``__builtin_memcpy``:
    parameter 0 ``WRITE``, parameter 1 ``READ``; ``__builtin_memset``: parameter 0
    ``WRITE``; ``strcat``: parameter 0 ``READ`` and ``WRITE``; comparisons and
    ``strlen``: ``READ``), atomic read-modify-write intrinsics (``__ldadd``,
    ``__cas``, ``__swp``, ``_InterlockedIncrement`` ...: ``READ`` and ``WRITE``),
    store-exclusive/release (``__stxr``, ``__stlr``: ``WRITE``), load-exclusive/acquire
    (``__ldxr``, ``__ldar``: ``READ``) and x86 vector loads and stores through a
    pointer (``_mm_storeu_si128``: parameter 0 ``WRITE``).  For the atomic families
    every parameter counts as the memory operand, since their other parameters
    are data values.  A reference in another parameter of a known intrinsic is a
    value (``ADDR_TAKEN``); an unknown intrinsic gives ``UNKNOWN``.

    >>> [kind.name for kind in classify_intrinsic("__builtin_memcpy", 1)]
    ['READ']
    """
    if not isinstance(name, str) or not name or len(name) > _MAX_INTRINSIC_NAME or not name.isascii():
        return _U
    index = param_index if isinstance(param_index, int) and not isinstance(param_index, bool) else -1
    text = name.strip().lower()
    for pattern, by_index, default in _INTRINSIC_RULES:
        if pattern.fullmatch(text):
            for position, kinds in by_index:
                if position == index:
                    return kinds
            return default
    return _U


# ------------------------------------------------------------- full references


def decisive_step(path: Iterable[object]) -> int:
    """Index of the step of ``path`` that decides the access (pointer arithmetic skipped); -1 if empty."""
    steps = _steps(path)
    if not steps:
        return -1
    index = 0
    while index < len(steps) - 1 and _transparent(steps[index]):
        index += 1
    return index


def _int_list(values: object) -> list[int]:
    if not isinstance(values, (tuple, list)):
        return []
    return [value if isinstance(value, int) and not isinstance(value, bool) else -1 for value in values[:MAX_PATH_LENGTH]]


def _str_list(values: object) -> list[str]:
    if not isinstance(values, (tuple, list)):
        return []
    return [value if isinstance(value, str) else "" for value in values[:MAX_PATH_LENGTH]]


def _param_index(steps: list[tuple[str, str]], positions: list[int], index: int) -> int:
    """Parameter number of the reference at ``steps[index]``, looking through a parameter-list wrapper."""
    below = index - 1
    if below >= 0 and steps[below][0] in _TRANSPARENT_ANY_ROLE and below < len(positions):
        return positions[below]
    return positions[index] if index < len(positions) else -1


def classify_reference(
    path: Iterable[object],
    *,
    leaf_op: object = "",
    positions: object = (),
    labels: object = (),
) -> tuple[AccessKind, ...]:
    """Every access kind of one reference: usually one, two for an atomic read-modify-write.

    ``path`` is as for :func:`classify_path`.  ``leaf_op`` is the operation of the
    expression that matched: an implicit-load leaf (``*_IMPORT``,
    ``*_CONST_DATA``) is a ``READ``; a structure access matched by its offset
    (:data:`FIELD_ACCESS_OPS`) has the fixed access of an MLIL field operation, or
    for ``HLIL_DEREF_FIELD``/``HLIL_STRUCT_FIELD`` ``WRITE`` as the destination of
    an assignment, ``ADDR_TAKEN`` under an address-of and ``READ`` otherwise.  ``positions[i]`` is the position of the child among the
    operands of ``path[i]`` that share its role (the parameter number for call and
    intrinsic parameters) and ``labels[i]`` the label of the expression of
    ``path[i]`` (an intrinsic's name).  Never raises.

    >>> [k.name for k in classify_reference([("MLIL_CALL", "dest")], leaf_op="MLIL_IMPORT")]
    ['READ']
    >>> [k.name for k in classify_reference([("MLIL_INTRINSIC", "params")], positions=[0], labels=["__builtin_memset"])]
    ['WRITE']
    """
    leaf = normalize_op(leaf_op)
    steps = _steps(path)
    if leaf in IMPLICIT_LOAD_LEAF_OPS:
        return _R
    if leaf in _FIELD_KINDS:
        return (_FIELD_KINDS[leaf],)
    if leaf in FIELD_ACCESS_OPS:
        return (_lvalue_context(steps, 0),)
    if not steps:
        return _U
    index = decisive_step(steps)
    op, role = steps[index]
    if op in INTRINSIC_OPS and role == "params":
        names = _str_list(labels)
        name = names[index] if index < len(names) else ""
        return classify_intrinsic(name, _param_index(steps, _int_list(positions), index))
    return (classify_path(steps),)
