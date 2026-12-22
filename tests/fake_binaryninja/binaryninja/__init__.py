"""A small, inspectable stand-in for the parts of the Binary Ninja Python API used by Xref Inspector.

Names, signatures and enum values follow the real API (revision 775c3b5e of
``binaryninja-api``): ``get_text_line_input`` returns ``bytes``,
``get_choice_input`` encodes its choices with the ``charmap`` codec,
``Function.get_instr_highlight`` returns a ``HighlightColor`` whose ``color`` is a
plain ``int`` (as the real ctypes structure does), ``get_code_refs`` is a lazy
generator honouring ``max_items``, and so on.  Everything records what happened
so tests can assert on it.  ``reset()`` forgets all global state.

No Binary Ninja code is copied here; the names, signatures and enum values come
from the public ``binaryninja-api`` (MIT License, Vector 35 Inc).  See
``tests/fake_binaryninja/PROVENANCE.md`` for its notice.
"""

from __future__ import annotations

import contextlib
import enum
import itertools
import json
from typing import Any, Callable, Iterator

FAKE = True

# ------------------------------------------------------------------- enums

_LLIL_NAMES = """
LLIL_NOP LLIL_SET_REG LLIL_SET_REG_SPLIT LLIL_SET_FLAG LLIL_SET_REG_STACK_REL LLIL_REG_STACK_PUSH
LLIL_ASSERT LLIL_FORCE_VER LLIL_LOAD LLIL_STORE LLIL_PUSH LLIL_POP LLIL_REG LLIL_REG_SPLIT
LLIL_REG_STACK_REL LLIL_REG_STACK_POP LLIL_REG_STACK_FREE_REG LLIL_REG_STACK_FREE_REL LLIL_CONST
LLIL_CONST_PTR LLIL_EXTERN_PTR LLIL_FLOAT_CONST LLIL_FLAG LLIL_FLAG_BIT LLIL_ADD LLIL_ADC LLIL_SUB
LLIL_SBB LLIL_AND LLIL_OR LLIL_XOR LLIL_LSL LLIL_LSR LLIL_ASR LLIL_ROL LLIL_RLC LLIL_ROR LLIL_RRC
LLIL_MUL LLIL_MULU_DP LLIL_MULS_DP LLIL_DIVU LLIL_DIVU_DP LLIL_DIVS LLIL_DIVS_DP LLIL_MODU
LLIL_MODU_DP LLIL_MODS LLIL_MODS_DP LLIL_NEG LLIL_NOT LLIL_SX LLIL_ZX LLIL_LOW_PART LLIL_JUMP
LLIL_JUMP_TO LLIL_CALL LLIL_CALL_STACK_ADJUST LLIL_TAILCALL LLIL_RET LLIL_NORET LLIL_IF LLIL_GOTO
LLIL_FLAG_COND LLIL_FLAG_GROUP LLIL_CMP_E LLIL_CMP_NE LLIL_CMP_SLT LLIL_CMP_ULT LLIL_CMP_SLE
LLIL_CMP_ULE LLIL_CMP_SGE LLIL_CMP_UGE LLIL_CMP_SGT LLIL_CMP_UGT LLIL_TEST_BIT LLIL_BOOL_TO_INT
LLIL_ADD_OVERFLOW LLIL_SYSCALL LLIL_BP LLIL_TRAP LLIL_INTRINSIC LLIL_UNDEF LLIL_UNIMPL
LLIL_UNIMPL_MEM LLIL_FADD LLIL_FSUB LLIL_FMUL LLIL_FDIV LLIL_FSQRT LLIL_FNEG LLIL_FABS
LLIL_FLOAT_TO_INT LLIL_INT_TO_FLOAT LLIL_FLOAT_CONV LLIL_ROUND_TO_INT LLIL_FLOOR LLIL_CEIL
LLIL_FTRUNC LLIL_FCMP_E LLIL_FCMP_NE LLIL_FCMP_LT LLIL_FCMP_LE LLIL_FCMP_GE LLIL_FCMP_GT
LLIL_FCMP_O LLIL_FCMP_UO LLIL_SET_REG_SSA LLIL_SET_REG_SSA_PARTIAL LLIL_SET_REG_SPLIT_SSA
LLIL_SET_REG_STACK_REL_SSA LLIL_SET_REG_STACK_ABS_SSA LLIL_REG_SPLIT_DEST_SSA
LLIL_REG_STACK_DEST_SSA LLIL_REG_SSA LLIL_REG_SSA_PARTIAL LLIL_REG_SPLIT_SSA LLIL_REG_STACK_REL_SSA
LLIL_REG_STACK_ABS_SSA LLIL_REG_STACK_FREE_REL_SSA LLIL_REG_STACK_FREE_ABS_SSA LLIL_SET_FLAG_SSA
LLIL_ASSERT_SSA LLIL_FORCE_VER_SSA LLIL_FLAG_SSA LLIL_FLAG_BIT_SSA LLIL_CALL_SSA LLIL_SYSCALL_SSA
LLIL_TAILCALL_SSA LLIL_CALL_PARAM LLIL_CALL_STACK_SSA LLIL_CALL_OUTPUT_SSA
LLIL_SEPARATE_PARAM_LIST_SSA LLIL_SHARED_PARAM_SLOT_SSA LLIL_MEMORY_INTRINSIC_OUTPUT_SSA
LLIL_LOAD_SSA LLIL_STORE_SSA LLIL_INTRINSIC_SSA LLIL_MEMORY_INTRINSIC_SSA LLIL_REG_PHI
LLIL_REG_STACK_PHI LLIL_FLAG_PHI LLIL_MEM_PHI LLIL_BSWAP LLIL_POPCNT LLIL_CLZ LLIL_CTZ LLIL_RBIT
LLIL_CLS LLIL_MINS LLIL_MAXS LLIL_MINU LLIL_MAXU LLIL_ABS
"""

_MLIL_NAMES = """
MLIL_NOP MLIL_SET_VAR MLIL_SET_VAR_FIELD MLIL_SET_VAR_SPLIT MLIL_ASSERT MLIL_FORCE_VER MLIL_LOAD
MLIL_LOAD_STRUCT MLIL_STORE MLIL_STORE_STRUCT MLIL_VAR MLIL_VAR_FIELD MLIL_VAR_SPLIT
MLIL_ADDRESS_OF MLIL_ADDRESS_OF_FIELD MLIL_PASS_BY_REF MLIL_RETURN_BY_REF MLIL_CONST
MLIL_CONST_DATA MLIL_CONST_PTR MLIL_EXTERN_PTR MLIL_FLOAT_CONST MLIL_IMPORT MLIL_ADD MLIL_ADC
MLIL_SUB MLIL_SBB MLIL_AND MLIL_OR MLIL_XOR MLIL_LSL MLIL_LSR MLIL_ASR MLIL_ROL MLIL_RLC MLIL_ROR
MLIL_RRC MLIL_MUL MLIL_MULU_DP MLIL_MULS_DP MLIL_DIVU MLIL_DIVU_DP MLIL_DIVS MLIL_DIVS_DP MLIL_MODU
MLIL_MODU_DP MLIL_MODS MLIL_MODS_DP MLIL_NEG MLIL_NOT MLIL_SX MLIL_ZX MLIL_LOW_PART MLIL_JUMP
MLIL_JUMP_TO MLIL_RET_HINT MLIL_CALL MLIL_CALL_UNTYPED MLIL_CALL_PARAM MLIL_SEPARATE_PARAM_LIST
MLIL_SHARED_PARAM_SLOT MLIL_VAR_OUTPUT MLIL_VAR_OUTPUT_FIELD MLIL_STORE_OUTPUT MLIL_RET MLIL_NORET
MLIL_IF MLIL_GOTO MLIL_CMP_E MLIL_CMP_NE MLIL_CMP_SLT MLIL_CMP_ULT MLIL_CMP_SLE MLIL_CMP_ULE
MLIL_CMP_SGE MLIL_CMP_UGE MLIL_CMP_SGT MLIL_CMP_UGT MLIL_TEST_BIT MLIL_BOOL_TO_INT
MLIL_ADD_OVERFLOW MLIL_SYSCALL MLIL_SYSCALL_UNTYPED MLIL_TAILCALL MLIL_TAILCALL_UNTYPED
MLIL_INTRINSIC MLIL_FREE_VAR_SLOT MLIL_BP MLIL_TRAP MLIL_UNDEF MLIL_UNIMPL MLIL_UNIMPL_MEM
MLIL_FADD MLIL_FSUB MLIL_FMUL MLIL_FDIV MLIL_FSQRT MLIL_FNEG MLIL_FABS MLIL_FLOAT_TO_INT
MLIL_INT_TO_FLOAT MLIL_FLOAT_CONV MLIL_ROUND_TO_INT MLIL_FLOOR MLIL_CEIL MLIL_FTRUNC MLIL_FCMP_E
MLIL_FCMP_NE MLIL_FCMP_LT MLIL_FCMP_LE MLIL_FCMP_GE MLIL_FCMP_GT MLIL_FCMP_O MLIL_FCMP_UO
MLIL_SET_VAR_SSA MLIL_SET_VAR_SSA_FIELD MLIL_SET_VAR_SPLIT_SSA MLIL_SET_VAR_ALIASED
MLIL_SET_VAR_ALIASED_FIELD MLIL_VAR_SSA MLIL_VAR_SSA_FIELD MLIL_VAR_ALIASED MLIL_VAR_ALIASED_FIELD
MLIL_VAR_SPLIT_SSA MLIL_ASSERT_SSA MLIL_FORCE_VER_SSA MLIL_CALL_SSA MLIL_CALL_UNTYPED_SSA
MLIL_SYSCALL_SSA MLIL_SYSCALL_UNTYPED_SSA MLIL_TAILCALL_SSA MLIL_TAILCALL_UNTYPED_SSA
MLIL_CALL_PARAM_SSA MLIL_CALL_OUTPUT_SSA MLIL_VAR_OUTPUT_SSA MLIL_VAR_OUTPUT_SSA_FIELD
MLIL_VAR_OUTPUT_ALIASED MLIL_VAR_OUTPUT_ALIASED_FIELD MLIL_MEMORY_INTRINSIC_OUTPUT_SSA
MLIL_LOAD_SSA MLIL_LOAD_STRUCT_SSA MLIL_STORE_SSA MLIL_STORE_STRUCT_SSA MLIL_INTRINSIC_SSA
MLIL_MEMORY_INTRINSIC_SSA MLIL_FREE_VAR_SLOT_SSA MLIL_VAR_PHI MLIL_MEM_PHI MLIL_BLOCK_TO_EXPAND
MLIL_BSWAP MLIL_POPCNT MLIL_CLZ MLIL_CTZ MLIL_RBIT MLIL_CLS MLIL_MINS MLIL_MAXS MLIL_MINU MLIL_MAXU
MLIL_ABS
"""

_HLIL_NAMES = """
HLIL_NOP HLIL_BLOCK HLIL_IF HLIL_WHILE HLIL_DO_WHILE HLIL_FOR HLIL_SWITCH HLIL_CASE HLIL_BREAK
HLIL_CONTINUE HLIL_JUMP HLIL_RET HLIL_NORET HLIL_GOTO HLIL_LABEL HLIL_VAR_DECLARE HLIL_VAR_INIT
HLIL_ASSIGN HLIL_ASSIGN_UNPACK HLIL_FORCE_VER HLIL_ASSERT HLIL_VAR HLIL_STRUCT_FIELD
HLIL_ARRAY_INDEX HLIL_SPLIT HLIL_DEREF HLIL_DEREF_FIELD HLIL_ADDRESS_OF HLIL_PASS_BY_REF
HLIL_RETURN_BY_REF HLIL_CONST HLIL_CONST_DATA HLIL_CONST_PTR HLIL_EXTERN_PTR HLIL_FLOAT_CONST
HLIL_IMPORT HLIL_ADD HLIL_ADC HLIL_SUB HLIL_SBB HLIL_AND HLIL_OR HLIL_XOR HLIL_LSL HLIL_LSR
HLIL_ASR HLIL_ROL HLIL_RLC HLIL_ROR HLIL_RRC HLIL_MUL HLIL_MULU_DP HLIL_MULS_DP HLIL_DIVU
HLIL_DIVU_DP HLIL_DIVS HLIL_DIVS_DP HLIL_MODU HLIL_MODU_DP HLIL_MODS HLIL_MODS_DP HLIL_NEG HLIL_NOT
HLIL_SX HLIL_ZX HLIL_LOW_PART HLIL_CALL HLIL_CMP_E HLIL_CMP_NE HLIL_CMP_SLT HLIL_CMP_ULT
HLIL_CMP_SLE HLIL_CMP_ULE HLIL_CMP_SGE HLIL_CMP_UGE HLIL_CMP_SGT HLIL_CMP_UGT HLIL_TEST_BIT
HLIL_BOOL_TO_INT HLIL_ADD_OVERFLOW HLIL_SYSCALL HLIL_TAILCALL HLIL_INTRINSIC HLIL_BP HLIL_TRAP
HLIL_UNDEF HLIL_UNIMPL HLIL_UNIMPL_MEM HLIL_STRUCT_INIT HLIL_STRUCT_INIT_FIELD HLIL_FADD HLIL_FSUB
HLIL_FMUL HLIL_FDIV HLIL_FSQRT HLIL_FNEG HLIL_FABS HLIL_FLOAT_TO_INT HLIL_INT_TO_FLOAT
HLIL_FLOAT_CONV HLIL_ROUND_TO_INT HLIL_FLOOR HLIL_CEIL HLIL_FTRUNC HLIL_FCMP_E HLIL_FCMP_NE
HLIL_FCMP_LT HLIL_FCMP_LE HLIL_FCMP_GE HLIL_FCMP_GT HLIL_FCMP_O HLIL_FCMP_UO HLIL_UNREACHABLE
HLIL_WHILE_SSA HLIL_DO_WHILE_SSA HLIL_FOR_SSA HLIL_VAR_INIT_SSA HLIL_ASSIGN_MEM_SSA
HLIL_ASSIGN_UNPACK_MEM_SSA HLIL_FORCE_VER_SSA HLIL_ASSERT_SSA HLIL_VAR_SSA HLIL_VAR_SSA_PARTIAL
HLIL_ARRAY_INDEX_SSA HLIL_DEREF_SSA HLIL_DEREF_FIELD_SSA HLIL_CALL_SSA HLIL_SYSCALL_SSA
HLIL_INTRINSIC_SSA HLIL_VAR_PHI HLIL_MEM_PHI HLIL_BSWAP HLIL_POPCNT HLIL_CLZ HLIL_CTZ HLIL_RBIT
HLIL_CLS HLIL_MINS HLIL_MAXS HLIL_MINU HLIL_MAXU HLIL_ABS
"""

LowLevelILOperation = enum.IntEnum(  # type: ignore[misc]
    "LowLevelILOperation", [(name, index) for index, name in enumerate(_LLIL_NAMES.split())]
)
MediumLevelILOperation = enum.IntEnum(  # type: ignore[misc]
    "MediumLevelILOperation", [(name, index) for index, name in enumerate(_MLIL_NAMES.split())]
)
HighLevelILOperation = enum.IntEnum(  # type: ignore[misc]
    "HighLevelILOperation", [(name, index) for index, name in enumerate(_HLIL_NAMES.split())]
)

InstructionTextTokenType = enum.IntEnum(  # type: ignore[misc]
    "InstructionTextTokenType",
    [
        ("TextToken", 0), ("InstructionToken", 1), ("OperandSeparatorToken", 2), ("RegisterToken", 3),
        ("IntegerToken", 4), ("PossibleAddressToken", 5), ("BeginMemoryOperandToken", 6),
        ("EndMemoryOperandToken", 7), ("FloatingPointToken", 8), ("AnnotationToken", 9),
        ("CodeRelativeAddressToken", 10), ("ArgumentNameToken", 11), ("HexDumpByteValueToken", 12),
        ("HexDumpSkippedByteToken", 13), ("HexDumpInvalidByteToken", 14), ("HexDumpTextToken", 15),
        ("OpcodeToken", 16), ("StringToken", 17), ("CharacterConstantToken", 18), ("KeywordToken", 19),
        ("TypeNameToken", 20), ("FieldNameToken", 21), ("NameSpaceToken", 22),
        ("NameSpaceSeparatorToken", 23), ("TagToken", 24), ("StructOffsetToken", 25),
        ("StructOffsetByteValueToken", 26), ("StructureHexDumpTextToken", 27), ("GotoLabelToken", 28),
        ("CommentToken", 29), ("PossibleValueToken", 30), ("PossibleValueTypeToken", 31),
        ("ArrayIndexToken", 32), ("IndentationToken", 33), ("UnknownMemoryToken", 34),
        ("EnumerationMemberToken", 35), ("OperationToken", 36), ("BaseStructureNameToken", 37),
        ("BaseStructureSeparatorToken", 38), ("BraceToken", 39), ("ValueLocationToken", 40),
        ("CodeSymbolToken", 64), ("DataSymbolToken", 65), ("LocalVariableToken", 66), ("ImportToken", 67),
        ("AddressDisplayToken", 68), ("IndirectImportToken", 69), ("ExternalSymbolToken", 70),
        ("StackVariableToken", 71), ("AddressSeparatorToken", 72), ("CollapsedInformationToken", 73),
        ("CollapseStateIndicatorToken", 74), ("NewLineToken", 75),
    ],
)


class LogLevel(enum.IntEnum):
    DebugLog = 0
    InfoLog = 1
    WarningLog = 2
    ErrorLog = 3
    AlertLog = 4


class MessageBoxButtonSet(enum.IntEnum):
    OKButtonSet = 0
    YesNoButtonSet = 1
    YesNoCancelButtonSet = 2


class MessageBoxIcon(enum.IntEnum):
    InformationIcon = 0
    QuestionIcon = 1
    WarningIcon = 2
    ErrorIcon = 3


class MessageBoxButtonResult(enum.IntEnum):
    NoButton = 0
    YesButton = 1
    OKButton = 2
    CancelButton = 3


class SettingsScope(enum.IntFlag):
    SettingsInvalidScope = 0
    SettingsAutoScope = 1
    SettingsDefaultScope = 2
    SettingsUserScope = 4
    SettingsProjectScope = 8
    SettingsResourceScope = 16


class SymbolType(enum.IntEnum):
    FunctionSymbol = 0
    ImportAddressSymbol = 1
    ImportedFunctionSymbol = 2
    DataSymbol = 3
    ImportedDataSymbol = 4
    ExternalSymbol = 5
    LibraryFunctionSymbol = 6
    SymbolicFunctionSymbol = 7
    LocalLabelSymbol = 8


class HighlightStandardColor(enum.IntEnum):
    NoHighlightColor = 0
    BlueHighlightColor = 1
    GreenHighlightColor = 2
    CyanHighlightColor = 3
    RedHighlightColor = 4
    MagentaHighlightColor = 5
    YellowHighlightColor = 6
    OrangeHighlightColor = 7
    WhiteHighlightColor = 8
    BlackHighlightColor = 9


class HighlightColorStyle(enum.IntEnum):
    StandardHighlightColor = 0
    MixedHighlightColor = 1
    CustomHighlightColor = 2


class TypeClass(enum.IntEnum):
    VoidTypeClass = 0
    BoolTypeClass = 1
    IntegerTypeClass = 2
    FloatTypeClass = 3
    StructureTypeClass = 4
    EnumerationTypeClass = 5
    PointerTypeClass = 6
    ArrayTypeClass = 7
    FunctionTypeClass = 8
    VarArgsTypeClass = 9
    ValueTypeClass = 10
    NamedTypeReferenceClass = 11
    WideCharTypeClass = 12
    FragmentTypeClass = 13


class RegisterValueType(enum.IntEnum):
    UndeterminedValue = 0
    EntryValue = 1
    ConstantValue = 2
    ConstantPointerValue = 3
    ExternalPointerValue = 4
    StackFrameOffset = 5
    ReturnAddressValue = 6
    ImportedAddressValue = 7
    ConstantDataValue = 32768
    ConstantDataZeroExtendValue = 32769
    ConstantDataSignExtendValue = 32770
    ConstantDataAggregateValue = 32771


class Endianness(enum.IntEnum):
    LittleEndian = 0
    BigEndian = 1


class RegisterValue:
    """Mirror of ``variable.RegisterValue`` (``type``, ``value``, ``offset``)."""

    def __init__(self, value: int = 0, type: RegisterValueType = RegisterValueType.UndeterminedValue, offset: int = 0, size: int = 0) -> None:
        self.value = value
        self.type = type
        self.offset = offset
        self.size = size

    def __repr__(self) -> str:
        return f"<{self.type.name} {self.value:#x}+{self.offset:#x}>"


def pointer_value(value: int) -> RegisterValue:
    """Test helper: a ``ConstantPointerValue``."""
    return RegisterValue(value, RegisterValueType.ConstantPointerValue)


UNDETERMINED = RegisterValue()


class ILIntrinsic:
    """Mirror of ``lowlevelil.ILIntrinsic``: just its ``name``."""

    def __init__(self, name: str) -> None:
        self.name = name

    def __str__(self) -> str:
        return self.name


class IntegerDisplayType(enum.IntEnum):
    DefaultIntegerDisplayType = 0
    BinaryDisplayType = 1
    SignedOctalDisplayType = 2
    UnsignedOctalDisplayType = 3
    SignedDecimalDisplayType = 4
    UnsignedDecimalDisplayType = 5
    SignedHexadecimalDisplayType = 6
    UnsignedHexadecimalDisplayType = 7
    CharacterConstantDisplayType = 8
    PointerDisplayType = 9
    FloatDisplayType = 10
    DoubleDisplayType = 11
    EnumerationDisplayType = 12
    InvertedCharacterConstantDisplayType = 13
    UnsignedComplementDecimalDisplayType = 14
    UnsignedComplementHexadecimalDisplayType = 15


# --------------------------------------------------------------------- logging

log_messages: list[tuple[str, str, str]] = []
"""``(level, logger, text)`` for every message logged."""


def _log(level: str, text: Any, logger: str = "") -> None:
    if not isinstance(logger, str):
        raise TypeError("logger must be a str")
    log_messages.append((level, logger, str(text)))


def log_debug(text: Any, logger: str = "") -> None:
    _log("debug", text, logger)


def log_info(text: Any, logger: str = "") -> None:
    _log("info", text, logger)


def log_warn(text: Any, logger: str = "") -> None:
    _log("warn", text, logger)


def log_error(text: Any, logger: str = "") -> None:
    _log("error", text, logger)


def log_alert(text: Any, logger: str = "") -> None:
    _log("alert", text, logger)


def find_logs(level: str | None = None, contains: str = "") -> list[str]:
    """Logged texts filtered by level and substring (test helper)."""
    return [text for lvl, _, text in log_messages if (level is None or lvl == level) and contains in text]


# ------------------------------------------------------------------- UI state

_ui_enabled = True


def core_ui_enabled() -> bool:
    return _ui_enabled


def set_ui_enabled(value: bool) -> None:
    """Test helper: pretend to run in the UI (True) or headless (False)."""
    global _ui_enabled
    _ui_enabled = bool(value)


main_thread_calls: list[Callable[[], Any]] = []


def execute_on_main_thread(func: Callable[[], Any]) -> None:
    main_thread_calls.append(func)
    func()


def execute_on_main_thread_and_wait(func: Callable[[], Any]) -> None:
    main_thread_calls.append(func)
    func()


def is_main_thread() -> bool:
    return True


# --------------------------------------------------------------- PluginCommand


class PluginCommand:
    """Records registrations in ``PluginCommand.registered``."""

    registered: list[dict[str, Any]] = []

    @classmethod
    def _record(cls, kind: str, name: str, description: str, action: Any, is_valid: Any) -> None:
        if not isinstance(name, str) or not name:
            raise TypeError("name must be a non-empty str")
        if not isinstance(description, str):
            raise TypeError("description must be a str")
        if not callable(action):
            raise TypeError("action must be callable")
        if is_valid is not None and not callable(is_valid):
            raise TypeError("is_valid must be callable or None")
        cls.registered.append(
            {"kind": kind, "name": name, "description": description, "action": action, "is_valid": is_valid}
        )

    @classmethod
    def register(cls, name: str, description: str, action: Callable[..., Any], is_valid: Any = None) -> None:
        cls._record("global", name, description, action, is_valid)

    @classmethod
    def register_for_address(
        cls, name: str, description: str, action: Callable[..., Any], is_valid: Any = None
    ) -> None:
        cls._record("address", name, description, action, is_valid)

    @classmethod
    def register_for_range(cls, name: str, description: str, action: Callable[..., Any], is_valid: Any = None) -> None:
        cls._record("range", name, description, action, is_valid)

    @classmethod
    def register_for_function(
        cls, name: str, description: str, action: Callable[..., Any], is_valid: Any = None
    ) -> None:
        cls._record("function", name, description, action, is_valid)

    @classmethod
    def names(cls) -> list[str]:
        return [entry["name"] for entry in cls.registered]

    @classmethod
    def find(cls, name: str) -> dict[str, Any]:
        for entry in cls.registered:
            if entry["name"] == name:
                return entry
        raise KeyError(name)

    @classmethod
    def reset(cls) -> None:
        cls.registered.clear()


# -------------------------------------------------------------------- Settings


class Settings:
    """Dict-backed settings shared by every instance, with the schema checks the real core makes."""

    groups: dict[str, str] = {}
    schema: dict[str, dict[str, Any]] = {}
    values: dict[str, Any] = {}
    _types = {"array", "boolean", "number", "string", "object"}

    def __init__(self, instance_id: str | None = None, handle: Any = None) -> None:
        self.instance_id = instance_id or "default"

    def register_group(self, group: str, title: str) -> bool:
        if not isinstance(group, str) or not group or not isinstance(title, str):
            return False
        Settings.groups[group] = title
        return True

    @classmethod
    def _valid_value(cls, properties: dict[str, Any], value: Any) -> bool:
        kind = properties["type"]
        if kind == "boolean":
            return isinstance(value, bool)
        if kind == "number":
            if not isinstance(value, (int, float)) or isinstance(value, bool):
                return False
            low = properties.get("minValue")
            high = properties.get("maxValue")
            return (low is None or value >= low) and (high is None or value <= high)
        if kind == "string":
            return isinstance(value, str) and ("enum" not in properties or value in properties["enum"])
        if kind == "array":
            if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
                return False
            return "enum" not in properties or all(item in properties["enum"] for item in value)
        return isinstance(value, dict)

    def register_setting(self, key: str, properties: str) -> bool:
        if not isinstance(key, str) or "." not in key or key in Settings.schema:
            return False
        if key.split(".", 1)[0] not in Settings.groups:
            return False
        try:
            parsed = json.loads(properties)
        except (TypeError, ValueError):
            return False
        if not isinstance(parsed, dict):
            return False
        if not all(isinstance(parsed.get(field), str) for field in ("title", "type", "description")):
            return False
        if parsed["type"] not in self._types:
            return False
        if parsed["type"] == "array" and parsed.get("elementType") != "string":
            return False
        if "enum" in parsed:
            enum_values = parsed["enum"]
            if not isinstance(enum_values, list) or not all(isinstance(item, str) for item in enum_values):
                return False
            descriptions = parsed.get("enumDescriptions")
            if descriptions is not None and (not isinstance(descriptions, list) or len(descriptions) != len(enum_values)):
                return False
        if "ignore" in parsed and not all(isinstance(item, str) for item in parsed["ignore"]):
            return False
        if "default" in parsed and not self._valid_value(parsed, parsed["default"]):
            return False
        Settings.schema[key] = parsed
        return True

    def contains(self, key: str) -> bool:
        return key in Settings.schema

    def _get(self, key: str, fallback: Any) -> Any:
        if key in Settings.values:
            return Settings.values[key]
        if key in Settings.schema:
            return Settings.schema[key].get("default", fallback)
        return fallback

    def get_bool(self, key: str, resource: Any = None) -> bool:
        return bool(self._get(key, False))

    def get_integer(self, key: str, resource: Any = None) -> int:
        return int(self._get(key, 0))

    def get_double(self, key: str, resource: Any = None) -> float:
        return float(self._get(key, 0.0))

    def get_string(self, key: str, resource: Any = None) -> str:
        return str(self._get(key, ""))

    def get_string_list(self, key: str, resource: Any = None) -> list[str]:
        return list(self._get(key, []))

    def _set(self, key: str, value: Any) -> bool:
        if key not in Settings.schema or not self._valid_value(Settings.schema[key], value):
            return False
        Settings.values[key] = value
        return True

    def set_bool(self, key: str, value: bool, resource: Any = None, scope: Any = None) -> bool:
        return self._set(key, value)

    def set_integer(self, key: str, value: int, resource: Any = None, scope: Any = None) -> bool:
        return self._set(key, value)

    def set_string(self, key: str, value: str, resource: Any = None, scope: Any = None) -> bool:
        return self._set(key, value)

    def set_string_list(self, key: str, value: list[str], resource: Any = None, scope: Any = None) -> bool:
        return self._set(key, list(value))

    @classmethod
    def reset(cls) -> None:
        cls.groups.clear()
        cls.schema.clear()
        cls.values.clear()


# ------------------------------------------------------------ background tasks


class BackgroundTask:
    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False, handle: Any = None) -> None:
        self._progress = initial_progress_text
        self.progress_history = [initial_progress_text]
        self.can_cancel = can_cancel
        self._cancelled = False
        self.finished = False

    @property
    def progress(self) -> str:
        return self._progress

    @progress.setter
    def progress(self, value: str) -> None:
        self._progress = str(value)
        self.progress_history.append(self._progress)
        limit = BackgroundTaskThread.cancel_after_updates
        if limit is not None and len(self.progress_history) - 1 >= limit:
            self._cancelled = True

    @property
    def cancelled(self) -> bool:
        return self._cancelled

    @cancelled.setter
    def cancelled(self, value: bool) -> None:
        if value:
            self._cancelled = True

    def cancel(self) -> None:
        self._cancelled = True

    def finish(self) -> None:
        self.finished = True


class BackgroundTaskThread(BackgroundTask):
    """``start()`` runs ``run()`` synchronously so that tests stay deterministic."""

    started: list[BackgroundTaskThread] = []
    cancel_after_updates: int | None = None
    """Test hook: tasks report cancellation after this many progress updates."""
    cancel_immediately: bool = False
    """Test hook: tasks start out cancelled."""

    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False) -> None:
        BackgroundTask.__init__(self, initial_progress_text, can_cancel)
        if BackgroundTaskThread.cancel_immediately:
            self._cancelled = True

    def run(self) -> None:
        pass

    def start(self) -> None:
        BackgroundTaskThread.started.append(self)
        try:
            self.run()
        finally:
            self.finish()

    def join(self, timeout: float | None = None) -> None:
        pass


# ----------------------------------------------------------------- interaction

_answers: dict[str, list[Any]] = {}
interaction_calls: list[tuple[str, tuple[Any, ...]]] = []
reports: list[dict[str, Any]] = []
message_boxes: list[dict[str, Any]] = []


def queue_answers(function_name: str, *values: Any) -> None:
    """Script the next return values of an interaction function."""
    _answers.setdefault(function_name, []).extend(values)


def _answer(function_name: str, default: Any = None) -> Any:
    queue = _answers.get(function_name)
    if queue:
        return queue.pop(0)
    return default


def get_text_line_input(prompt: str, title: str) -> bytes | None:
    interaction_calls.append(("get_text_line_input", (prompt, title)))
    value = _answer("get_text_line_input")
    if isinstance(value, str):
        return value.encode("utf-8")  # the real function returns bytes
    return value


def get_choice_input(prompt: str, title: str, choices: list[str]) -> int | None:
    for choice in choices:
        str(choice).encode("charmap")  # the real function does this and raises the same way
    interaction_calls.append(("get_choice_input", (prompt, title, list(choices))))
    return _answer("get_choice_input")


def get_large_choice_input(prompt: str, title: str, choices: list[str]) -> int | None:
    """Filterable list of the UI; a queued exception instance is raised (as without an interaction handler)."""
    for choice in choices:
        str(choice).encode("charmap")  # the real function does this and raises the same way
    interaction_calls.append(("get_large_choice_input", (prompt, title, list(choices))))
    value = _answer("get_large_choice_input")
    if isinstance(value, BaseException):
        raise value
    return value


def get_save_filename_input(prompt: str, ext: str = "", default_name: str = "") -> str | None:
    interaction_calls.append(("get_save_filename_input", (prompt, ext, default_name)))
    return _answer("get_save_filename_input")


def get_open_filename_input(prompt: str, ext: str = "") -> str | None:
    interaction_calls.append(("get_open_filename_input", (prompt, ext)))
    return _answer("get_open_filename_input")


class LabelField:
    def __init__(self, label: str) -> None:
        self.label = label


class SeparatorField:
    pass


class TextLineField:
    def __init__(self, prompt: str, default: str | None = None) -> None:
        self.prompt = prompt
        self.default = default
        self.result: Any = None


class ChoiceField:
    def __init__(self, prompt: str, choices: list[str], default: int | None = None) -> None:
        for choice in choices:
            str(choice).encode("charmap")  # the real field encodes its choices this way
        self.prompt = prompt
        self.choices = list(choices)
        self.default = default
        self.result: Any = None


class CheckboxField:
    def __init__(self, prompt: str, default: bool | None) -> None:
        self.prompt = prompt
        self.default = default
        self.result: Any = None


def get_form_input(fields: list[Any], title: str) -> bool:
    """Queue a list of results (one per input field, in order) or ``None`` to cancel.

    Without a queued answer every field takes its default.  Text results are
    returned as ``bytes`` like the real ``c_char_p`` field.
    """
    interaction_calls.append(("get_form_input", (list(fields), title)))
    answer = _answer("get_form_input", "defaults")
    if answer is None:
        return False
    inputs = [item for item in fields if isinstance(item, (TextLineField, ChoiceField, CheckboxField))]
    for index, item in enumerate(inputs):
        if answer != "defaults" and index < len(answer):
            value = answer[index]
        elif isinstance(item, TextLineField):
            value = item.default or ""
        elif isinstance(item, ChoiceField):
            value = item.default or 0
        else:
            value = bool(item.default)
        item.result = value.encode("utf-8") if isinstance(item, TextLineField) and isinstance(value, str) else value
    return True


def show_message_box(
    title: str,
    text: str,
    buttons: MessageBoxButtonSet = MessageBoxButtonSet.OKButtonSet,
    icon: MessageBoxIcon = MessageBoxIcon.InformationIcon,
) -> MessageBoxButtonResult:
    message_boxes.append({"title": title, "text": text, "buttons": buttons, "icon": icon})
    if buttons == MessageBoxButtonSet.OKButtonSet:
        return MessageBoxButtonResult.OKButton
    return _answer("show_message_box", MessageBoxButtonResult.NoButton)


def show_markdown_report(title: str, contents: str, plaintext: str = "") -> None:
    reports.append({"kind": "markdown", "view": None, "title": title, "contents": contents, "plaintext": plaintext})


def show_plain_text_report(title: str, contents: str) -> None:
    reports.append({"kind": "text", "view": None, "title": title, "contents": contents, "plaintext": contents})


# ----------------------------------------------------------------- highlights


class HighlightColor:
    """Mirror of ``binaryninja.highlight.HighlightColor``."""

    def __init__(
        self,
        color: Any = None,
        mix_color: Any = None,
        mix: Any = None,
        red: Any = None,
        green: Any = None,
        blue: Any = None,
        alpha: int = 255,
    ) -> None:
        self.alpha = alpha
        self.color = None
        self.mix_color = None
        self.mix = None
        self.red = self.green = self.blue = None
        if red is not None and green is not None and blue is not None:
            self._style = HighlightColorStyle.CustomHighlightColor
            self.red, self.green, self.blue = red, green, blue
        elif mix_color is not None and mix is not None:
            self._style = HighlightColorStyle.MixedHighlightColor
            self.color = HighlightStandardColor.NoHighlightColor if color is None else color
            self.mix_color = mix_color
            self.mix = mix
        else:
            self._style = HighlightColorStyle.StandardHighlightColor
            self.color = HighlightStandardColor.NoHighlightColor if color is None else color

    @property
    def style(self) -> HighlightColorStyle:
        return self._style

    def __repr__(self) -> str:
        return f"<color: {self._style.name} {self.color!r}>"


# ---------------------------------------------------------------------- types


class EnumerationMember:
    def __init__(self, name: str, value: int | None = None) -> None:
        self.name = name
        self.value = value

    def __repr__(self) -> str:
        return f"<{self.name} = {self.value!r}>"


class FakeType:
    """A type with a ``type_class`` and a ``width``."""

    def __init__(self, type_class: TypeClass, width: int = 4) -> None:
        self.type_class = type_class
        self.width = width

    def __len__(self) -> int:
        return self.width


class FakeEnumerationType(FakeType):
    def __init__(self, members: Any, width: int = 4, signed: bool = False) -> None:
        FakeType.__init__(self, TypeClass.EnumerationTypeClass, width)
        self.signed = signed
        self._members = [EnumerationMember(*member) if isinstance(member, (tuple, list)) else member for member in members]

    @property
    def members(self) -> list[EnumerationMember]:
        return list(self._members)


class StructureMember:
    """Mirror of ``types.StructureMember`` (``type``, ``name``, ``offset``)."""

    def __init__(self, type: Any, name: str, offset: int) -> None:
        self.type = type
        self.name = name
        self.offset = offset


class FakeStructureType(FakeType):
    """A structure: ``members`` are ``(name, offset, type)`` triples."""

    def __init__(self, members: Any, width: int | None = None) -> None:
        built = [member if isinstance(member, StructureMember) else StructureMember(member[2], member[0], member[1]) for member in members]
        end = max([member.offset + len(member.type) for member in built] + [0])
        FakeType.__init__(self, TypeClass.StructureTypeClass, width if width is not None else end)
        self._members = built

    @property
    def members(self) -> list[StructureMember]:
        return list(self._members)


class FakeArrayType(FakeType):
    def __init__(self, element_type: Any, count: int) -> None:
        FakeType.__init__(self, TypeClass.ArrayTypeClass, len(element_type) * count)
        self.element_type = element_type
        self.count = count


class FakeNamedTypeReference(FakeType):
    """A reference to a type defined in the view by name (resolved with ``target(bv)``)."""

    def __init__(self, name: str, width: int = 0) -> None:
        FakeType.__init__(self, TypeClass.NamedTypeReferenceClass, width)
        self.name = QualifiedName(name.split("::"))

    def target(self, bv: Any) -> Any:
        return bv.get_type_by_name(self.name)


class FakePointerType(FakeType):
    """A pointer; ``target`` is the pointee type, a read-only property in Binary Ninja."""

    def __init__(self, target: Any, width: int = 8) -> None:
        FakeType.__init__(self, TypeClass.PointerTypeClass, width)
        self.target = target


def int_type(width: int = 4) -> FakeType:
    """Test helper: an integer type of ``width`` bytes."""
    return FakeType(TypeClass.IntegerTypeClass, width)


class TypeFieldReference:
    """Mirror of ``types.TypeFieldReference(func, arch, address, size, incomingType)``."""

    def __init__(self, func: Any, arch: Any, address: int, size: int, incomingType: Any = None) -> None:
        self.func = func
        self.arch = arch
        self.address = address
        self.size = size
        self.incomingType = incomingType


class TypeReferenceSource:
    """Mirror of ``types.TypeReferenceSource(name, offset, ref_type)``."""

    def __init__(self, name: Any, offset: int, ref_type: int = 0) -> None:
        self.name = name
        self.offset = offset
        self.ref_type = ref_type


class QualifiedName:
    """Just enough of ``types.QualifiedName``: joins its parts with ``::``."""

    def __init__(self, name: Any) -> None:
        self.name = list(name) if isinstance(name, (list, tuple)) else [str(name)]

    def __str__(self) -> str:
        return "::".join(self.name)

    def __hash__(self) -> int:
        return hash(str(self))

    def __eq__(self, other: object) -> bool:
        return str(self) == str(other)


class Symbol:
    """Mirror of ``types.Symbol(sym_type, addr, short_name, full_name=None, raw_name=None)``."""

    def __init__(self, sym_type: SymbolType, addr: int, short_name: str, full_name: str | None = None, raw_name: str | None = None) -> None:
        self.type = sym_type
        self.address = addr
        self.short_name = short_name
        self.full_name = short_name if full_name is None else full_name
        self.raw_name = self.full_name if raw_name is None else raw_name

    @property
    def name(self) -> str:
        return self.full_name

    def __repr__(self) -> str:
        return f"<{self.type.name}: {self.full_name!r} @ {self.address:#x}>"


class InstructionTextToken:
    def __init__(self, type: Any, text: str, value: int = 0, size: int = 0, operand: int = 0xFFFFFFFF) -> None:
        self.type = type
        self.text = text
        self.value = value
        self.size = size
        self.operand = operand

    def __str__(self) -> str:
        return self.text


def token(kind: str, text: str, value: int = 0, operand: int = 0xFFFFFFFF) -> InstructionTextToken:
    """Test helper: a token of type ``InstructionTextTokenType[kind]``."""
    return InstructionTextToken(InstructionTextTokenType[kind], text, value, 0, operand)


class Architecture:
    def __init__(self, name: str = "x86_64", address_size: int = 8) -> None:
        self.name = name
        self.address_size = address_size
        self.default_int_size = min(address_size, 4)

    def __repr__(self) -> str:
        return f"<arch: {self.name}>"


# ------------------------------------------------------------------------- IL


class _UnknownOperation:
    """Operation of a name that is not a real Binary Ninja operation (for robustness tests)."""

    def __init__(self, name: str) -> None:
        self.name = name
        self.value = -1


def _operation(name: str) -> Any:
    for enum_class in (LowLevelILOperation, MediumLevelILOperation, HighLevelILOperation):
        if name in enum_class.__members__:
            return enum_class[name]
    return _UnknownOperation(name)


class Variable:
    def __init__(self, name: str) -> None:
        self.name = name

    def __str__(self) -> str:
        return self.name


class FakeILInstruction:
    """An IL expression with ``operation``, ``detailed_operands``, ``address``,
    ``function``, ``instr_index`` and ``expr_index`` like the real classes."""

    def __init__(
        self,
        op_name: str,
        operands: Any = (),
        *,
        address: int = 0,
        text: str | None = None,
        size: int = 0,
        value: Any = None,
        possible: Any = None,
        intrinsic: str | None = None,
        constant_data: Any = None,
        expr_type: Any = None,
    ) -> None:
        self._operation = _operation(op_name)
        self.expr_type = expr_type
        self._operands = [(name, value_, type(value_).__name__) for name, value_ in operands]
        self.address = address
        self._text = text
        self.size = size
        self._value = value if value is not None else UNDETERMINED
        self._possible = possible if possible is not None else UNDETERMINED
        self._intrinsic = ILIntrinsic(intrinsic) if intrinsic is not None else None
        self._constant_data = constant_data
        self.value_reads = 0
        self.function: FakeILFunction | None = None
        self.instr_index: int | None = None
        self.expr_index: int | None = None

    @property
    def value(self) -> Any:
        self.value_reads += 1
        return self._value

    @property
    def possible_values(self) -> Any:
        return self._possible

    @property
    def intrinsic(self) -> Any:
        if self._intrinsic is None:
            raise AttributeError("intrinsic")
        return self._intrinsic

    @property
    def constant_data(self) -> Any:
        if self._constant_data is None:
            raise AttributeError("constant_data")
        return self._constant_data

    @property
    def operation(self) -> Any:
        return self._operation

    @property
    def detailed_operands(self) -> list[tuple[str, Any, str]]:
        return list(self._operands)

    @property
    def operands(self) -> list[Any]:
        return [value for _, value, _ in self._operands]

    def children(self) -> list[FakeILInstruction]:
        found = []
        for _, value, _ in self._operands:
            if isinstance(value, FakeILInstruction):
                found.append(value)
            elif isinstance(value, list):
                found.extend(item for item in value if isinstance(item, FakeILInstruction))
        return found

    def _render_operand(self, value: Any) -> str:
        if isinstance(value, list):
            return "[" + ", ".join(self._render_operand(item) for item in value) + "]"
        if isinstance(value, int) and not isinstance(value, bool):
            return hex(value)
        return str(value)

    def __str__(self) -> str:
        if self._text is not None:
            return self._text
        inner = ", ".join(self._render_operand(value) for _, value, _ in self._operands)
        return f"{self._operation.name}({inner})"

    def __repr__(self) -> str:
        return f"<il: {self}>"


class FakeCallInstruction(FakeILInstruction):
    """A call expression; like ``MediumLevelILCall`` it exposes ``output_exprs``."""

    def __init__(self, op_name: str, operands: Any = (), *, outputs: Any = (), **kwargs: Any) -> None:
        FakeILInstruction.__init__(self, op_name, operands, **kwargs)
        self._outputs = list(outputs)

    @property
    def output_exprs(self) -> list[FakeILInstruction]:
        return list(self._outputs)

    def children(self) -> list[FakeILInstruction]:
        return FakeILInstruction.children(self) + list(self._outputs)


class FakeLowLevelILInstruction(FakeILInstruction):
    """An LLIL instruction whose ``mlils``/``mlil`` give the mapped MLIL expressions."""

    def __init__(self, op_name: str, operands: Any = (), *, mlils: Any = (), hlils: Any = (), **kwargs: Any) -> None:
        FakeILInstruction.__init__(self, op_name, operands, **kwargs)
        self._mlils = list(mlils)
        self._hlils = list(hlils)

    @property
    def mlils(self) -> list[FakeILInstruction]:
        return list(self._mlils)

    @property
    def mlil(self) -> FakeILInstruction | None:
        return self._mlils[0] if self._mlils else None

    @property
    def hlils(self) -> list[FakeILInstruction]:
        return list(self._hlils)

    @property
    def hlil(self) -> FakeILInstruction | None:
        return self._hlils[0] if self._hlils else None


def il(op_name: str, *operands: tuple[str, Any], address: int = 0, text: str | None = None, outputs: Any = None, **kwargs: Any) -> FakeILInstruction:
    """Test helper: an IL expression; ``operands`` are ``(name, value)`` pairs in operand order.

    Keyword arguments: ``size``, ``value`` (a :class:`RegisterValue` or an int,
    taken as a constant pointer), ``possible``, ``intrinsic`` (a name),
    ``constant_data`` (a :class:`RegisterValue`) and ``expr_type``.
    """
    if isinstance(kwargs.get("value"), int):
        kwargs["value"] = pointer_value(kwargs["value"])
    if outputs is not None:
        return FakeCallInstruction(op_name, operands, outputs=outputs, address=address, text=text, **kwargs)
    if op_name.startswith("LLIL_"):
        return FakeLowLevelILInstruction(op_name, operands, address=address, text=text, **kwargs)
    return FakeILInstruction(op_name, operands, address=address, text=text, **kwargs)


def const_ptr(value: int, *, level: str = "MLIL", address: int = 0) -> FakeILInstruction:
    return il(f"{level}_CONST_PTR", ("constant", value), address=address)


def const(value: int, *, level: str = "MLIL", address: int = 0) -> FakeILInstruction:
    return il(f"{level}_CONST", ("constant", value), address=address)


def var(name: str = "rax", *, level: str = "MLIL", address: int = 0) -> FakeILInstruction:
    if level == "LLIL":
        return il("LLIL_REG", ("src", Variable(name)), address=address)
    return il(f"{level}_VAR", ("src", Variable(name)), address=address)


class FakeILFunction:
    """Holds root instructions; indexing by instruction index returns the root, like the real IL functions."""

    def __init__(self, source_function: Any = None) -> None:
        self.source_function = source_function
        self._instructions: list[FakeILInstruction] = []
        self._next_expr = 0
        self.root: FakeILInstruction | None = None

    @property
    def instructions(self) -> Iterator[FakeILInstruction]:
        return iter(list(self._instructions))

    def append(self, instruction: FakeILInstruction) -> FakeILInstruction:
        index = len(self._instructions)
        self._instructions.append(instruction)
        stack = [instruction]
        while stack:
            node = stack.pop()
            node.function = self
            node.instr_index = index
            node.expr_index = self._next_expr
            self._next_expr += 1
            stack.extend(node.children())
        return instruction

    def __getitem__(self, index: int) -> FakeILInstruction:
        if not isinstance(index, int) or isinstance(index, bool):
            raise IndexError("expected integer instruction index")
        if index < -len(self._instructions) or index >= len(self._instructions):
            raise IndexError("index out of range")
        return self._instructions[index]

    def __len__(self) -> int:
        return len(self._instructions)

    def __iter__(self) -> Iterator[FakeILInstruction]:
        return iter(list(self._instructions))


# -------------------------------------------------------------------- functions


class FakeFunction:
    """A function with per-address LLIL/MLIL, disassembly tokens, highlights and display types."""

    def __init__(self, view: FakeBinaryView, start: int, name: str | None = None, *, size: int = 0x100, arch: Architecture | None = None) -> None:
        self.view = view
        self.start = start
        self.size = size
        self.arch = arch if arch is not None else view.arch
        self._name = name if name is not None else f"sub_{start:x}"
        self.symbol = Symbol(SymbolType.FunctionSymbol, start, self._name)
        self.llil = FakeILFunction(self)
        self.mlil = FakeILFunction(self)
        self.hlil = FakeILFunction(self)
        self.il_available = True
        self.platform = None
        self._llils: dict[int, list[FakeLowLevelILInstruction]] = {}
        self._tokens: dict[int, list[InstructionTextToken]] = {}
        self.highlights: dict[int, HighlightColor] = {}
        self.highlight_calls: list[tuple[int, Any]] = []
        self.highlight_reads: list[tuple[int, Any]] = []
        self.highlight_archs: list[Any] = []
        self.display_types: dict[tuple[int, int, int], tuple[IntegerDisplayType, str]] = {}
        self.comments: dict[int, str] = {}

    @property
    def name(self) -> str:
        return self._name

    @name.setter
    def name(self, value: str) -> None:
        self._name = value
        self.symbol = Symbol(SymbolType.FunctionSymbol, self.start, value)

    def __repr__(self) -> str:
        return f"<func: {self.arch.name}@{self.start:#x}>"

    @property
    def mlil_if_available(self) -> FakeILFunction | None:
        return self.mlil if self.il_available else None

    @property
    def hlil_if_available(self) -> FakeILFunction | None:
        return self.hlil if self.il_available else None

    def contains(self, addr: int) -> bool:
        return self.start <= addr < self.start + self.size or addr in self._llils or addr in self._tokens

    def add_instruction(
        self,
        addr: int,
        *,
        mlil: Any = None,
        llil: Any = None,
        mapped: Any = None,
        tokens: Any = None,
        text: str | None = None,
        hlil: Any = None,
    ) -> FakeLowLevelILInstruction:
        """Test helper: define the instruction at ``addr``.

        ``mlil`` is one MLIL root instruction or a list of them (added to this
        function's MLIL); ``llil`` the LLIL instruction (added to the LLIL; an
        ``LLIL_NOP`` when omitted) whose ``mlils`` are ``mapped`` or else the MLIL
        roots; ``tokens`` the disassembly tokens and ``text`` the disassembly text.
        """
        roots = [] if mlil is None else (list(mlil) if isinstance(mlil, (list, tuple)) else [mlil])
        for root in roots:
            self.mlil.append(root)
        if llil is None:
            llil = FakeLowLevelILInstruction("LLIL_NOP", address=addr)
        if not isinstance(llil, FakeLowLevelILInstruction):
            raise TypeError("llil must be built with il('LLIL_...')")
        llil._mlils = list(mapped) if mapped is not None else list(roots)
        hlil_roots = [] if hlil is None else (list(hlil) if isinstance(hlil, (list, tuple)) else [hlil])
        for root in hlil_roots:
            self.hlil.append(root)
        llil._hlils = hlil_roots
        self.llil.append(llil)
        self._llils.setdefault(addr, []).append(llil)
        if tokens is not None:
            self._tokens[addr] = list(tokens)
        if text is not None:
            self.view.disassembly[addr] = text
        return llil

    def set_tokens(self, addr: int, tokens: Any) -> None:
        self._tokens[addr] = list(tokens)

    def get_llils_at(self, addr: int, arch: Any = None) -> list[FakeLowLevelILInstruction]:
        return list(self._llils.get(addr, []))

    def get_llil_at(self, addr: int, arch: Any = None) -> FakeLowLevelILInstruction | None:
        found = self._llils.get(addr)
        return found[0] if found else None

    def get_low_level_il_at(self, addr: int, arch: Any = None) -> FakeLowLevelILInstruction | None:
        return self.get_llil_at(addr, arch)

    @property
    def instructions(self) -> Iterator[tuple[list[InstructionTextToken], int]]:
        for addr in sorted(self._tokens):
            yield list(self._tokens[addr]), addr

    # -- highlights ------------------------------------------------------------

    def get_instr_highlight(self, addr: int, arch: Any = None) -> HighlightColor:
        self.highlight_reads.append((addr, arch))
        stored = self.highlights.get(addr)
        if stored is None:
            return HighlightColor(color=int(HighlightStandardColor.NoHighlightColor))
        if stored.style == HighlightColorStyle.StandardHighlightColor:
            return HighlightColor(color=int(stored.color), alpha=stored.alpha)  # ctypes gives a plain int
        if stored.style == HighlightColorStyle.MixedHighlightColor:
            return HighlightColor(color=int(stored.color), mix_color=int(stored.mix_color), mix=stored.mix)
        return HighlightColor(red=stored.red, green=stored.green, blue=stored.blue, alpha=stored.alpha)

    def set_user_instr_highlight(self, addr: int, color: Any, arch: Any = None) -> None:
        if not isinstance(color, (HighlightStandardColor, HighlightColor)):
            raise ValueError("Specified color is not one of HighlightStandardColor, highlight.HighlightColor")
        if isinstance(color, HighlightStandardColor):
            color = HighlightColor(color)
        self.highlight_calls.append((addr, color))
        self.highlight_archs.append(arch)
        self.view.file._record("highlight", (self.start, addr))
        if color.style == HighlightColorStyle.StandardHighlightColor and int(color.color) == 0:
            self.highlights.pop(addr, None)
        else:
            self.highlights[addr] = color

    # -- integer display types ---------------------------------------------------

    def set_int_display_type(
        self, instr_addr: int, value: int, operand: int, display_type: Any, arch: Any = None, enum_display_typeid: Any = None
    ) -> None:
        if isinstance(display_type, str):
            display_type = IntegerDisplayType[display_type]
        self.display_types[(instr_addr, value, operand)] = (IntegerDisplayType(display_type), enum_display_typeid or "")

    def get_int_display_type(self, instr_addr: int, value: int, operand: int, arch: Any = None) -> IntegerDisplayType:
        if not 0 <= value < (1 << 64):
            raise OverflowError("value does not fit in uint64_t")
        return self.display_types.get((instr_addr, value, operand), (IntegerDisplayType.DefaultIntegerDisplayType, ""))[0]

    def get_int_enum_display_typeid(self, instr_addr: int, value: int, operand: int, arch: Any = None) -> str:
        return self.display_types.get((instr_addr, value, operand), (IntegerDisplayType.DefaultIntegerDisplayType, ""))[1]

    # -- comments ----------------------------------------------------------------

    def set_comment_at(self, addr: int, comment: str) -> None:
        self.comments[addr] = comment

    def get_comment_at(self, addr: int) -> str:
        return self.comments.get(addr, "")


class ReferenceSource:
    """Mirror of ``binaryview.ReferenceSource(function, arch, address)``."""

    def __init__(self, function: FakeFunction | None, arch: Architecture | None, address: int) -> None:
        self.function = function
        self.arch = arch
        self.address = address

    def __repr__(self) -> str:
        return f"<ref: {self.arch.name if self.arch else '?'}@{self.address:#x}>"

    @property
    def llil(self) -> Any:
        if self.function is None or self.arch is None:
            return None
        return self.function.get_low_level_il_at(self.address, self.arch)

    @property
    def llils(self) -> list[Any]:
        if self.function is None or self.arch is None:
            return []
        return self.function.get_llils_at(self.address, self.arch)

    @property
    def mlil(self) -> Any:
        llil = self.llil
        return llil.mlil if llil is not None else None

    @property
    def mlils(self) -> Iterator[Any]:
        for llil in self.llils:
            yield from llil.mlils


# ---------------------------------------------------------------- binary views


class FakeSegment:
    def __init__(self, start: int, length: int, *, readable: bool = True, writable: bool = False, executable: bool = False) -> None:
        self.start = start
        self.length = length
        self.end = start + length
        self.readable = readable
        self.writable = writable
        self.executable = executable

    def __contains__(self, addr: int) -> bool:
        return self.start <= addr < self.end


class FakeSection:
    def __init__(self, name: str, start: int, length: int) -> None:
        self.name = name
        self.start = start
        self.length = length
        self.end = start + length


class FakeDataVariable:
    def __init__(self, view: FakeBinaryView, address: int, length: int, type: Any = None) -> None:
        self.view = view
        self.address = address
        self._length = length
        self.type = type if type is not None else FakeType(TypeClass.IntegerTypeClass, length)

    def __len__(self) -> int:
        return self._length


class FakeFileMetadata:
    """Records undo transactions (``events``) and the changes made inside them."""

    _sessions = itertools.count(1)

    def __init__(self, filename: str = "sample.bin") -> None:
        self.filename = filename
        self.original_filename = filename
        self.session_id = next(FakeFileMetadata._sessions)
        self.events: list[tuple[str, int]] = []
        self.changes: list[tuple[int | None, str, Any]] = []
        self._transaction: int | None = None
        self._ids = itertools.count(1)

    def _record(self, kind: str, detail: Any) -> None:
        self.changes.append((self._transaction, kind, detail))

    @contextlib.contextmanager
    def undoable_transaction(self) -> Iterator[int]:
        if self._transaction is not None:
            raise RuntimeError("the fake does not support nested undo transactions")
        state = next(self._ids)
        self._transaction = state
        self.events.append(("begin", state))
        try:
            yield state
        except Exception:
            self.events.append(("revert", state))
            raise
        else:
            self.events.append(("commit", state))
        finally:
            self._transaction = None


class FakeBinaryView:
    """A bytearray-backed view with functions, symbols, data variables, types,
    references, metadata, comments and undo transactions."""

    def __init__(
        self,
        data: bytes = b"",
        *,
        start: int = 0x400000,
        address_size: int = 8,
        arch: Architecture | None = None,
        segments: Any = None,
        sections: Any = (),
        filename: str = "sample.bin",
    ) -> None:
        self._data = bytearray(data)
        self._start = start
        self.address_size = address_size
        self.arch = arch if arch is not None else Architecture("x86_64" if address_size == 8 else "x86", address_size)
        self.file = FakeFileMetadata(filename)
        self._segments = list(segments) if segments is not None else [FakeSegment(start, len(self._data))]
        self._sections = list(sections)
        self._functions: list[FakeFunction] = []
        self._symbols: dict[int, Symbol] = {}
        self._data_vars: dict[int, FakeDataVariable] = {}
        self._code_refs: dict[int, list[ReferenceSource]] = {}
        self._data_refs: dict[int, list[int]] = {}
        self.types: dict[Any, Any] = {}
        self._type_ids: dict[str, Any] = {}
        self.metadata_store: dict[str, Any] = {}
        self.comments: dict[int, str] = {}
        self.disassembly: dict[int, str] = {}
        self.code_ref_queries: list[tuple[int, Any, Any]] = []
        self._refs_from: dict[int, list[int]] = {}
        self._type_field_refs: dict[tuple[str, int], list[TypeFieldReference]] = {}
        self.data_var_exact = False
        self.endianness = Endianness.LittleEndian
        self.view_type = "Fake"
        self.platform = None
        self.data_ref_queries: list[tuple[int, Any, Any]] = []
        self.fail_code_refs_after: int | None = None
        self.fail_data_refs_after: int | None = None
        self.writes: list[tuple[int, bytes]] = []

    def __repr__(self) -> str:
        return f"<FakeBinaryView {self.start:#x}-{self.end:#x}>"

    # -- geometry and bytes ------------------------------------------------------

    @property
    def start(self) -> int:
        return self._start

    @property
    def end(self) -> int:
        return max([self._start + len(self._data)] + [segment.end for segment in self._segments])

    @property
    def length(self) -> int:
        return self.end - self.start

    @property
    def segments(self) -> list[FakeSegment]:
        return list(self._segments)

    @property
    def sections(self) -> dict[str, FakeSection]:
        return {section.name: section for section in self._sections}

    def is_valid_offset(self, addr: int) -> bool:
        return any(addr in segment for segment in self._segments)

    def read(self, addr: int, length: int) -> bytes:
        if addr < 0 or length < 0:
            raise ValueError("length and address must both be positive")
        offset = addr - self._start
        if offset < 0 or offset >= len(self._data):
            return b""
        return bytes(self._data[offset : offset + length])

    def write(self, addr: int, data: bytes) -> int:
        if not isinstance(data, (bytes, bytearray)):
            raise TypeError("Must be bytes or bytearray")
        offset = addr - self._start
        if offset < 0 or offset >= len(self._data):
            return 0
        count = min(len(data), len(self._data) - offset)
        self._data[offset : offset + count] = bytes(data[:count])
        self.writes.append((addr, bytes(data[:count])))
        self.file._record("write", (addr, count))
        return count

    # -- functions and symbols -----------------------------------------------------

    def add_function(self, start: int, name: str | None = None, *, size: int = 0x100, arch: Architecture | None = None) -> FakeFunction:
        """Test helper: create a function (and its symbol)."""
        func = FakeFunction(self, start, name, size=size, arch=arch)
        self._functions.append(func)
        self._functions.sort(key=lambda item: item.start)
        return func

    @property
    def functions(self) -> list[FakeFunction]:
        return list(self._functions)

    def get_function_at(self, addr: int, plat: Any = None) -> FakeFunction | None:
        for func in self._functions:
            if func.start == addr:
                return func
        return None

    def get_functions_at(self, addr: int) -> list[FakeFunction]:
        return [func for func in self._functions if func.start == addr]

    def get_functions_containing(self, addr: int, plat: Any = None) -> list[FakeFunction]:
        return [func for func in self._functions if func.contains(addr)]

    def get_functions_by_name(self, name: str, plat: Any = None, ordered_filter: Any = None) -> list[FakeFunction]:
        return [func for func in self._functions if name in (func.symbol.full_name, func.symbol.short_name)]

    def define_user_symbol(self, symbol: Symbol) -> None:
        self._symbols[symbol.address] = symbol

    def define_auto_symbol(self, symbol: Symbol) -> None:
        self._symbols[symbol.address] = symbol

    def get_symbol_at(self, addr: int, namespace: Any = None) -> Symbol | None:
        if addr in self._symbols:
            return self._symbols[addr]
        func = self.get_function_at(addr)
        return func.symbol if func is not None else None

    # -- data variables --------------------------------------------------------------

    def define_data_var(self, addr: int, length: int, name: str | None = None, type: Any = None) -> FakeDataVariable:
        """Test helper: a data variable of ``length`` bytes (and a data symbol when named)."""
        var = FakeDataVariable(self, addr, length, type)
        self._data_vars[addr] = var
        if name is not None:
            self.define_user_symbol(Symbol(SymbolType.DataSymbol, addr, name))
        return var

    @property
    def data_vars(self) -> dict[int, FakeDataVariable]:
        return dict(self._data_vars)

    def get_previous_data_var_start_before(self, addr: int) -> int:
        starts = [start for start in self._data_vars if start < addr]
        return max(starts) if starts else 0

    def get_data_var_at(self, addr: int) -> FakeDataVariable | None:
        if self.data_var_exact:  # like API versions that only find a variable by its start
            return self._data_vars.get(addr)
        for start in sorted(self._data_vars, reverse=True):
            var = self._data_vars[start]
            if start <= addr < start + max(1, len(var)):
                return var
        return None

    # -- references ------------------------------------------------------------------

    def add_code_ref(self, target: int, function: FakeFunction | None, address: int, arch: Architecture | None = None) -> ReferenceSource:
        """Test helper: the instruction at ``address`` in ``function`` references ``target``."""
        ref = ReferenceSource(function, arch if arch is not None else (function.arch if function else None), address)
        self._code_refs.setdefault(target, []).append(ref)
        if target not in self._refs_from.setdefault(address, []):
            self._refs_from[address].append(target)
        return ref

    def get_code_refs_from(self, addr: int, func: Any = None, arch: Any = None, length: int | None = None) -> list[int]:
        if not self.get_functions_containing(addr):
            return []
        return list(self._refs_from.get(addr, []))

    def add_type_field_ref(self, type_name: str, offset: int, function: FakeFunction | None, address: int, size: int = 4) -> TypeFieldReference:
        """Test helper: the instruction at ``address`` accesses member ``offset`` of ``type_name``."""
        ref = TypeFieldReference(function, function.arch if function else None, address, size)
        self._type_field_refs.setdefault((type_name, offset), []).append(ref)
        return ref

    def get_code_refs_for_type_field(self, name: Any, offset: int, max_items: int | None = None) -> Iterator[TypeFieldReference]:
        for count, ref in enumerate(self._type_field_refs.get((str(name), offset), [])):
            if max_items is not None and count >= max_items:
                return
            yield ref

    def get_code_refs_for_type_fields_from(self, addr: int, func: Any = None, arch: Any = None, length: int | None = None) -> list[TypeReferenceSource]:
        """The type fields (name, offset) recorded as accessed by the instruction at ``addr``, like the real API."""
        if not self.get_functions_containing(addr):
            return []
        found = []
        for (type_name, offset), refs in self._type_field_refs.items():
            if any(ref.address == addr for ref in refs):
                found.append(TypeReferenceSource(QualifiedName(type_name.split("::")), offset))
        return found

    def read_pointer(self, address: int, size: int | None = None) -> int:
        width = size or self.address_size
        data = self.read(address, width)
        if len(data) != width:
            raise ValueError("Could not read pointer")
        return int.from_bytes(data, "little" if self.endianness == Endianness.LittleEndian else "big")

    def add_data_ref(self, target: int, pointer_address: int) -> None:
        """Test helper: the data at ``pointer_address`` points to ``target``."""
        self._data_refs.setdefault(target, []).append(pointer_address)

    def _in_range(self, table: dict[int, list[Any]], addr: int, length: int | None) -> Iterator[Any]:
        end = addr + (length if length else 1)
        for target in sorted(table):
            if addr <= target < end:
                yield from table[target]

    def get_code_refs(self, addr: int, length: int | None = None, max_items: int | None = None) -> Iterator[ReferenceSource]:
        self.code_ref_queries.append((addr, length, max_items))
        for count, ref in enumerate(self._in_range(self._code_refs, addr, length)):
            if max_items is not None and count >= max_items:
                return
            if self.fail_code_refs_after is not None and count >= self.fail_code_refs_after:
                raise RuntimeError("core.BNGetCodeReferences failed")
            yield ref

    def get_data_refs(self, addr: int, length: int | None = None, max_items: int | None = None) -> Iterator[int]:
        self.data_ref_queries.append((addr, length, max_items))
        for count, pointer in enumerate(self._in_range(self._data_refs, addr, length)):
            if max_items is not None and count >= max_items:
                return
            if self.fail_data_refs_after is not None and count >= self.fail_data_refs_after:
                raise RuntimeError("core.BNGetDataReferences failed")
            yield pointer

    def get_disassembly(self, addr: int, arch: Any = None) -> str | None:
        return self.disassembly.get(addr)

    # -- types -----------------------------------------------------------------------

    def define_type(self, name: str, typ: Any) -> str:
        """Test helper: define ``typ`` as ``name``; returns its type id."""
        qualified = QualifiedName(name.split("::"))
        self.types[qualified] = typ
        type_id = f"type-id:{name}"
        self._type_ids[type_id] = qualified
        return type_id

    def define_enum(self, name: str, members: Any, width: int = 4) -> str:
        """Test helper: define an enumeration from ``(name, value)`` pairs; returns its type id."""
        return self.define_type(name, FakeEnumerationType(members, width))

    def get_type_name_by_id(self, id: str) -> QualifiedName | None:
        return self._type_ids.get(id)

    def get_type_id(self, name: Any) -> str:
        for type_id, qualified in self._type_ids.items():
            if str(qualified) == str(name):
                return type_id
        return ""

    def get_type_by_name(self, name: Any) -> Any:
        for qualified, typ in self.types.items():
            if str(qualified) == str(name):
                return typ
        return None

    # -- metadata, comments, undo ---------------------------------------------------

    def store_metadata(self, key: str, md: Any, flags: Any = None, isAuto: Any = None) -> None:
        if not isinstance(key, str):
            raise TypeError("key must be a str")
        if not isinstance(md, (str, int, float, bool, bytes, list, dict)):
            raise TypeError(f"cannot store {type(md).__name__} as metadata")
        self.metadata_store[key] = md
        self.file._record("metadata", key)

    def query_metadata(self, key: str) -> Any:
        if key not in self.metadata_store:
            raise KeyError(key)
        return self.metadata_store[key]

    def remove_metadata(self, key: str) -> None:
        self.metadata_store.pop(key, None)
        self.file._record("metadata-removed", key)

    def set_comment_at(self, addr: int, comment: str) -> None:
        self.comments[addr] = comment

    def get_comment_at(self, addr: int) -> str:
        return self.comments.get(addr, "")

    def undoable_transaction(self) -> Any:
        return self.file.undoable_transaction()

    # -- reports -----------------------------------------------------------------------

    def show_markdown_report(self, title: str, contents: str, plaintext: str = "") -> None:
        reports.append({"kind": "markdown", "view": self, "title": title, "contents": contents, "plaintext": plaintext})

    def show_plain_text_report(self, title: str, contents: str) -> None:
        reports.append({"kind": "text", "view": self, "title": title, "contents": contents, "plaintext": contents})


BinaryView = FakeBinaryView
Function = FakeFunction
FileMetadata = FakeFileMetadata


def reset() -> None:
    """Forget every registration, setting, answer, report, task and log message."""
    PluginCommand.reset()
    Settings.reset()
    BackgroundTaskThread.started.clear()
    BackgroundTaskThread.cancel_after_updates = None
    BackgroundTaskThread.cancel_immediately = False
    _answers.clear()
    interaction_calls.clear()
    reports.clear()
    message_boxes.clear()
    log_messages.clear()
    main_thread_calls.clear()
    set_ui_enabled(True)
