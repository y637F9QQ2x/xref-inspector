"""Find the uses of an enumeration member among integer constants.

``find_enum_member_uses(value, enum_members, constants)`` returns
``(address, label)`` for every ``(address, constant)`` pair that uses the member
whose value is ``value``:

* the constant equals ``value`` once both are read as ``width``-byte unsigned
  numbers (so ``-1`` matches ``0xFFFFFFFF`` in a 4-byte enumeration); the label
  is the member's name;
* for a flag enumeration, the constant is not itself the value of a member but
  is the bitwise OR of members that include the searched one; the label is that
  decomposition, for example ``FLAG_A|FLAG_B`` for ``0x3``;
* optionally (``composites``), for a flag enumeration, the constant is the value
  of another member that contains the searched bits (``PROT_RW`` for
  ``PROT_READ``), labelled ``PROT_RW (= PROT_READ|PROT_WRITE)``.

Constants can also be given as the mask of an ``AND`` (:data:`FORM_CLEAR`: its
complement names the bits it clears, ``x & ~FLAG_C``) or as the bit of a bit
test (:data:`FORM_BIT`).  ``value=None`` matches every member at once.

Display-type overrides (how the user chose to show a constant) refine the
result: a constant displayed as *another* enumeration, or as a character,
pointer or floating-point value, is not a use.  A constant displayed as *this*
enumeration, with the default display, or with only a different radix (hex,
decimal, octal, binary) is.

Whether an enumeration is a flag enumeration is auto-detected (see
:func:`is_flag_enum`) unless ``flags`` is given.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass
from typing import Callable, Iterable, Mapping

from .models import MAX_ADDRESS, MAX_NAME_TEXT, clean_text, fit_unsigned, is_clean_text

__all__ = (
    "DEFAULT_MAX_RESULTS",
    "FORMS",
    "FORM_BIT",
    "FORM_CLEAR",
    "FORM_COMPOSITE",
    "FORM_PLAIN",
    "INPUT_FORMS",
    "INTEGER_TOKEN_TYPES",
    "MAX_CONSTANTS",
    "MAX_COVER_WORK",
    "MAX_MEMBERS",
    "MAX_MEMBER_NAME",
    "MAX_TOKENS_PER_INSTRUCTION",
    "UNREADABLE",
    "DisplayKind",
    "DisplayOverride",
    "EnumMatch",
    "EnumMatcher",
    "EnumScan",
    "MemberValues",
    "combine_overrides",
    "display_kind_from_name",
    "extract_constants",
    "extract_token_constants",
    "find_enum_member_uses",
    "is_flag_enum",
    "resolve_member_values",
    "resolve_members",
    "scan_enum_constants",
)

MAX_MEMBERS = 65536
"""Members beyond this many are ignored."""
MAX_MEMBER_NAME = 256
MAX_CONSTANTS = 20_000_000
"""Constants beyond this many are not examined (the scan is reported as truncated)."""
DEFAULT_MAX_RESULTS = 100_000
MAX_TOKENS_PER_INSTRUCTION = 4096
_MAX_CACHE = 65536
CANCEL_POLL = 1024
"""Constants between two polls of the ``cancelled`` callback of :func:`scan_enum_constants`."""
CANCEL_WORK = 1_000_000
"""Flag decomposition steps after which :func:`scan_enum_constants` also polls ``cancelled``."""
MAX_COVER_WORK = 20_000_000
"""Flag decomposition steps (beyond :data:`COVER_FREE_WORK` per constant) one :class:`EnumMatcher` may spend.

Once used up, the matcher stops decomposing constants into members
(``EnumMatcher.exhausted``, ``EnumScan.exhausted``); constants equal to a member
are still found."""
COVER_FREE_WORK = 8192
"""Decomposition steps per constant that are not charged to :data:`MAX_COVER_WORK`
(at most 64 passes over 64 candidates plus the selection: an enumeration of up to 64
members stays within it)."""


class _Unreadable(enum.Enum):
    UNREADABLE = "unreadable"


UNREADABLE = _Unreadable.UNREADABLE
"""Value of a ``(name, value)`` member pair whose value could not be read (see :func:`resolve_members`)."""

INTEGER_TOKEN_TYPES = frozenset(
    {"IntegerToken", "PossibleAddressToken", "CharacterConstantToken", "EnumerationMemberToken"}
)
"""Instruction text token types whose ``value`` is an integer constant of the instruction."""


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _bits(width: object) -> int:
    if isinstance(width, int) and not isinstance(width, bool) and 1 <= width <= 8:
        return 8 * width
    raise ValueError("width must be an integer between 1 and 8 (bytes)")


# ---------------------------------------------------------------- display types


class DisplayKind(enum.Enum):
    """What a display-type override says about a constant."""

    DEFAULT = "default"
    """No override: the constant is shown the default way."""
    NUMERIC = "numeric"
    """Shown as a number in another radix or signedness; no change of meaning."""
    ENUM = "enum"
    """Shown as a member of an enumeration (``DisplayOverride.enum_name``)."""
    OTHER = "other"
    """Shown as a character, pointer or floating-point value."""


_NUMERIC_DISPLAY_TYPES = frozenset(
    {
        "BinaryDisplayType",
        "SignedOctalDisplayType",
        "UnsignedOctalDisplayType",
        "SignedDecimalDisplayType",
        "UnsignedDecimalDisplayType",
        "SignedHexadecimalDisplayType",
        "UnsignedHexadecimalDisplayType",
        "UnsignedComplementDecimalDisplayType",
        "UnsignedComplementHexadecimalDisplayType",
    }
)
_OTHER_DISPLAY_TYPES = frozenset(
    {
        "CharacterConstantDisplayType",
        "InvertedCharacterConstantDisplayType",
        "PointerDisplayType",
        "FloatDisplayType",
        "DoubleDisplayType",
    }
)


def display_kind_from_name(name: object) -> DisplayKind:
    """Map a Binary Ninja ``IntegerDisplayType`` member name to a :class:`DisplayKind`.

    ``"IntegerDisplayType.EnumerationDisplayType"`` is accepted too.  Unknown names
    (for example display types added by a later Binary Ninja) count as ``DEFAULT``.
    """
    if not isinstance(name, str) or len(name) > 128:
        return DisplayKind.DEFAULT
    text = name.strip()
    if "." in text:
        text = text.rsplit(".", 1)[1]
    if text == "EnumerationDisplayType":
        return DisplayKind.ENUM
    if text in _NUMERIC_DISPLAY_TYPES:
        return DisplayKind.NUMERIC
    if text in _OTHER_DISPLAY_TYPES:
        return DisplayKind.OTHER
    return DisplayKind.DEFAULT


@dataclass(frozen=True)
class DisplayOverride:
    """The display type of one constant operand."""

    kind: DisplayKind = DisplayKind.DEFAULT
    enum_name: str = ""
    """Name of the enumeration for ``DisplayKind.ENUM`` (``""`` when unknown)."""

    def __post_init__(self) -> None:
        if not isinstance(self.kind, DisplayKind):
            raise TypeError("kind must be a DisplayKind")
        if not isinstance(self.enum_name, str):
            raise TypeError("enum_name must be a str")
        if len(self.enum_name) > MAX_NAME_TEXT or not is_clean_text(self.enum_name):
            raise ValueError("enum_name is too long or contains control characters")


def _same_enum(shown: str, searched: str) -> bool:
    return not shown or not searched or shown == searched


def _keeps(override: DisplayOverride, enum_name: str) -> bool:
    if override.kind in (DisplayKind.DEFAULT, DisplayKind.NUMERIC):
        return True
    if override.kind is DisplayKind.ENUM:
        return _same_enum(override.enum_name, enum_name)
    return False


def combine_overrides(overrides: Iterable[object], enum_name: str = "") -> DisplayOverride | None:
    """Merge the overrides of several operands that hold the same constant.

    The most permissive one wins: shown as ``enum_name`` > another radix > default.
    When none of them keeps the constant, the first one is returned.  ``None``
    when ``overrides`` holds no :class:`DisplayOverride`.
    """
    rank_of = {DisplayKind.DEFAULT: 1, DisplayKind.NUMERIC: 2}
    best: DisplayOverride | None = None
    best_rank = -1
    for override in overrides:
        if not isinstance(override, DisplayOverride):
            continue
        if override.kind is DisplayKind.ENUM and _same_enum(override.enum_name, enum_name):
            rank = 3
        else:
            rank = rank_of.get(override.kind, 0)
        if rank > best_rank:
            best, best_rank = override, rank
    return best


# --------------------------------------------------------------------- members


@dataclass(frozen=True)
class MemberValues:
    """The result of :func:`resolve_members`."""

    values: dict[str, int]
    """Member name -> value, in declaration order."""
    skipped: int = 0
    """Entries read but not used (see :func:`resolve_members`)."""
    truncated: bool = False
    """True when there were more than :data:`MAX_MEMBERS` entries (the rest were not read)."""


def resolve_members(members: Iterable[object], width: int = 8) -> MemberValues:
    """Member values of an enumeration given as ``(name, value)`` pairs in declaration order.

    ``value`` may be ``None`` for an auto-numbered member, which then gets the
    previous member's value plus one (the first gets 0), as in C.  A value of
    :data:`UNREADABLE` marks a value that could not be read: that member is
    skipped, and so are auto-numbered members that follow it until a member
    with a value.  Values are read as ``width``-byte unsigned numbers; members
    whose value does not fit, malformed entries, names that are empty, too long
    or contain control characters, and repeated names are skipped.  Each
    skipped entry is counted in ``MemberValues.skipped``.  At most
    :data:`MAX_MEMBERS` entries are read (``MemberValues.truncated``).
    """
    bits = _bits(width)
    result: dict[str, int] = {}
    previous: int | None = None
    known = True
    skipped = 0
    truncated = False
    count = 0
    for entry in members:
        count += 1
        if count > MAX_MEMBERS:
            truncated = True
            break
        if not isinstance(entry, (tuple, list)) or len(entry) != 2:
            skipped += 1
            continue
        name, value = entry
        if value is UNREADABLE:
            known = False
            skipped += 1
            continue
        if value is None:
            if not known:
                skipped += 1
                continue
            raw = 0 if previous is None else previous + 1
        elif _is_int(value):
            raw = value
        else:
            skipped += 1
            continue
        previous = raw
        known = True
        if not isinstance(name, str) or not name or len(name) > MAX_MEMBER_NAME or not is_clean_text(name):
            skipped += 1
            continue
        if name in result:
            skipped += 1
            continue
        normalized = fit_unsigned(raw, bits)
        if normalized is None:
            skipped += 1
        else:
            result[name] = normalized
    return MemberValues(result, skipped, truncated)


def resolve_member_values(members: Iterable[object], width: int = 8) -> dict[str, int]:
    """The ``values`` of :func:`resolve_members` (skipped entries are not counted)."""
    return resolve_members(members, width).values


def is_flag_enum(values: Iterable[object]) -> bool:
    """Heuristic: do these member values describe bit flags?

    True when there are at least two distinct single-bit values, the non-zero
    values are not one contiguous run of integers (``1, 2, 3`` is a plain
    enumeration), and every multi-bit value is either the OR of single-bit
    members or a mask containing all of them (such as ``ALL = 0xFFFFFFFF``).
    """
    nonzero: set[int] = set()
    count = 0
    for value in values:
        count += 1
        if count > MAX_MEMBERS:
            break
        if isinstance(value, int) and not isinstance(value, bool) and value > 0:
            nonzero.add(value)
    singles = {value for value in nonzero if value & (value - 1) == 0}
    if len(singles) < 2:
        return False
    ordered = sorted(nonzero)
    if ordered[-1] - ordered[0] + 1 == len(ordered):
        return False
    union = 0
    for value in singles:
        union |= value
    for value in nonzero - singles:
        if (value & ~union) and (value & union) != union:
            return False
    return True


# --------------------------------------------------------------------- matching


FORM_PLAIN = ""
FORM_CLEAR = "clear"
"""The constant is an ``AND`` mask; its complement (the bits it clears) is the use."""
FORM_BIT = "bit"
"""The constant is ``1 << index`` of a bit test (``bt``, ``TEST_BIT``)."""
FORM_COMPOSITE = "composite"
"""The constant is the value of another member that contains the searched bits."""
FORMS = (FORM_PLAIN, FORM_CLEAR, FORM_BIT, FORM_COMPOSITE)
INPUT_FORMS = (FORM_PLAIN, FORM_CLEAR, FORM_BIT)
"""Forms a constant can be given in (``FORM_COMPOSITE`` is only a result)."""


class EnumMatcher:
    """Decides, constant by constant, whether it is a use of one member value.

    With ``value=None`` the matcher accepts a use of *any* member: a constant
    equal to a non-zero member value, or (for a flag enumeration) an OR of
    members.  ``composites`` (flag enumerations only) also accepts a constant
    equal to the value of *another* member that contains every searched bit,
    such as ``PROT_RW = PROT_READ|PROT_WRITE`` for ``PROT_READ``.

    An instance holds a small private cache and is meant for one search; it does
    not share state with other instances.

    ``dropped`` counts the entries of ``enum_members`` that are not searched
    (beyond :data:`MAX_MEMBERS`, invalid names, values that do not fit).
    Decomposing constants into members is bounded by ``max_work`` steps (see
    :data:`MAX_COVER_WORK`); ``work`` counts the steps taken and ``exhausted``
    tells that the budget ran out, after which no constant is decomposed.
    """

    def __init__(
        self,
        value: int | None,
        enum_members: Mapping[str, int],
        *,
        flags: bool | None = None,
        width: int = 8,
        enum_name: str = "",
        preferred: str = "",
        composites: bool = False,
        max_work: int = MAX_COVER_WORK,
    ) -> None:
        if value is not None and not _is_int(value):
            raise TypeError("value must be an int or None")
        if not isinstance(enum_members, Mapping):
            raise TypeError("enum_members must be a mapping of names to ints")
        if flags is not None and not isinstance(flags, bool):
            raise TypeError("flags must be True, False or None")
        if not isinstance(enum_name, str):
            raise TypeError("enum_name must be a str")
        if not isinstance(preferred, str):
            raise TypeError("preferred must be a str")
        if not isinstance(composites, bool):
            raise TypeError("composites must be a bool")
        if not _is_int(max_work) or max_work < 0:
            raise ValueError("max_work must be a non-negative integer")
        self._bits = _bits(width)
        self._mask = (1 << self._bits) - 1
        self.width = width
        self.enum_name = enum_name
        self.composites = composites
        self.any_member = value is None
        self.max_work = max_work
        self.work = 0
        self._charged = 0
        self.exhausted = False
        members: list[tuple[str, int]] = []
        seen: set[str] = set()
        dropped = 0
        for index, (name, member_value) in enumerate(enum_members.items()):
            if index >= MAX_MEMBERS:
                dropped += len(enum_members) - MAX_MEMBERS
                break
            if not isinstance(name, str) or not name or len(name) > MAX_MEMBER_NAME or not is_clean_text(name):
                dropped += 1
                continue
            if name in seen:
                dropped += 1
                continue
            normalized = fit_unsigned(member_value, self._bits)
            if normalized is None:
                dropped += 1
                continue
            seen.add(name)
            members.append((name, normalized))
        self.dropped = dropped
        self.members: tuple[tuple[str, int], ...] = tuple(members)
        by_value: dict[int, str] = {}
        for name, member_value in members:
            by_value.setdefault(member_value, name)
        self._by_value = by_value
        self._candidates = tuple((name, v) for v, name in by_value.items() if v != 0)
        self._bit_index: tuple[int, ...] | None = None
        self.flags = is_flag_enum(v for _, v in members) if flags is None else flags
        self.target = None if value is None else fit_unsigned(value, self._bits)
        target_name = None
        if self.target is not None:
            values = dict(members)
            if preferred and values.get(preferred) == self.target:
                target_name = preferred
            else:
                target_name = by_value.get(self.target)
        self.target_name = target_name
        parts: tuple[tuple[str, int], ...] | None = None
        if self.target and self.flags:
            if target_name is not None:
                parts = ((target_name, self.target),)
            else:
                parts = self._cover(self.target, ())
        self._target_parts = parts
        self._cache: dict[tuple[int, str], tuple[str, str] | None] = {}

    def _within(self, constant: int) -> list[int]:
        """Indexes (ascending) of the candidates whose bits all lie in ``constant``.

        ``_bit_index[b]`` is a bit set of the candidates that have bit ``b``, so a
        constant costs one OR per bit it lacks instead of a test per candidate.
        """
        index = self._bit_index
        if index is None:
            sets = [0] * self._bits
            for position, (_, value) in enumerate(self._candidates):
                remaining = value
                while remaining:
                    low = remaining & -remaining
                    sets[low.bit_length() - 1] |= 1 << position
                    remaining ^= low
            index = self._bit_index = tuple(sets)
        outside = 0
        missing = ~constant & self._mask
        while missing:
            low = missing & -missing
            outside |= index[low.bit_length() - 1]
            missing ^= low
        inside = ~outside & ((1 << len(self._candidates)) - 1)
        digits = bin(inside)[:1:-1]  # bit i of ``inside`` is digits[i]
        found = []
        position = digits.find("1")
        while position >= 0:
            found.append(position)
            position = digits.find("1", position + 1)
        return found

    def _spend(self, steps: int, spent: int) -> bool:
        """Account for ``steps`` more decomposition steps of one constant (``spent`` so far); False once the budget is used up."""
        self.work += steps
        charged = max(0, spent + steps - max(spent, COVER_FREE_WORK))
        if charged:
            self._charged += charged
            if self._charged > self.max_work:
                self.exhausted = True
                return False
        return True

    def _cover(
        self, constant: int, start: tuple[tuple[str, int], ...], exclude: int | None = None
    ) -> tuple[tuple[str, int], ...] | None:
        if self.exhausted:
            return None
        candidates = self._candidates
        within = self._within(constant)
        spent = 0
        if not self._spend(len(within), spent):
            return None
        spent += len(within)
        subset = [
            (candidates[index][0], candidates[index][1], index)
            for index in within
            if candidates[index][1] != exclude
        ]
        covered = 0
        for _, value in start:
            covered |= value
        union = covered
        for _, value, _ in subset:
            union |= value
        if union != constant:
            return None
        chosen = list(start)
        while covered != constant:
            if not self._spend(len(subset), spent):
                return None
            spent += len(subset)
            best: tuple[str, int] | None = None
            best_key: tuple[int, int, int] | None = None
            for name, value, index in subset:
                new_bits = value & ~covered
                if not new_bits:
                    continue
                key = (-new_bits.bit_count(), (value & covered).bit_count(), index)
                if best_key is None or key < best_key:
                    best, best_key = (name, value), key
            if best is None:  # pragma: no cover - impossible once union == constant
                return None
            chosen.append(best)
            covered |= best[1]
        return tuple(chosen)

    @staticmethod
    def _join(parts: tuple[tuple[str, int], ...]) -> str:
        names = [name for name, _ in sorted(parts, key=lambda part: (part[1], part[0]))]
        return clean_text("|".join(names), MAX_NAME_TEXT)

    def _composite(self, constant: int) -> tuple[str, str]:
        other = self._by_value[constant]
        parts = self._cover(constant, (), exclude=constant)
        label = f"{other} (= {self._join(parts)})" if parts else other
        return clean_text(label, MAX_NAME_TEXT), FORM_COMPOSITE

    def _compute_any(self, constant: int) -> tuple[str, str] | None:
        if constant == 0:
            return None
        name = self._by_value.get(constant)
        if name is not None:
            return name, FORM_PLAIN
        if not self.flags:
            return None
        parts = self._cover(constant, ())
        return (self._join(parts), FORM_PLAIN) if parts else None

    def _compute(self, constant: int) -> tuple[str, str] | None:
        if self.any_member:
            return self._compute_any(constant)
        if constant == self.target:
            if self.target_name is not None:
                return self.target_name, FORM_PLAIN
            if self._target_parts:
                return self._join(self._target_parts), FORM_PLAIN
            return f"0x{constant:x}", FORM_PLAIN
        if not self.flags or not self.target or self._target_parts is None:
            return None
        if (constant & self.target) != self.target:
            return None
        if constant in self._by_value:
            return self._composite(constant) if self.composites else None
        parts = self._cover(constant, self._target_parts)
        return (self._join(parts), FORM_PLAIN) if parts else None

    def classify(self, constant: object, form: str = FORM_PLAIN) -> tuple[str, str] | None:
        """``(label, form)`` if ``constant`` (given in ``form``) is a use of the searched value, else ``None``.

        ``FORM_CLEAR`` constants are complemented first (``and eax, 0xFFFFFFFB``
        clears bit 2) and only count for flag enumerations; the label is then
        ``~(...)``.  The returned form is ``FORM_COMPOSITE`` for a match through
        another member (see ``composites``).
        """
        if form not in INPUT_FORMS:
            raise ValueError(f"form must be one of {', '.join(repr(item) for item in INPUT_FORMS)}")
        if self.target is None and not self.any_member:
            return None
        normalized = fit_unsigned(constant, self._bits)
        if normalized is None:
            return None
        if form == FORM_CLEAR:
            if not self.flags:
                return None
            normalized = ~normalized & self._mask
        key = (normalized, form)
        if key in self._cache:
            return self._cache[key]
        result = self._compute(normalized)
        if result is not None and form != FORM_PLAIN:
            label, found_form = result
            if form == FORM_CLEAR:
                result = (clean_text(f"~({label})", MAX_NAME_TEXT), FORM_CLEAR)
            elif found_form == FORM_PLAIN:
                result = (label, FORM_BIT)
        if len(self._cache) < _MAX_CACHE:
            self._cache[key] = result
        return result

    def label_for(self, constant: object, form: str = FORM_PLAIN) -> str | None:
        """The label of ``constant`` if it is a use of the searched value, else ``None``."""
        result = self.classify(constant, form)
        return None if result is None else result[0]

    def keeps(self, override: DisplayOverride | None) -> bool:
        """Whether a constant with this display override can be a use of the enumeration."""
        if override is None:
            return True
        if not isinstance(override, DisplayOverride):
            raise TypeError("override must be a DisplayOverride or None")
        return _keeps(override, self.enum_name)

    def match(self, constant: object, override: DisplayOverride | None = None, form: str = FORM_PLAIN) -> str | None:
        """:meth:`label_for` with the display override applied."""
        label = self.label_for(constant, form)
        if label is None or not self.keeps(override):
            return None
        return label

    def normalize(self, constant: object) -> int | None:
        """``constant`` read as a ``width``-byte unsigned number."""
        return fit_unsigned(constant, self._bits)


@dataclass(frozen=True)
class EnumMatch:
    addr: int
    value: int
    """The constant, read as a ``width``-byte unsigned number."""
    label: str
    display: DisplayKind = DisplayKind.DEFAULT
    """Display type of the constant; ``ENUM`` means the user shows it as this enumeration."""
    form: str = FORM_PLAIN
    """How the constant uses the member: one of :data:`FORMS`."""


@dataclass(frozen=True)
class EnumScan:
    matches: tuple[EnumMatch, ...]
    """Sorted by address, then constant, then label; one entry per address, constant and form."""
    truncated: bool
    """True when ``max_results`` or :data:`MAX_CONSTANTS` stopped the scan."""
    skipped: int
    """Malformed ``constants`` entries that were ignored."""
    flags: bool
    """Whether flag decomposition was used."""
    max_results: int = DEFAULT_MAX_RESULTS
    """The result limit the scan ran with."""
    cancelled: bool = False
    """True when ``cancelled`` stopped the scan; the matches are then incomplete."""
    exhausted: bool = False
    """True when the matcher used up its decomposition budget (``EnumMatcher.exhausted``):
    ORs of members past that point were not found, so the matches may be incomplete."""


def _constant_entry(entry: object) -> tuple[int, int, str] | None:
    if not isinstance(entry, (tuple, list)) or len(entry) not in (2, 3):
        return None
    addr, value = entry[0], entry[1]
    form = entry[2] if len(entry) == 3 else FORM_PLAIN
    if not _is_int(addr) or not 0 <= addr <= MAX_ADDRESS or not _is_int(value) or form not in INPUT_FORMS:
        return None
    return addr, value, form


def scan_enum_constants(
    value: int | None,
    enum_members: Mapping[str, int],
    constants: Iterable[object],
    *,
    flags: bool | None = None,
    width: int = 8,
    enum_name: str = "",
    overrides: Mapping[tuple[int, int], DisplayOverride] | None = None,
    preferred: str = "",
    max_results: int = DEFAULT_MAX_RESULTS,
    composites: bool = False,
    matcher: EnumMatcher | None = None,
    cancelled: Callable[[], bool] | None = None,
) -> EnumScan:
    """Like :func:`find_enum_member_uses` but returns an :class:`EnumScan` with details.

    ``constants`` holds ``(address, constant)`` or ``(address, constant, form)``
    entries (``form`` one of :data:`INPUT_FORMS`).  ``overrides`` maps
    ``(address, constant)`` (the constant exactly as it appears in
    ``constants``) to its :class:`DisplayOverride`; other values are ignored.
    ``value=None`` finds the uses of every member (see :class:`EnumMatcher`).

    ``matcher`` reuses an :class:`EnumMatcher` (and the decompositions it has
    cached) instead of building a new one; ``value``, ``enum_members``,
    ``flags``, ``width``, ``enum_name``, ``preferred`` and ``composites`` are
    then taken from it and the arguments of the same names are not used.

    ``cancelled`` is polled every :data:`CANCEL_POLL` constants and whenever the
    matcher has spent :data:`CANCEL_WORK` decomposition steps since the last
    poll; when it returns true the scan stops with ``EnumScan.cancelled`` set.
    """
    if overrides is not None and not isinstance(overrides, Mapping):
        raise TypeError("overrides must be a mapping or None")
    if not _is_int(max_results) or max_results < 0:
        raise ValueError("max_results must be a non-negative integer")
    if matcher is None:
        matcher = EnumMatcher(
            value, enum_members, flags=flags, width=width, enum_name=enum_name, preferred=preferred, composites=composites
        )
    elif not isinstance(matcher, EnumMatcher):
        raise TypeError("matcher must be an EnumMatcher or None")
    found: dict[tuple[int, int, str], EnumMatch] = {}
    skipped = 0
    truncated = False
    stopped = False
    count = 0
    polled_work = matcher.work
    for entry in constants:
        count += 1
        if count > MAX_CONSTANTS:
            truncated = True
            break
        if cancelled is not None and (count % CANCEL_POLL == 0 or matcher.work - polled_work >= CANCEL_WORK):
            polled_work = matcher.work
            if cancelled():
                stopped = True
                break
        parsed = _constant_entry(entry)
        if parsed is None:
            skipped += 1
            continue
        addr, constant, form = parsed
        override = overrides.get((addr, constant)) if overrides is not None else None
        if not isinstance(override, DisplayOverride):
            override = None
        result = matcher.classify(constant, form)
        if result is None or not matcher.keeps(override):
            continue
        label, found_form = result
        normalized = matcher.normalize(constant)
        assert normalized is not None
        key = (addr, normalized, form)
        if key in found:
            continue
        if len(found) >= max_results:
            truncated = True
            break
        display = override.kind if override is not None else DisplayKind.DEFAULT
        found[key] = EnumMatch(addr, normalized, label, display, found_form)
    matches = tuple(sorted(found.values(), key=lambda match: (match.addr, match.value, match.label, match.form)))
    return EnumScan(matches, truncated, skipped, matcher.flags, max_results, stopped, matcher.exhausted)


def find_enum_member_uses(
    value: int | None,
    enum_members: Mapping[str, int],
    constants: Iterable[object],
    *,
    flags: bool | None = None,
    width: int = 8,
    enum_name: str = "",
    overrides: Mapping[tuple[int, int], DisplayOverride] | None = None,
    preferred: str = "",
    max_results: int = DEFAULT_MAX_RESULTS,
    composites: bool = False,
    matcher: EnumMatcher | None = None,
) -> list[tuple[int, str]]:
    """``(address, label)`` for every constant that uses the member with ``value``.

    ``constants`` holds ``(address, constant)`` pairs (or triples with a form);
    malformed entries are skipped.  The result is sorted and has no duplicates.
    ``matcher`` is passed on to :func:`scan_enum_constants`.

    >>> members = {"FLAG_A": 1, "FLAG_B": 2, "FLAG_C": 4}
    >>> find_enum_member_uses(1, members, [(0x10, 1), (0x20, 3), (0x30, 2)])
    [(16, 'FLAG_A'), (32, 'FLAG_A|FLAG_B')]
    """
    scan = scan_enum_constants(
        value,
        enum_members,
        constants,
        flags=flags,
        width=width,
        enum_name=enum_name,
        overrides=overrides,
        preferred=preferred,
        max_results=max_results,
        composites=composites,
        matcher=matcher,
    )
    return sorted({(match.addr, match.label) for match in scan.matches})


def extract_constants(tokens: Iterable[object]) -> list[tuple[int, int]]:
    """``(value, operand)`` of the integer constants in one instruction's text tokens.

    ``tokens`` holds ``(token_type_name, value, operand)`` triples.  Integers
    inside memory operands (between ``BeginMemoryOperandToken`` and
    ``EndMemoryOperandToken``) are displacements, not constants, and are
    skipped.  Duplicates are dropped; at most :data:`MAX_TOKENS_PER_INSTRUCTION`
    tokens are read (:func:`extract_token_constants` also tells whether more
    were given).
    """
    return extract_token_constants(tokens)[0]


def extract_token_constants(tokens: Iterable[object]) -> tuple[list[tuple[int, int]], bool]:
    """:func:`extract_constants` and whether tokens past :data:`MAX_TOKENS_PER_INSTRUCTION` were not read."""
    result: list[tuple[int, int]] = []
    seen: set[tuple[int, int]] = set()
    depth = 0
    count = 0
    truncated = False
    for token in tokens:
        count += 1
        if count > MAX_TOKENS_PER_INSTRUCTION:
            truncated = True
            break
        if not isinstance(token, (tuple, list)) or len(token) != 3:
            continue
        kind, value, operand = token
        if not isinstance(kind, str):
            continue
        if kind == "BeginMemoryOperandToken":
            depth += 1
            continue
        if kind == "EndMemoryOperandToken":
            depth = max(0, depth - 1)
            continue
        if depth or kind not in INTEGER_TOKEN_TYPES or not _is_int(value) or not _is_int(operand):
            continue
        key = (value, operand)
        if key not in seen:
            seen.add(key)
            result.append(key)
    return result, truncated
