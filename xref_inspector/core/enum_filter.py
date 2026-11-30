"""Filtering the results of an enumeration member search.

An :class:`EnumFilter` keeps the uses found in some functions only, of some
forms only (the constant itself, an ``AND`` mask that clears the member, a bit
test, another member that contains it), with or without the constants read
from data variables, and whose label contains some text.  The adapter also
uses :attr:`EnumFilter.functions` to read only those functions.
"""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Iterable, Mapping

from .enum_xref import FORM_BIT, FORM_CLEAR, FORM_COMPOSITE, FORM_PLAIN, FORMS, EnumMatch
from .models import MAX_ADDRESS, MAX_NAME_TEXT, NO_FUNCTION, clean_text, format_address, is_clean_text

__all__ = ("FORM_NAMES", "MAX_ENUM_FILTER_TEXT", "EnumFilter")

MAX_ENUM_FILTER_TEXT = 256

FORM_NAMES = MappingProxyType(
    {
        FORM_PLAIN: "value",
        FORM_CLEAR: "cleared by AND",
        FORM_BIT: "bit test",
        FORM_COMPOSITE: "through another member",
    }
)
"""Readable name of each form, in :data:`~xref_inspector.core.enum_xref.FORMS` order."""


def _is_address(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= MAX_ADDRESS


@dataclass(frozen=True)
class EnumFilter:
    """What the enumeration filter dialog selects.

    ``functions`` is ``None`` (every function) or the start addresses of the
    functions to keep; a use found in a data variable belongs to no function, so
    it is dropped by a function list.  ``function_labels`` is that list as the
    user typed it.  ``forms`` holds the kept forms, ``include_data`` keeps or drops
    the uses found in data variables and ``text`` (case insensitive) must occur
    in the label.
    """

    functions: frozenset[int] | None = None
    function_labels: tuple[str, ...] = ()
    forms: frozenset[str] = frozenset(FORMS)
    include_data: bool = True
    text: str = ""

    def __post_init__(self) -> None:
        if self.functions is not None:
            if not isinstance(self.functions, frozenset) or not all(_is_address(item) for item in self.functions):
                raise TypeError("functions must be None or a frozenset of addresses")
        if not isinstance(self.function_labels, tuple) or not all(isinstance(item, str) for item in self.function_labels):
            raise TypeError("function_labels must be a tuple of str")
        if not isinstance(self.forms, frozenset) or not self.forms <= frozenset(FORMS):
            raise ValueError("forms must be a frozenset of enum_xref.FORMS values")
        if not isinstance(self.include_data, bool):
            raise TypeError("include_data must be a bool")
        if not isinstance(self.text, str) or len(self.text) > MAX_ENUM_FILTER_TEXT or not is_clean_text(self.text):
            raise ValueError(f"text must be clean text of at most {MAX_ENUM_FILTER_TEXT} characters")

    @property
    def active(self) -> bool:
        """True when the filter drops anything."""
        return bool(self.describe())

    @property
    def reads_data(self) -> bool:
        """Whether uses in data variables can pass (so data variables need to be read)."""
        return self.include_data and self.functions is None

    def keeps(self, match: EnumMatch, function: int, in_data: bool) -> bool:
        """Whether ``match``, found in the function starting at ``function`` (or in data), passes."""
        if not isinstance(match, EnumMatch):
            raise TypeError("match must be an EnumMatch")
        if match.form not in self.forms:
            return False
        if in_data:
            if not self.reads_data:
                return False
        elif self.functions is not None and function not in self.functions:
            return False
        return not self.text or self.text.casefold() in match.label.casefold()

    def apply(
        self, matches: Iterable[EnumMatch], functions: Mapping[int, int], data_addresses: Iterable[int] = ()
    ) -> tuple[EnumMatch, ...]:
        """The ``matches`` that pass, in order; ``functions`` maps a use's address to its function start."""
        if not isinstance(functions, Mapping):
            raise TypeError("functions must be a mapping")
        in_data = frozenset(data_addresses)
        return tuple(
            match
            for match in matches
            if self.keeps(match, functions.get(match.addr, NO_FUNCTION) if match.addr not in in_data else NO_FUNCTION, match.addr in in_data)
        )

    def describe(self) -> list[str]:
        """One line per active criterion, for reports and exports."""
        lines = []
        if self.functions is not None:
            labels = self.function_labels or tuple(format_address(start) for start in sorted(self.functions))
            lines.append("Functions: " + ", ".join(clean_text(label, MAX_NAME_TEXT) for label in labels))
        if self.forms != frozenset(FORMS):
            chosen = [FORM_NAMES[form] for form in FORMS if form in self.forms]
            lines.append("Uses shown: " + (", ".join(chosen) if chosen else "none"))
        if not self.include_data:
            lines.append("Uses in data variables are not shown")
        if self.text:
            lines.append(f"Label contains: {self.text}")
        return lines
