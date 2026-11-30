"""Memory layout of a data variable's type, and the name of the field at an offset.

The adapter describes a Binary Ninja type as a :class:`Layout` tree (structures
and unions with their members, arrays with their element, everything else as a
plain scalar of some width).  :func:`field_at` then names what an access at an
offset touches: ``timeout``, ``inner.x``, ``items[3]``, ``items[3].name``, or
``timeout+0x2`` for an access that starts inside a member.
"""

from __future__ import annotations

from dataclasses import dataclass

from .models import MAX_NAME_TEXT, clean_text, is_clean_text

__all__ = (
    "MAX_LAYOUT_DEPTH",
    "MAX_MEMBERS",
    "FieldInfo",
    "Layout",
    "Member",
    "field_at",
    "field_by_path",
    "field_label",
    "field_named",
)

MAX_LAYOUT_DEPTH = 32
"""Layouts nested deeper than this are cut (the deeper levels are not named)."""
MAX_MEMBERS = 65536
_MAX_WIDTH = 1 << 62
_MAX_SEARCH_NODES = 100_000


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


@dataclass(frozen=True)
class Member:
    """A structure or union member: its name, offset in the parent and layout."""

    name: str
    offset: int
    layout: Layout

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or len(self.name) > MAX_NAME_TEXT or not is_clean_text(self.name):
            raise ValueError("member name must be clean text of at most MAX_NAME_TEXT characters")
        if not _is_int(self.offset) or not 0 <= self.offset < _MAX_WIDTH:
            raise ValueError("member offset must be a non-negative int")
        if not isinstance(self.layout, Layout):
            raise TypeError("layout must be a Layout")


@dataclass(frozen=True)
class Layout:
    """A type's memory layout.

    A structure or union has ``members``; an array has an ``element`` and a
    ``count``; anything else is a scalar of ``width`` bytes.
    """

    width: int
    members: tuple[Member, ...] = ()
    element: Layout | None = None
    count: int = 0

    def __post_init__(self) -> None:
        if not _is_int(self.width) or not 0 <= self.width < _MAX_WIDTH:
            raise ValueError("width must be a non-negative int")
        if not isinstance(self.members, tuple) or not all(isinstance(m, Member) for m in self.members):
            raise TypeError("members must be a tuple of Member")
        if len(self.members) > MAX_MEMBERS:
            raise ValueError(f"a layout has at most {MAX_MEMBERS} members")
        if self.element is not None and not isinstance(self.element, Layout):
            raise TypeError("element must be a Layout or None")
        if not _is_int(self.count) or self.count < 0:
            raise ValueError("count must be a non-negative int")
        if self.members and self.element is not None:
            raise ValueError("a layout is either a structure or an array")

    @property
    def is_struct(self) -> bool:
        return bool(self.members)

    @property
    def is_array(self) -> bool:
        return self.element is not None and self.element.width > 0 and self.count > 0


@dataclass(frozen=True)
class FieldInfo:
    """A named part of a layout: ``path`` covers ``[start, end)`` of the variable."""

    path: str
    start: int
    end: int


def _member_at(layout: Layout, offset: int) -> Member | None:
    best: Member | None = None
    for member in layout.members:
        if member.offset <= offset < member.offset + max(member.layout.width, 1):
            if best is None or member.offset > best.offset:
                best = member
    return best


def _chain(layout: Layout, offset: int) -> list[FieldInfo]:
    """The named parts containing ``offset``, outermost first."""
    chain: list[FieldInfo] = []
    path = ""
    base = 0
    current = layout
    for _ in range(MAX_LAYOUT_DEPTH):
        local = offset - base
        if current.is_struct:
            member = _member_at(current, local)
            if member is None:
                break
            name = member.name or f"field_{member.offset:x}"
            path = f"{path}.{name}" if path else name
            base += member.offset
            current = member.layout
        elif current.is_array:
            element = current.element
            assert element is not None
            index = local // element.width
            if index >= current.count:
                break
            path = f"{path}[{index}]"
            base += index * element.width
            current = element
        else:
            break
        chain.append(FieldInfo(clean_text(path, MAX_NAME_TEXT), base, base + max(current.width, 1)))
    return chain


def field_at(layout: Layout | None, offset: object, size: object = None) -> FieldInfo | None:
    """The innermost named part of ``layout`` that holds an access of ``size`` bytes at ``offset``.

    Without a usable ``size`` the innermost part containing ``offset`` is
    returned.  An access wider than a member is attributed to the smallest
    enclosing part that holds all of it (``None`` when only the whole variable
    does).  ``None`` also for an offset outside every member or a layout without
    structure.
    """
    if layout is None or not _is_int(offset) or offset < 0:  # type: ignore[operator]
        return None
    if not isinstance(layout, Layout):
        raise TypeError("layout must be a Layout or None")
    chain = _chain(layout, offset)  # type: ignore[arg-type]
    if not chain:
        return None
    if _is_int(size) and size > 1:  # type: ignore[operator]
        end = offset + size  # type: ignore[operator]
        for info in reversed(chain):
            if info.end >= end:
                return info
        return None
    return chain[-1]


def field_named(layout: Layout | None, offset: object, name: object) -> FieldInfo | None:
    """The innermost part of ``layout`` that starts at ``offset`` and whose last member is called ``name``.

    For ``Config { int magic; Inner inner { short x; short y; } }``,
    ``field_named(layout, 6, "y")`` is ``inner.y`` (6 to 8) and
    ``field_named(layout, 4, "inner")`` is ``inner``.  Every member covering the
    offset is considered, so each member of a union can be found.  ``None`` when
    no member of that name starts at that offset.
    """
    if layout is None or not _is_int(offset) or offset < 0 or not isinstance(name, str) or not name:  # type: ignore[operator]
        return None
    if not isinstance(layout, Layout):
        raise TypeError("layout must be a Layout or None")
    best: tuple[int, FieldInfo] | None = None
    stack: list[tuple[Layout, int, str, int]] = [(layout, 0, "", 0)]
    budget = _MAX_SEARCH_NODES
    while stack and budget > 0:
        budget -= 1
        current, base, path, depth = stack.pop()
        if depth >= MAX_LAYOUT_DEPTH:
            continue
        local = offset - base  # type: ignore[operator]
        if current.is_struct:
            for member in reversed(current.members):
                if not member.offset <= local < member.offset + max(member.layout.width, 1):
                    continue
                label = member.name or f"field_{member.offset:x}"
                member_path = f"{path}.{label}" if path else label
                start = base + member.offset
                if start == offset and member.name == name and (best is None or depth + 1 > best[0]):
                    best = (depth + 1, FieldInfo(clean_text(member_path, MAX_NAME_TEXT), start, start + max(member.layout.width, 1)))
                stack.append((member.layout, start, member_path, depth + 1))
        elif current.is_array:
            element = current.element
            assert element is not None
            index = local // element.width
            if index < current.count:
                stack.append((element, base + index * element.width, f"{path}[{index}]", depth + 1))
    return best[1] if best is not None else None


def field_by_path(layout: Layout | None, names: object) -> FieldInfo | None:
    """The member reached by following the member ``names`` from the outermost structure.

    ``field_by_path(layout, ("inner", "y"))`` is ``FieldInfo("inner.y", 6, 8)``.
    ``None`` when a name is not a member of the structure reached so far, when
    ``names`` is empty or deeper than :data:`MAX_LAYOUT_DEPTH`.
    """
    if layout is None:
        return None
    if not isinstance(layout, Layout):
        raise TypeError("layout must be a Layout or None")
    if not isinstance(names, (tuple, list)) or not 1 <= len(names) <= MAX_LAYOUT_DEPTH:
        return None
    current = layout
    base = 0
    path = ""
    for name in names:
        if not isinstance(name, str) or not name or not current.is_struct:
            return None
        member = next((item for item in current.members if item.name == name), None)
        if member is None:
            return None
        path = f"{path}.{name}" if path else name
        base += member.offset
        current = member.layout
    return FieldInfo(clean_text(path, MAX_NAME_TEXT), base, base + max(current.width, 1))


def field_label(layout: Layout | None, offset: object, size: object = None) -> str:
    """:func:`field_at` as text: ``path``, or ``path+0x2`` when the access starts inside the part."""
    info = field_at(layout, offset, size)
    if info is None:
        return ""
    if offset == info.start:
        return info.path
    return clean_text(f"{info.path}+{offset - info.start:#x}", MAX_NAME_TEXT)  # type: ignore[operator]
