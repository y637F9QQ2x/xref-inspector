"""Markdown and plain-text reports for reference and enumeration searches.

All text that can come from the analyzed binary (symbol names, IL text, field
names) is escaped: Markdown control characters are backslash-escaped, ``&``
becomes ``&amp;`` and IL text is put in code spans, so a hostile symbol name
cannot inject links, HTML or table cells.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Mapping

from .enum_xref import FORM_BIT, FORM_CLEAR, FORM_COMPOSITE, DisplayKind, EnumMatch
from .export import Target
from .filters import field_counts, function_counts
from .models import ACCESS_KINDS, MAX_NAME_TEXT, NO_FUNCTION, AccessKind, XrefResult, clean_text, format_address

__all__ = (
    "ACCESS_LEGEND",
    "MAX_REPORT_ROWS",
    "MAX_SUMMARY_ROWS",
    "EnumReport",
    "XrefReport",
    "display_label",
    "form_label",
    "md_code",
    "md_text",
    "plural",
    "render_enum_markdown",
    "render_enum_text",
    "render_xref_markdown",
    "render_xref_text",
)

MAX_REPORT_ROWS = 5000
MAX_SUMMARY_ROWS = 50

ACCESS_LEGEND = (
    "READ: memory at the target is loaded. WRITE: it is stored to. ADDR_TAKEN: the address is used as a "
    "value. CALL: it is called or jumped to. UNKNOWN: the use could not be classified."
)

_MD_ESCAPES = MappingProxyType(str.maketrans({char: "\\" + char for char in "\\`*_[]<>|~#"} | {"&": "&amp;"}))


def plural(count: int, word: str, plural_word: str = "") -> str:
    """``"1 use"``, ``"2 uses"`` (or ``plural_word`` for irregular plurals)."""
    if count == 1:
        return f"{count} {word}"
    return f"{count} {plural_word or word + 's'}"


def md_text(text: object) -> str:
    """``text`` cleaned to one line and escaped for use in Markdown (also inside table cells)."""
    return clean_text(text, MAX_NAME_TEXT).translate(_MD_ESCAPES)


def md_code(text: object) -> str:
    """``text`` as a Markdown code span that is safe inside a table cell (``""`` stays empty)."""
    cleaned = clean_text(text, 4 * MAX_NAME_TEXT)
    if not cleaned:
        return ""
    longest = 0
    run = 0
    for char in cleaned:
        run = run + 1 if char == "`" else 0
        longest = max(longest, run)
    fence = "`" * (longest + 1)
    body = cleaned.replace("|", "\\|")
    if body.startswith("`") or body.endswith("`"):
        body = f" {body} "
    return f"{fence}{body}{fence}"


def _link(address: int, links: bool) -> str:
    text = format_address(address)
    return f"[{text}](binaryninja://?expr={text})" if links else text


def _function_label(func_addr: int, names: Mapping[int, str]) -> str:
    if func_addr == NO_FUNCTION:
        return "(no function)"
    name = names.get(func_addr)
    return clean_text(name, MAX_NAME_TEXT) if isinstance(name, str) and name else format_address(func_addr)


@dataclass(frozen=True)
class XrefReport:
    """Everything a reference report shows."""

    target: Target
    results: tuple[XrefResult, ...]
    """The rows, already filtered and sorted."""
    counts: Mapping[AccessKind, int] = field(default_factory=lambda: MappingProxyType({}))
    """References found per kind, before filtering."""
    kinds: frozenset[AccessKind] = frozenset(ACCESS_KINDS)
    """The access-kind filter."""
    functions: tuple[str, ...] = ()
    """The function filter as shown to the user (empty: all functions)."""
    names: Mapping[int, str] = field(default_factory=lambda: MappingProxyType({}))
    """Function start -> name."""
    notes: tuple[str, ...] = ()
    """Extra lines (limits hit, cancellation, ...)."""
    filters: tuple[str, ...] = ()
    """Further filter criteria as shown to the user (offsets, text ...)."""
    code_sites: int | None = None
    """Referencing instructions examined (``None``: not known)."""
    data_sites: int | None = None
    """Pointers in data examined."""
    incomplete: bool = False
    """The search stopped early (a limit or a cancel): the found counts are lower bounds ("at least N")."""


def _total(report: XrefReport) -> int:
    return sum(report.counts.get(kind, 0) for kind in ACCESS_KINDS)


def _shown_counts(report: XrefReport) -> dict[AccessKind, int]:
    shown = {kind: 0 for kind in ACCESS_KINDS}
    for result in report.results:
        shown[result.access] += 1
    return shown


def _filter_lines(report: XrefReport) -> list[str]:
    lines = []
    if set(report.kinds) != set(ACCESS_KINDS):
        chosen = [kind.value for kind in ACCESS_KINDS if kind in report.kinds]
        lines.append("Access kinds shown: " + (", ".join(chosen) if chosen else "none"))
    if report.functions:
        lines.append("Functions: " + ", ".join(clean_text(name, MAX_NAME_TEXT) for name in report.functions))
    lines.extend(clean_text(line, MAX_NAME_TEXT) for line in report.filters)
    return lines


def _at_least(report: XrefReport, count: int) -> str:
    """``count``, prefixed with "at least" when the search stopped early."""
    return f"at least {count}" if report.incomplete else str(count)


def _size(length: int) -> str:
    return plural(length, "byte")


def _target_line(target: Target, links: bool) -> str:
    if target.is_type_field:
        return f"Target: type field {md_text(target.name)} at offset {format_address(target.start)} ({_size(target.length)})"
    return f"Target: {_link(target.start, links)} ({_size(target.length)})"


def _sites_line(report: XrefReport) -> str:
    if report.code_sites is None and report.data_sites is None:
        return ""
    code = report.code_sites or 0
    data = report.data_sites or 0
    line = (
        f"{plural(code + data, 'referencing site')}: {plural(code, 'instruction')} and "
        f"{plural(data, 'pointer')} in data."
    )
    if report.incomplete:
        line = "At least " + line
    if _total(report) > code + data:
        line += " An instruction can access the target in several ways, so there are more rows than sites."
    return line


def _wide(report: XrefReport) -> bool:
    return report.target.length > 1 or report.target.is_type_field or any(result.field for result in report.results)


def _optional(value: int | None, hexadecimal: bool) -> str:
    if value is None:
        return ""
    return format_address(value) if hexadecimal else str(value)


def _function_rows(report: XrefReport) -> list[tuple[str, dict[AccessKind, int]]]:
    counts = function_counts(report.results)
    rows = [(func_addr, _function_label(func_addr, report.names), kinds) for func_addr, kinds in counts.items()]
    rows.sort(key=lambda row: (row[0] == NO_FUNCTION, -sum(row[2].values()), row[1].casefold(), row[1]))
    return [(label, kinds) for _, label, kinds in rows]


def _field_rows(report: XrefReport) -> list[tuple[str, dict[AccessKind, int]]]:
    first_offset: dict[str, int] = {}
    for result in report.results:
        if result.field and result.offset is not None:
            first_offset[result.field] = min(first_offset.get(result.field, result.offset), result.offset)
    counts = field_counts(report.results)
    return sorted(counts.items(), key=lambda row: (first_offset.get(row[0], 1 << 64), row[0]))


def _summary_markdown(title: str, label: str, rows: list[tuple[str, dict[AccessKind, int]]]) -> list[str]:
    header = "| " + label + " | " + " | ".join(kind.value for kind in ACCESS_KINDS) + " | All |"
    lines = [f"## {title}", "", header, "|---|" + "---:|" * (len(ACCESS_KINDS) + 1)]
    for name, kinds in rows[:MAX_SUMMARY_ROWS]:
        counts = " | ".join(str(kinds[kind]) for kind in ACCESS_KINDS)
        lines.append(f"| {md_text(name)} | {counts} | {sum(kinds.values())} |")
    if len(rows) > MAX_SUMMARY_ROWS:
        lines += ["", f"Only the first {MAX_SUMMARY_ROWS} of {len(rows)} entries are shown."]
    return lines + [""]


def render_xref_markdown(report: XrefReport, *, links: bool = True, max_rows: int = MAX_REPORT_ROWS) -> str:
    """Markdown report; with ``links`` addresses navigate in Binary Ninja (``binaryninja://?expr=``)."""
    target = report.target
    title = md_text(target.name) if target.name else format_address(target.start)
    lines = [f"# References to {title}", "", _target_line(target, links), ""]
    shown = _shown_counts(report)
    lines += ["| Access | Found | Shown |", "|---|---:|---:|"]
    for kind in ACCESS_KINDS:
        lines.append(f"| {kind.value} | {report.counts.get(kind, 0)} | {shown[kind]} |")
    lines += [f"| **All** | {_at_least(report, _total(report))} | {len(report.results)} |", "", md_text(ACCESS_LEGEND), ""]
    sites = _sites_line(report)
    if sites:
        lines += [md_text(sites), ""]
    for line in _filter_lines(report) + [clean_text(note, MAX_NAME_TEXT) for note in report.notes]:
        lines += [md_text(line), ""]
    if not report.results:
        lines.append("No references found." if _total(report) == 0 else "No references match the filter.")
        return "\n".join(lines) + "\n"
    fields = _field_rows(report)
    if fields:
        lines += _summary_markdown("Accesses per field", "Field", fields)
    functions = _function_rows(report)
    if len(functions) > 1:
        lines += _summary_markdown("Accesses per function", "Function", functions)
    wide = _wide(report)
    if wide:
        lines += ["| Address | Function | Access | Offset | Size | Field | IL | Expression |", "|---|---|---|---:|---:|---|---|---|"]
    else:
        lines += ["| Address | Function | Access | Size | IL | Expression |", "|---|---|---|---:|---|---|"]
    for result in report.results[:max_rows]:
        start = f"| {_link(result.addr, links)} | {md_text(_function_label(result.func_addr, report.names))} | {result.access.value} |"
        size = _optional(result.size, False)
        if wide:
            middle = f" {_optional(result.offset, True)} | {size} | {md_text(result.field)} |"
        else:
            middle = f" {size} |"
        lines.append(f"{start}{middle} {result.il_level} | {md_code(result.il_expr_text)} |")
    if len(report.results) > max_rows:
        lines += ["", f"Only the first {max_rows} of {len(report.results)} rows are shown."]
    return "\n".join(lines) + "\n"


def _table(headers: list[str], rows: list[list[str]]) -> list[str]:
    widths = [len(header) for header in headers]
    for row in rows:
        for index, cell in enumerate(row[:-1]):
            widths[index] = min(max(widths[index], len(cell)), 48)
    lines = []
    for row in [headers] + rows:
        cells = [cell.ljust(widths[index]) for index, cell in enumerate(row[:-1])] + [row[-1]]
        lines.append("  ".join(cells).rstrip())
    return lines


def _summary_text(title: str, label: str, rows: list[tuple[str, dict[AccessKind, int]]]) -> list[str]:
    table = [[name] + [str(kinds[kind]) for kind in ACCESS_KINDS] + [str(sum(kinds.values()))] for name, kinds in rows[:MAX_SUMMARY_ROWS]]
    lines = ["", f"{title}:"] + _table([label] + [kind.value for kind in ACCESS_KINDS] + ["All"], table)
    if len(rows) > MAX_SUMMARY_ROWS:
        lines.append(f"Only the first {MAX_SUMMARY_ROWS} of {len(rows)} entries are shown.")
    return lines


def render_xref_text(report: XrefReport, *, max_rows: int = MAX_REPORT_ROWS) -> str:
    """Plain-text version of :func:`render_xref_markdown` (for headless use and logs)."""
    target = report.target
    name = clean_text(target.name, MAX_NAME_TEXT) if target.name else format_address(target.start)
    if target.is_type_field:
        lines = [f"References to type field {name} at offset {format_address(target.start)} ({_size(target.length)})"]
    else:
        lines = [f"References to {name} at {format_address(target.start)} ({_size(target.length)})"]
    shown = _shown_counts(report)
    summary = ", ".join(f"{kind.value} {report.counts.get(kind, 0)}/{shown[kind]}" for kind in ACCESS_KINDS)
    lines.append(f"Found {_at_least(report, _total(report))}, shown {len(report.results)} (found/shown: {summary})")
    lines.append(ACCESS_LEGEND)
    sites = _sites_line(report)
    if sites:
        lines.append(sites)
    lines += _filter_lines(report) + [clean_text(note, MAX_NAME_TEXT) for note in report.notes]
    if not report.results:
        lines.append("No references found." if _total(report) == 0 else "No references match the filter.")
        return "\n".join(lines) + "\n"
    fields = _field_rows(report)
    if fields:
        lines += _summary_text("Accesses per field", "Field", fields)
    functions = _function_rows(report)
    if len(functions) > 1:
        lines += _summary_text("Accesses per function", "Function", functions)
    wide = _wide(report)
    rows = []
    for result in report.results[:max_rows]:
        row = [format_address(result.addr), _function_label(result.func_addr, report.names), result.access.value]
        if wide:
            row += [_optional(result.offset, True), _optional(result.size, False), result.field]
        else:
            row += [_optional(result.size, False)]
        rows.append(row + [result.il_level, result.il_expr_text])
    headers = ["Address", "Function", "Access"] + (["Offset", "Size", "Field"] if wide else ["Size"]) + ["IL", "Expression"]
    lines += [""] + _table(headers, rows)
    if len(report.results) > max_rows:
        lines.append(f"Only the first {max_rows} of {len(report.results)} rows are shown.")
    return "\n".join(lines) + "\n"


# ------------------------------------------------------------------ enumerations


@dataclass(frozen=True)
class EnumReport:
    """Everything an enumeration-member report shows."""

    enum_name: str
    member: str
    """Label of the searched member (its name, or a decomposition / hex value; ``""`` for all members)."""
    value: int | None
    """The searched value (``None`` when every member is searched)."""
    matches: tuple[EnumMatch, ...]
    functions: Mapping[int, int] = field(default_factory=lambda: MappingProxyType({}))
    """Instruction address -> start of the function it was found in."""
    names: Mapping[int, str] = field(default_factory=lambda: MappingProxyType({}))
    """Function start -> name."""
    flags: bool = False
    notes: tuple[str, ...] = ()
    data_addresses: frozenset[int] = frozenset()
    """Addresses of matches found in data variables rather than in code."""
    filters: tuple[str, ...] = ()
    """The filter criteria as shown to the user (empty: no filter)."""
    found: int | None = None
    """Uses found before the filter (``None``: no filter, every use found is in ``matches``)."""
    incomplete: bool = False
    """The search stopped early (a limit or a cancel): the use counts are lower bounds ("at least N")."""


def _enum_function(match: EnumMatch, report: EnumReport) -> str:
    if match.addr in report.data_addresses:
        return "(data)"
    func_addr = report.functions.get(match.addr, NO_FUNCTION)
    return _function_label(func_addr, report.names)


_DISPLAY_LABELS = MappingProxyType(
    {
        DisplayKind.DEFAULT: "no display type",
        DisplayKind.NUMERIC: "hex/decimal display",
        DisplayKind.ENUM: "shown as this enum",
        DisplayKind.OTHER: "other display",
    }
)
_FORM_LABELS = MappingProxyType(
    {FORM_CLEAR: "cleared by AND", FORM_BIT: "bit test", FORM_COMPOSITE: "through another member"}
)


def display_label(kind: DisplayKind) -> str:
    """Readable name of a display-type override."""
    return _DISPLAY_LABELS[kind]


def form_label(form: str) -> str:
    """Readable name of how a constant uses the member (``"value"`` for a plain constant)."""
    return _FORM_LABELS.get(form, "value")


def _enum_title(report: EnumReport) -> str:
    if report.value is None:
        return f"Uses of the members of {clean_text(report.enum_name, MAX_NAME_TEXT)}"
    return (
        f"Uses of {clean_text(report.member, MAX_NAME_TEXT)} ({format_address(report.value)}) "
        f"in {clean_text(report.enum_name, MAX_NAME_TEXT)}"
    )


_ENUM_HEADERS = ("Address", "Function", "Constant", "Use", "Display", "Matched as")


def _enum_found(report: EnumReport) -> int:
    return len(report.matches) if report.found is None else max(report.found, len(report.matches))


def _enum_count_line(report: EnumReport) -> str:
    """``"3 uses."``, or with a filter ``"2 of 5 uses found match the filter."``."""
    prefix = "At least " if report.incomplete else ""
    if report.found is None:
        return f"{prefix}{plural(len(report.matches), 'use')}."
    verb = "matches" if len(report.matches) == 1 else "match"
    found = f"at least {plural(_enum_found(report), 'use')}" if report.incomplete else plural(_enum_found(report), "use")
    return f"{len(report.matches)} of {found} found {verb} the filter."


def _enum_empty_line(report: EnumReport) -> str:
    return "No uses match the filter." if _enum_found(report) else "No uses found."


def render_enum_markdown(report: EnumReport, *, links: bool = True, max_rows: int = MAX_REPORT_ROWS) -> str:
    lines = [f"# {md_text(_enum_title(report))}", "", "Flag decomposition: " + ("on" if report.flags else "off"), ""]
    for note in report.filters + report.notes:
        lines += [md_text(note), ""]
    if not report.matches:
        lines.append(_enum_empty_line(report))
        return "\n".join(lines) + "\n"
    lines += [_enum_count_line(report), ""]
    lines += ["| " + " | ".join(_ENUM_HEADERS) + " |", "|---|---|---|---|---|---|"]
    for match in report.matches[:max_rows]:
        lines.append(
            f"| {_link(match.addr, links)} | {md_text(_enum_function(match, report))} | {format_address(match.value)} "
            f"| {form_label(match.form)} | {display_label(match.display)} | {md_code(match.label)} |"
        )
    if len(report.matches) > max_rows:
        lines += ["", f"Only the first {max_rows} of {len(report.matches)} rows are shown."]
    return "\n".join(lines) + "\n"


def render_enum_text(report: EnumReport, *, max_rows: int = MAX_REPORT_ROWS) -> str:
    lines = [_enum_title(report), "Flag decomposition: " + ("on" if report.flags else "off")]
    lines += [clean_text(note, MAX_NAME_TEXT) for note in report.filters + report.notes]
    if not report.matches:
        lines.append(_enum_empty_line(report))
        return "\n".join(lines) + "\n"
    lines.append(_enum_count_line(report))
    rows = [
        [
            format_address(match.addr),
            _enum_function(match, report),
            format_address(match.value),
            form_label(match.form),
            display_label(match.display),
            match.label,
        ]
        for match in report.matches[:max_rows]
    ]
    lines += [""] + _table(list(_ENUM_HEADERS), rows)
    if len(report.matches) > max_rows:
        lines.append(f"Only the first {max_rows} of {len(report.matches)} rows are shown.")
    return "\n".join(lines) + "\n"
