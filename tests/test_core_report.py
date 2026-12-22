"""Markdown and plain-text reports, including escaping of hostile names."""

from __future__ import annotations

import random
import re

from xref_inspector.core.enum_xref import DisplayKind, EnumMatch
from xref_inspector.core.export import Target
from xref_inspector.core.models import NO_FUNCTION, AccessKind, XrefResult
from xref_inspector.core.report import (
    EnumReport,
    XrefReport,
    md_code,
    md_text,
    render_enum_markdown,
    render_enum_text,
    render_xref_markdown,
    render_xref_text,
)

READ, WRITE, ADDR, CALL, DEREF = (
    AccessKind.READ,
    AccessKind.WRITE,
    AccessKind.ADDR_TAKEN,
    AccessKind.CALL,
    AccessKind.DEREF,
)
MAIN = 0x401000
TARGET = Target(0x404000, 0x404008, "data_404000")
ROWS = (
    XrefResult(0x401010, MAIN, READ, "eax = [data_404000].d"),
    XrefResult(0x405000, NO_FUNCTION, ADDR, "pointer in data"),
)
REPORT = XrefReport(
    target=TARGET,
    results=ROWS,
    counts={READ: 1, WRITE: 1, ADDR: 1},
    kinds=frozenset({READ, ADDR}),
    names={MAIN: "main"},
    notes=("Note one.",),
)

GOLDEN_MARKDOWN = """# References to data\\_404000

Target: [0x404000](binaryninja://?expr=0x404000) (8 bytes)

| Access | Found | Shown |
|---|---:|---:|
| READ | 1 | 1 |
| WRITE | 1 | 0 |
| ADDR_TAKEN | 1 | 1 |
| CALL | 0 | 0 |
| UNKNOWN | 0 | 0 |
| **All** | 3 | 2 |

READ: memory at the target is loaded. WRITE: it is stored to. ADDR\\_TAKEN: the address is used as a value. CALL: it is called or jumped to. UNKNOWN: the use could not be classified.

Access kinds shown: READ, ADDR\\_TAKEN

Note one.

## Accesses per function

| Function | READ | WRITE | ADDR_TAKEN | CALL | UNKNOWN | All |
|---|---:|---:|---:|---:|---:|---:|
| main | 1 | 0 | 0 | 0 | 0 | 1 |
| (no function) | 0 | 0 | 1 | 0 | 0 | 1 |

| Address | Function | Access | Offset | Size | Field | IL | Expression |
|---|---|---|---:|---:|---|---|---|
| [0x401010](binaryninja://?expr=0x401010) | main | READ |  |  |  |  | `eax = [data_404000].d` |
| [0x405000](binaryninja://?expr=0x405000) | (no function) | ADDR_TAKEN |  |  |  |  | `pointer in data` |
"""

GOLDEN_TEXT = """References to data_404000 at 0x404000 (8 bytes)
Found 3, shown 2 (found/shown: READ 1/1, WRITE 1/0, ADDR_TAKEN 1/1, CALL 0/0, UNKNOWN 0/0)
READ: memory at the target is loaded. WRITE: it is stored to. ADDR_TAKEN: the address is used as a value. CALL: it is called or jumped to. UNKNOWN: the use could not be classified.
Access kinds shown: READ, ADDR_TAKEN
Note one.

Accesses per function:
Function       READ  WRITE  ADDR_TAKEN  CALL  UNKNOWN  All
main           1     0      0           0     0        1
(no function)  0     0      1           0     0        1

Address   Function       Access      Offset  Size  Field  IL  Expression
0x401010  main           READ                                 eax = [data_404000].d
0x405000  (no function)  ADDR_TAKEN                           pointer in data
"""


# ------------------------------------------------------------------ escaping


def test_md_text_escapes_markdown_and_html():
    assert md_text("a_b*c`d[e]f<g>h|i~j#k\\l&m") == "a\\_b\\*c\\`d\\[e\\]f\\<g\\>h\\|i\\~j\\#k\\\\l&amp;m"
    assert md_text("line\nbreak\x00") == "line break\ufffd"
    assert md_text(None) == ""
    assert len(md_text("x" * 5000)) == 1024


def test_md_code_spans():
    assert md_code("") == ""
    assert md_code("eax = [rsp+8]") == "`eax = [rsp+8]`"
    assert md_code("a|b") == "`a\\|b`"
    assert md_code("x`y") == "``x`y``"
    assert md_code("``double``") == "``` ``double`` ```"
    assert md_code("`edge") == "`` `edge ``"


def test_hostile_names_cannot_break_out_of_a_table_cell():
    hostile = "[click](http://evil) <img src=x onerror=alert(1)> | injected | `code` &lt;"
    report = XrefReport(target=Target(0x10, 0x11, hostile), results=(XrefResult(0x20, 0x30, READ, hostile),), counts={READ: 1}, names={0x30: hostile})
    markdown = render_xref_markdown(report)
    row = markdown.strip().splitlines()[-1]
    assert len(re.findall(r"(?<!\\)\|", row)) == 7  # exactly the cell borders
    cells = re.split(r"(?<!\\)\|", row)
    function_cell, expression_cell = cells[2].strip(), cells[6].strip()
    title = markdown.splitlines()[0]
    for text in (function_cell, title):
        assert "\\[click\\](http://evil)" in text  # brackets escaped: no link
        assert "\\<img" in text and "<img" not in text.replace("\\<img", "")
        assert "&amp;lt;" in text  # no entity
    # IL text is a code span: links, HTML and entities are literal inside it
    assert expression_cell.startswith("``") and expression_cell.endswith("``")
    assert "\\| injected \\|" in expression_cell


# ------------------------------------------------------------- xref reports


def test_xref_markdown_golden():
    assert render_xref_markdown(REPORT) == GOLDEN_MARKDOWN


def test_xref_text_golden():
    assert render_xref_text(REPORT) == GOLDEN_TEXT


def test_xref_markdown_without_links_and_with_function_filter():
    report = XrefReport(target=Target(0x10, 0x11), results=ROWS[:1], counts={READ: 1}, functions=("main", "0x401000"))
    markdown = render_xref_markdown(report, links=False)
    assert "# References to 0x10" in markdown
    assert "Target: 0x10 (1 byte)" in markdown
    assert "binaryninja://" not in markdown
    assert "Functions: main, 0x401000" in markdown
    assert "Access kinds shown" not in markdown
    assert "| 0x401010 | 0x401000 | READ |" in markdown  # unnamed function: its address


def test_empty_reports():
    nothing = XrefReport(target=TARGET, results=(), counts={})
    assert render_xref_markdown(nothing).rstrip().endswith("No references found.")
    assert render_xref_text(nothing).rstrip().endswith("No references found.")
    filtered = XrefReport(target=TARGET, results=(), counts={WRITE: 2}, kinds=frozenset())
    markdown = render_xref_markdown(filtered)
    assert markdown.rstrip().endswith("No references match the filter.")
    assert "Access kinds shown: none" in markdown
    assert render_xref_text(filtered).rstrip().endswith("No references match the filter.")


def test_row_limit():
    rows = tuple(XrefResult(address, MAIN, READ, "x") for address in range(10))
    report = XrefReport(target=TARGET, results=rows, counts={READ: 10})
    markdown = render_xref_markdown(report, max_rows=3)
    assert markdown.count("binaryninja://?expr=0x") == 1 + 3
    assert "Only the first 3 of 10 rows are shown." in markdown
    text = render_xref_text(report, max_rows=3)
    assert "Only the first 3 of 10 rows are shown." in text and text.count("\n0x") == 3


def test_text_report_handles_long_and_unicode_names():
    report = XrefReport(
        target=Target(0x10, 0x20, "caf\u00e9"),
        results=(XrefResult(0x11, 0x50, CALL, "call(\u65e5\u672c)"),),
        counts={CALL: 1},
        names={0x50: "n" * 100},
    )
    text = render_xref_text(report)
    assert "References to caf\u00e9 at 0x10 (16 bytes)" in text
    assert "n" * 100 in text and "call(\u65e5\u672c)" in text


def test_fuzz_reports_render_any_clean_input():
    rng = random.Random(42)
    alphabet = "ab|`*_[]<>&\\#~() \u00e9\n\t\x00\u202e"
    for _ in range(2000):
        name = "".join(rng.choice(alphabet) for _ in range(rng.randrange(0, 20)))
        rows = tuple(
            XrefResult(rng.getrandbits(32), rng.choice([NO_FUNCTION, 0x10]), rng.choice(list(AccessKind)), "".join(rng.choice("ab|` ") for _ in range(rng.randrange(0, 12))))
            for _ in range(rng.randrange(0, 5))
        )
        report = XrefReport(target=Target(0, 1, ""), results=rows, counts={READ: len(rows)}, names={0x10: name}, notes=(name,))
        markdown = render_xref_markdown(report)
        in_rows = False
        for line in markdown.splitlines():
            if line.startswith("| Address |"):
                in_rows = True
            if line.startswith("| Function |") or line.startswith("| Field |"):
                in_rows = False
            if line.startswith("|"):
                expected = 7 if in_rows else 8  # row table: 6 cells; summary tables: 7 cells
                assert len(re.findall(r"(?<!\\)\|", line)) in (expected, 4), line
        assert "\x00" not in markdown and "\u202e" not in markdown
        render_xref_text(report)


# -------------------------------------------------------------- enum reports

ENUM_REPORT = EnumReport(
    enum_name="Flags",
    member="FLAG_A",
    value=1,
    matches=(
        EnumMatch(0x401000, 1, "FLAG_A"),
        EnumMatch(0x401010, 3, "FLAG_A|FLAG_B", DisplayKind.ENUM),
        EnumMatch(0x409000, 5, "FLAG_A|FLAG_C", DisplayKind.NUMERIC),
    ),
    functions={0x401000: MAIN, 0x401010: MAIN},
    names={MAIN: "main"},
    flags=True,
    notes=("Scanned 10 instructions in 1 function.",),
)


def test_enum_markdown():
    markdown = render_enum_markdown(ENUM_REPORT)
    lines = markdown.splitlines()
    assert lines[0] == "# Uses of FLAG\\_A (0x1) in Flags"
    assert "Flag decomposition: on" in lines
    assert "Scanned 10 instructions in 1 function." in lines
    assert "3 uses." in lines
    assert "| Address | Function | Constant | Use | Display | Matched as |" in lines
    assert "| [0x401000](binaryninja://?expr=0x401000) | main | 0x1 | value | no display type | `FLAG_A` |" in lines
    assert "| [0x401010](binaryninja://?expr=0x401010) | main | 0x3 | value | shown as this enum | `FLAG_A\\|FLAG_B` |" in lines
    assert "| [0x409000](binaryninja://?expr=0x409000) | (no function) | 0x5 | value | hex/decimal display | `FLAG_A\\|FLAG_C` |" in lines


def test_enum_text():
    text = render_enum_text(ENUM_REPORT)
    assert text.splitlines()[0] == "Uses of FLAG_A (0x1) in Flags"
    assert text.splitlines()[5].split() == ["Address", "Function", "Constant", "Use", "Display", "Matched", "as"]
    assert "0x401010  main           0x3       value  shown as this enum   FLAG_A|FLAG_B" in text


def test_enum_reports_without_matches_and_with_a_row_limit():
    empty = EnumReport(enum_name="E", member="M", value=0, matches=(), flags=False)
    assert render_enum_markdown(empty).rstrip().endswith("No uses found.")
    assert "Flag decomposition: off" in render_enum_markdown(empty)
    assert render_enum_text(empty).rstrip().endswith("No uses found.")
    many = EnumReport(enum_name="E", member="M", value=1, matches=tuple(EnumMatch(n, 1, "M") for n in range(5)))
    assert "Only the first 2 of 5 rows are shown." in render_enum_markdown(many, max_rows=2, links=False)
    assert "Only the first 2 of 5 rows are shown." in render_enum_text(many, max_rows=2)


# ----------------------------------------------------------- incomplete searches


def test_incomplete_xref_report_prints_at_least_counts():
    from dataclasses import replace

    complete = replace(REPORT, code_sites=3, data_sites=1)
    cut = replace(complete, incomplete=True)
    total = sum(complete.counts.values())
    assert f"| **All** | {total} |" in render_xref_markdown(complete)
    assert "At least" not in render_xref_markdown(complete) and "at least" not in render_xref_text(complete)
    markdown = render_xref_markdown(cut)
    assert f"| **All** | at least {total} | {len(cut.results)} |" in markdown
    assert "At least 4 referencing sites: 3 instructions and 1 pointer in data." in markdown
    text = render_xref_text(cut)
    assert f"Found at least {total}, shown {len(cut.results)} (found/shown:" in text
    assert "At least 4 referencing sites: 3 instructions and 1 pointer in data." in text


def test_incomplete_enum_report_prints_at_least_counts():
    from dataclasses import replace

    cut = replace(ENUM_REPORT, incomplete=True)
    count = len(ENUM_REPORT.matches)
    assert f"At least {count} uses." in render_enum_markdown(cut) and f"At least {count} uses." in render_enum_text(cut)
    assert "At least" not in render_enum_markdown(ENUM_REPORT)
    filtered = replace(cut, matches=cut.matches[:1], found=count)
    assert f"1 of at least {count} uses found matches the filter." in render_enum_markdown(filtered)
    assert f"1 of {count} uses found matches the filter." in render_enum_markdown(replace(filtered, incomplete=False))
