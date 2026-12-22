# Xref Inspector

Cross-references classified by access type, for Binary Ninja.

For a global variable (the whole variable, or one field of it), a function, any range
of addresses, or a member of a structure type, Xref Inspector lists every reference
and tells how each one uses the target: **read**, **write**, **address taken**,
**call**, or **unknown** (not classified). It names the field and the access width of
each read and write, can color the referencing instructions by access kind, exports
the list to JSON or CSV, and finds the uses of enumeration members, including
constants that OR several flags together.

## Installation

Install Xref Inspector from the Extension Manager (**Plugins > Manage Extensions**), or
clone this repository into the Binary Ninja user plugins folder (**Plugins > Open
Plugin Folder...**) and restart Binary Ninja. It needs Binary Ninja 6.0 or later and
no other Python packages.

## Commands

All commands are in the **Plugins > Xref Inspector** menu. They are also in the command
palette (Ctrl+P, or Cmd+P on macOS), and you can bind keys to them in the
Keybindings preferences; `Show References Here` is a good candidate.

| Command | What it does |
|---|---|
| `Plugins > Xref Inspector > Show References Here` | Opens a report of the references to the target at the cursor (see below). |
| `Plugins > Xref Inspector > Show References Here (Filter)...` | Asks, in one dialog, for access kinds, functions, offsets or fields, text the expression must contain, whether to keep only unresolved references, and whether to show, highlight or export the result. |
| `Plugins > Xref Inspector > Show References to Selection` | Reports the references to any address of the selected range (for example an untyped buffer, or several variables at once). |
| `Plugins > Xref Inspector > Highlight References Here` | Colors every referencing instruction by its access kind. |
| `Plugins > Xref Inspector > Clear Highlights Here` | Removes only the highlights of the references to the target at the cursor (a type field too, with the cursor on `p->timeout`). |
| `Plugins > Xref Inspector > Clear All Highlights` | Removes every highlight set by Xref Inspector. |
| `Plugins > Xref Inspector > Export References Here...` | Writes the references to a JSON or CSV file. |
| `Plugins > Xref Inspector > Export References to Selection...` | Writes the references to the selected range to a JSON or CSV file. |
| `Plugins > Xref Inspector > Show Type Field References...` | Asks for a structure type and a member, then classifies every access to that member through any pointer (`p->timeout = 5` is a write). The result is shown, highlighted, exported, or used to clear the highlights of those accesses. |
| `Plugins > Xref Inspector > Find Enum Member Uses...` | Asks for an enumeration and a member (or all members), then reports the constants that use it. |
| `Plugins > Xref Inspector > Find Enum Member Uses (Filter)...` | The same search, limited to some functions, kinds of use, data variables or label text, then shown or exported. |
| `Plugins > Xref Inspector > Export Enum Member Uses...` | The same search, written to a JSON or CSV file. |

### What "here" means

* On a data variable (in Linear View, or anywhere inside it), the target is the whole
  variable, so references to any of its bytes are included. Variables up to 16 MiB are
  taken whole; for a larger one the report says so and inspects only the byte at the
  cursor (select the part you want and use `Show References to Selection`).
* Inside a structure variable but not at its start, you are asked whether you want the
  whole variable or only the field under the cursor (`config.timeout`).
* On an instruction, the target is what the instruction references: with the cursor on
  `mov eax, [data_404000]`, the references to `data_404000` are shown. When the
  instruction references several items (or is itself the target of jumps), you choose.
  When nothing references the chosen instruction, the report says how to pick the
  variable or function instead.
* In the UI, the token under the cursor comes first. With the cursor on an operand that
  names another address (`data_404000`, `sub_401000`, `__imp_CreateFileW`), its
  references are shown directly, without a question, and this holds in the first
  instruction of a function too: `mov eax, [rip+data_404000]; ret`, ARM64
  `adrp x8, data` or `call sub_X` at a function's entry show the references to the
  operand, and the report says so.
* At the start of a function with the cursor anywhere but on an operand (the address,
  the mnemonic, the function's own name), the target is the function: calls and jumps
  to it. When the first instruction references something, the report names it and how
  to pick it instead.
* On a structure field in HLIL or disassembly (`p->timeout`, `obj.field`,
  `[rax+Config.timeout]`, or `.__offset(0x8).q`), the target is that member of the
  structure type, searched through any pointer as in `Show Type Field References...`,
  with no type or member list to go through. The member is taken from the type fields
  Binary Ninja records for that instruction (`get_code_refs_for_type_fields_from`), or
  from the token's own type names. When the instruction also references a variable (or
  the cursor is inside a structure variable, or the access is recorded for an outer and
  an inner structure), you choose.

## The report

The report lists the number of references per access kind (found, and shown after
any filter), with a legend of the kinds, the number of referencing sites
(instructions and pointers in data; one instruction can access the target in several
ways, so there can be more rows than sites), a table of accesses per field and one of
accesses per function, then one row per reference:

| Column | Meaning |
|---|---|
| Address | The referencing instruction or pointer (a link that navigates to it). |
| Function | The containing function, `(no function)` for a pointer in data. |
| Access | `READ`, `WRITE`, `ADDR_TAKEN`, `CALL` or `UNKNOWN`. |
| Offset | The accessed address minus the start of the target (shown for targets wider than one byte). |
| Size | The width in bytes of the load or store. |
| Field | The member or array element of the data variable that is accessed: `timeout`, `inner.y`, `items[2]`, `timeout+0x4` for an access that starts inside a member. An access wider than a member names the enclosing structure. |
| IL | Where the classification came from: `MLIL`, `LLIL` or `HLIL` (a constant or a field access in that IL), `MLIL data flow` or `LLIL data flow` (see below), `disassembly` (nothing matched) or `data`. |
| Expression | The IL text of the referencing instruction (its disassembly when nothing matched). |

Notes under the counts say when a limit stopped the search, when it was cancelled, how
many references could not be classified or read, how many were resolved through data
flow, and which settings are involved (`Settings > Xref Inspector > ...`). When the search
stopped early, the found total and the number of sites read "at least N", the stop is
also logged as a warning, and, because pointers in data are searched after the code
references, a note says that data references were not searched.

## How references are classified

For every code reference Binary Ninja reports (`get_code_refs`), Xref Inspector
searches, in this order, and stops at the first that matches:

1. the MLIL instructions mapped from the LLIL at that address, for a constant inside
   the target;
2. the LLIL of the instruction, for such a constant;
3. the MLIL, then the LLIL, for an expression whose value Binary Ninja's data flow
   resolved into the target (setting `Resolve Addresses Through Data Flow`). When the
   data flow knows the base register, this covers addresses built by several
   instructions or relative to a base register:
   ARM64 `adrp`/`add` then `ldr w0, [x8]`, MIPS `lui`/`addiu` and `$gp`-relative
   loads, RISC-V `auipc`/`addi`, PowerPC `lis`/`addi` and TOC-relative loads, ARM
   section anchors, x86-32 PIC `mov eax, [ebx+GOTOFF]`, and `A + 0x20` landing in the
   next variable.

The access is then decided by the operation that uses the matching expression and the
operand it is in:

| Access | Meaning | Example |
|---|---|---|
| `READ` | Memory at the address is loaded. | `eax = [data_404000].d` |
| `WRITE` | Memory at the address is stored to. | `[data_404000].d = 1` |
| `ADDR_TAKEN` | The address is used as a value: assigned, passed as an argument, compared, returned, pushed or stored somewhere. | `rcx = &data_404000` |
| `CALL` | The address is the destination of a call, tail call or jump. | `data_404000()` |
| `UNKNOWN` | The use could not be classified (see below). Earlier development builds called this `DEREF`; that name is still accepted in settings. | |

* Pointer arithmetic is looked through: `[data_404000 + rax]` is a read or write of
  the target, `rcx = &data_404000 + 8` takes its address. A `LOAD_STRUCT` or
  `STORE_STRUCT` accesses its base plus its offset.
* One instruction can have several kinds: `[data_404000].d = [data_404000].d + 1`
  gives a `WRITE` and a `READ` row; reads of two different fields give two rows.
* A value loaded through the import table (`MLIL_IMPORT`, as in
  `call [__imp_CreateFileW]` or `mov rsi, [__imp_X]`) is a `READ` of the import slot,
  and so is constant data read from memory (`MLIL_CONST_DATA`). A call through a
  pointer stored at the target (`call([data_404000])`) is a `READ` of the target.
* Intrinsics are classified by name and parameter: Binary Ninja's outlined memory
  builtins (`__builtin_memcpy`, `memmove`, `strcpy`, `strncpy`, `wcscpy`, `wmemcpy`:
  the destination is written and the source read; `__builtin_memset`: the destination
  is written; `strcat`: the destination is read and written; comparisons and `strlen`
  read their arguments), atomic read-modify-write intrinsics (ARM LSE `__ldadd`,
  `__cas`, `__swp`, `_Interlocked*`, `__sync_*`, `__atomic_*`: read and written),
  store-exclusive and store-release (`__stxr`, `__stlr`: written), load-exclusive and
  load-acquire (`__ldxr`, `__ldar`: read), and x86 vector loads and stores through a
  pointer (`_mm_storeu_si128`). For the atomic families any parameter that holds the
  target counts as the memory operand. Other intrinsics are `UNKNOWN`.
* Pointers to the target stored in data (`get_data_refs`) are `ADDR_TAKEN`, with the
  name of the data variable holding them and the offset they point to.
* `UNKNOWN` also covers unimplemented memory accesses, IL operations without a rule,
  and sites whose IL holds nothing that matches the target even through data flow;
  such sites show their disassembly (IL column `disassembly`).

The classification looks only at the referencing instruction: data flow is used to
know which address an expression holds, but uses are not followed further. A pointer
loaded into a register is `ADDR_TAKEN` at that instruction, whatever is done with it
later. Jumps are reported as `CALL`.

### Type field references

`Show Type Field References...` uses Binary Ninja's references to a structure member
(`get_code_refs_for_type_field`), so it finds accesses through any pointer typed as
the structure. Each site is classified from its HLIL field access (`p->field = x` is a
`WRITE`, `x = p->field` a `READ`, `&p->field` takes the address; a nested
`p->inner.x` counts for `inner` and for `inner.x`), or from its MLIL
`LOAD_STRUCT`/`STORE_STRUCT` when the HLIL has none. The result can be shown,
highlighted or exported like the other searches, and the highlights it set can be
removed again with its `Clear the highlights of these references` output. The same
search starts from the cursor: put it on the field (`p->timeout`) and run `Show
References Here`, `Highlight References Here`, `Clear Highlights Here` or `Export
References Here...` (see "What here means").

## Filtering

`Show References Here (Filter)...` opens one dialog:

* one checkbox per access kind;
* functions: names and `0x` addresses separated by commas (commas inside parentheses
  do not separate, so `foo(int, char*)` is one name; an address selects the functions
  that contain it);
* offsets and fields: `0x18`, ranges such as `0x20-0x2f` (both ends included), and
  field names (`inner` also selects `inner.x`);
* text the expression must contain (case insensitive);
* only references the IL could not resolve;
* the output: the report, highlights, or a JSON or CSV export of the selected rows.

## Highlights

`Highlight References Here` uses these colors and lists, when it finishes, how many
instructions it colored per kind:

| Access | Color |
|---|---|
| `WRITE` | red |
| `READ` | green |
| `CALL` | blue |
| `ADDR_TAKEN` | yellow |
| `UNKNOWN` | magenta |

An instruction with several kinds gets the first one in the order WRITE, READ, CALL,
ADDR_TAKEN, UNKNOWN. Only the kinds selected in the `Access Kinds Shown` setting are
colored. Pointers in data are not code and are not highlighted. Instructions that
already have a highlight not set by Xref Inspector are left unchanged. Highlights are
set with the architecture of each instruction (ARM and Thumb code in one function are
told apart).

The highlighted instructions are recorded in the view's metadata
(`xref_inspector.state`), so they are saved with the database. A record left by an
earlier version under `xref_inspector.highlights` is still read, and it is moved to
`xref_inspector.state` the next time highlights are added or cleared, so highlights
set before an update can still be removed. `Clear All
Highlights` removes the recorded highlights that still have the color Xref Inspector
gave them; `Clear Highlights Here` does the same for the references to one target
only, found again with the same search (for a structure member: with the cursor on the
field, or through the `Clear the highlights of these references` output of `Show Type
Field References...`). A highlight you changed afterwards is left as it is and no
longer tracked.
Highlights are applied inside `undoable_transaction()` when the view provides it, so
one undo step reverts them. A damaged record is ignored with a warning in the log. A
record written by a newer version of Xref Inspector is left unchanged: highlighting and
clearing stop with a message until Xref Inspector is updated.

## Export

`Export References Here...` writes every collected reference, whatever the `Access
Kinds Shown` setting, in the order of the `Sort Order` setting. An export started from
the filter dialog writes only the rows the filter selects, and says so in the file.
The default file name contains the target's name and address. Files are written
through a temporary file, so a failed export never leaves a half-written file. If
you cancel the search, you are asked whether to write the partial results.

JSON (format version 2):

```json
{
  "format": "xref-inspector",
  "version": 2,
  "generator": {"name": "Xref Inspector", "version": "1.1.4"},
  "binary": {"file": "sample.exe", "sha256": "...", "view_type": "PE", "arch": "x86_64", "platform": "windows-x86_64"},
  "target": {"kind": "address", "start": "0x404000", "length": 32, "name": "config"},
  "search": {
    "complete": true, "truncated": false, "cancelled": false, "rows_truncated": false,
    "errors": 0, "unresolved": 0, "pruned": 0, "code_sites": 1, "data_sites": 0,
    "include_data": true, "data_flow": true, "max_references": 10000,
    "counts": {"READ": 0, "WRITE": 1, "ADDR_TAKEN": 0, "CALL": 0, "UNKNOWN": 0},
    "filter": []
  },
  "results": [
    {
      "address": "0x401010",
      "function": "0x401000",
      "function_name": "main",
      "access": "WRITE",
      "offset": "0x18",
      "size": 8,
      "field": "timeout",
      "il_level": "MLIL",
      "expression": "[config + 0x18].q = 5"
    }
  ]
}
```

`search.complete` is `false` when the search stopped at the `Maximum References`
limit, was cancelled, could not read some references (`errors`), or the file holds
fewer rows than the search selected: only the first 500000 rows are written
(`rows_truncated`). An export started from the filter dialog holds only the rows the
filter selects; that is not incompleteness: its criteria are listed in
`search.filter`, and `search.counts` still counts every row found. `unresolved`
(references whose IL had nothing that matched: `UNKNOWN` rows) and `pruned`
(references whose IL was too large to search completely: they are listed, but may lack
an access kind) describe how well the references found were classified, and do not
change `complete`; check them when every access kind matters.
`function` and `function_name` are `null` for a pointer in data;
`offset` and `size` are `null` when they do not apply. A type-field export has a
target of kind `"type-field"` whose `start` is the member's offset in the type.
`binary.sha256` is the SHA-256 of the file at the path the database records, when that
is a local file of at most 1 GiB; it is empty otherwise (the file is gone, or the path is
a network or device path, which is never opened). Hashing shows its progress in the
task; cancelling the task while it hashes leaves `sha256` empty, and the export message
says so.

CSV (comma separated, `"` quoting, CRLF line ends, UTF-8) has the columns
`address,function,function_name,access,offset,size,field,il_level,expression`. A text
cell that starts with `=`, `+`, `-`, `@` or `'` gets an extra leading `'` so that
spreadsheet programs do not run it as a formula. The search and binary information of
a CSV export is written next to it, in `<file>.csv.meta.json`; when that file exists
without the CSV file, you are asked before it is replaced.

For scripts, `xref_inspector.core.export` has strict readers for all of these
(`loads_json`, `loads_csv`, `loads_csv_metadata`); they also read export format
version 1 files, and reject malformed or oversized input with a `ParseError`.

## Enumeration member uses

`Find Enum Member Uses...` lists the enumerations defined in the view (more than 1000 are
shown in a filterable list; where that list is not available you type the name or part
of it, in any case), asks for one and for one of its members or `All members`, and then
reads:

* the disassembly of every function: each integer operand is compared with the member
  value; integers inside memory operands (displacements such as the `8` in
  `[rbp-0x8]`) are skipped;
* with `Enum Search Reads IL` (on by default), the MLIL of every function, which also
  has constants built by several instructions (ARM64 `mov`/`movk`, MIPS `lui`/`ori`,
  RISC-V `lui`/`addi`, PowerPC `lis`/`ori`), masks that clear flags
  (`and eax, 0xFFFFFFFB` clears bit 2, shown as `~(FLAG)` and "cleared by AND"), and
  bit tests (`bt eax, 2`), plus the case values of HLIL switches (switches compiled to
  jump tables have no such immediate in the disassembly);
* with `Enum Search Reads Data Variables` (on by default), the members of data
  variables whose type contains the enumeration (static initializers).

A constant is a use when:

* it equals the member value, with both read as unsigned numbers of the enumeration's
  width (so `-1` matches `0xFFFFFFFF` in a 4-byte enumeration); or
* the enumeration is a flag enumeration, the constant is not itself the value of a
  member, and it is the OR of members that include the searched one. It is then shown
  with that decomposition, for example `PROT_READ|PROT_WRITE` for `3`; or
* with `Enum Search Includes Composite Members` (on by default), the constant is the
  value of another member that contains the searched flags, for example
  `PROT_RW (= PROT_READ|PROT_WRITE)` for `PROT_READ`, marked "through another member".

With `All members`, every constant equal to a non-zero member, or for flags an OR of
members, is listed.

A member whose value is 0 or 1 matches every such constant, and most code has many of
them (counters, booleans, NULL, return codes), so the report then notes that many uses
may be coincidental. Limit the search to some functions with `Find Enum Member Uses
(Filter)...`, or look for the uses marked `shown as this enum`.

When `Maximum Instructions per Enum Search` stops the search, the report says in which
function (its position and name) it stopped; the progress text of the task also shows
which function of how many is being read.

Whether an enumeration holds flags is decided by the `Flag Decomposition` setting.
With `auto`, it does when it has at least two single-bit members, its non-zero values
are not a contiguous run like `1, 2, 3`, and every multi-bit member is an OR of
single-bit members or a mask containing all of them.

Display types set on disassembly operands are honored: a constant displayed as another
enumeration, as a character, as a pointer or as a floating-point value is not a use; a
constant displayed as the searched enumeration is marked `shown as this enum`; a
different radix (hex, decimal, octal, binary) changes nothing.

`Export Enum Member Uses...` writes the same matches to JSON
(`"format": "xref-inspector-enum"`) or CSV (columns
`address,function,function_name,in_data,constant,form,display,label`);
`xref_inspector.core.enum_export` has strict readers for both.

`Find Enum Member Uses (Filter)...` asks, after the enumeration and the member, in one
dialog for:

* the kinds of use to keep: the value itself, masks that clear it (`cleared by AND`),
  bit tests, and constants equal to another member that contains it;
* functions: names and `0x` addresses as in the reference filter. Only those functions
  are read, which also makes the search faster; uses in data variables belong to no
  function, so a function list leaves them out;
* whether to include uses in data variables;
* text the label must contain (case insensitive);
* the output: the report, or a JSON or CSV export.

The report lists the criteria and how many of the uses found match them. An export
holds only the matching uses and lists the criteria in its `notes` (`Filter: ...`);
its `complete` flag still only tells whether the search itself finished.

## Settings

All settings are in `Settings > Xref Inspector`.

| Setting | Key | Default | Meaning |
|---|---|---|---|
| Access Kinds Shown | `xref_inspector.accessKinds` | all | Access kinds listed by `Show References Here` and colored by `Highlight References Here`. |
| Sort Order | `xref_inspector.sortKey` | `address` | Row order of reports and exports: `address`, `function` (by name), `access` or `text`. |
| Include Data References | `xref_inspector.includeDataRefs` | on | Also list pointers to the target stored in data. |
| Maximum References | `xref_inspector.maxReferences` | 10000 | A search stops after this many reference sites (1 to 100000). |
| Resolve Addresses Through Data Flow | `xref_inspector.useDataFlow` | on | Classify references whose address is built at run time from the values Binary Ninja's data flow knows. |
| Flag Decomposition | `xref_inspector.flagDecomposition` | `auto` | `auto`, `always` or `never` decompose constants into OR-ed members. |
| Maximum Instructions per Enum Search | `xref_inspector.maxEnumInstructions` | 2000000 | `Find Enum Member Uses...` stops after reading this many instructions. |
| Enum Search Reads IL | `xref_inspector.enumScanIL` | on | Also read MLIL constants, masks, bit tests and HLIL switch cases. |
| Enum Search Reads Data Variables | `xref_inspector.enumScanData` | on | Also read data variables typed with the enumeration. |
| Enum Search Includes Composite Members | `xref_inspector.enumComposites` | on | Report constants equal to another member that contains the searched flags. |

Searches run as cancellable background tasks. The structure and enumeration lists, and
the function names typed in a filter dialog, are also looked up in a background task.

## Limitations

* The classification looks only at the referencing instruction. Data flow tells which
  address an expression holds, but uses are not followed further: a pointer loaded into
  a register is `ADDR_TAKEN` there, whatever is done with it later.
* A data variable larger than 16 MiB is not taken whole: only the byte at the cursor is
  inspected (select a range and use `Show References to Selection` instead).
* A search stops at `Maximum References` reference sites, and an enumeration search at
  `Maximum Instructions per Enum Search` instructions; the report and the export say so.
* A reference export holds at most 500000 rows and is then marked incomplete; an
  enumeration search lists at most 100000 uses and says so when it stops there.
* Pointers in data are listed but not highlighted (they are not code).
* More than 1000 structure types, enumerations or members are shown in Binary Ninja's
  filterable list; where that list is not available (for example headless), you type the
  name (or part of it) instead.
* A thread-local variable (`__declspec(thread)`) is reached through `_tls_index`, the
  thread's TLS slot and an offset, so no instruction holds its address and no reference
  to it is found.
* Unless Binary Ninja resolved the call target, a virtual call (`call [rax+0x18]`) gives
  no code reference to the called function; the vtable slot appears as a pointer in data,
  and `Show Type Field References...` on the vtable member can find the calls when the
  vtable type is applied.
* When two functions of different architectures start at the same address, a reference
  from one instruction address is classified once.

## Prior art

Classifying cross-references by how they use their target is long-established work, and
Xref Inspector gratefully follows the example of the tools that made it familiar:

* [IDA Pro](https://hex-rays.com/ida-pro) by Hex-Rays (proprietary) records a type for
  each cross-reference, such as read, write, offset (the address is taken), call and
  jump.
* [Ghidra](https://github.com/NationalSecurityAgency/ghidra) by the National Security
  Agency (Apache-2.0) gives each reference a `RefType`, such as `READ`, `WRITE`, `DATA`
  and the call and jump flow types.
* Binary Ninja's own Cross References panel, by Vector 35, lists the code and data
  references to an address, a type or a structure member. Xref Inspector is built
  entirely on the references and the IL that Binary Ninja provides.

Our sincere thanks go to the authors of these tools. Xref Inspector is a modest,
independent helper that covers a small part of the same ground inside Binary Ninja: it
reads the IL of each referencing instruction to name the kind of access, the field and
the width, can color and export what it finds, and lists the uses of enumeration
members. It is not meant to replace any of these tools.

No code from these projects is used; this implementation follows the public Binary
Ninja API documentation. Xref Inspector is not affiliated with or endorsed by Hex-Rays,
the National Security Agency or Vector 35.

## Development

The plugin code is split in three layers: `xref_inspector/core` is pure Python
(standard library only), `xref_inspector/bn_adapter.py` talks to the Binary Ninja API,
and `xref_inspector/plugin.py` registers the settings and commands.

The tests run without Binary Ninja, against the stand-in API in
`tests/fake_binaryninja`:

```
python -m pytest tests/
```

`tests/test_api_conformance.py` compares the stand-in API, and the plugin's calls,
with the Python sources of a local Binary Ninja installation (they are parsed, never
imported). It is skipped when no installation is found.

| Environment variable | Effect |
|---|---|
| `BN_API_PATH` | The directory that contains the `binaryninja` package to compare with (default: the usual installation folders). |

## License

Two parts of this repository rely on material that Vector 35 publishes, with thanks;
neither is part of the plugin itself:

* `.github/workflows/release.yml` is the release workflow of Vector 35's
  [sample_plugin](https://github.com/Vector35/sample_plugin) (MIT License), copied
  unmodified as its header invites. Its notice is in `.github/PROVENANCE.md`.
* The stand-in API in `tests/fake_binaryninja` was written for these tests and contains
  no code of Binary Ninja, but it repeats the names, signatures and enumeration values of
  the [Binary Ninja API](https://github.com/Vector35/binaryninja-api) (MIT License,
  Copyright (c) 2015-2026 Vector 35 Inc) so that the tests can run without Binary Ninja.
  Its notice is in `tests/fake_binaryninja/PROVENANCE.md`.

MIT, see [LICENSE](LICENSE).
