"""The highlight record: validation, set operations, JSON round trips and fuzzing."""

from __future__ import annotations

import json
import random

import binaryninja as bn
import pytest

from xref_inspector.core import ledger as ledger_module
from xref_inspector.core.errors import LimitExceeded, NewerVersionError, ParseError
from xref_inspector.core.ledger import (
    COLOR_BY_KIND,
    HIGHLIGHT_COLORS,
    LEDGER_FORMAT,
    HighlightEntry,
    HighlightLedger,
)
from xref_inspector.core.models import ACCESS_KINDS, MAX_ADDRESS

RED, GREEN, BLUE = "RedHighlightColor", "GreenHighlightColor", "BlueHighlightColor"


def test_colors_are_real_standard_colors():
    real = set(bn.HighlightStandardColor.__members__)
    assert HIGHLIGHT_COLORS == real - {"NoHighlightColor"}
    assert set(COLOR_BY_KIND) == set(ACCESS_KINDS)
    assert len(set(COLOR_BY_KIND.values())) == len(ACCESS_KINDS)
    assert set(COLOR_BY_KIND.values()) <= HIGHLIGHT_COLORS
    assert {kind.value: color for kind, color in COLOR_BY_KIND.items()} == {
        "WRITE": "RedHighlightColor",
        "READ": "GreenHighlightColor",
        "CALL": "BlueHighlightColor",
        "ADDR_TAKEN": "YellowHighlightColor",
        "UNKNOWN": "MagentaHighlightColor",
    }


@pytest.mark.parametrize(
    "fields, error",
    [
        ((True, 1, RED), TypeError),
        ((1, "1", RED), TypeError),
        ((-1, 1, RED), ValueError),
        ((1, MAX_ADDRESS + 1, RED), ValueError),
        ((1, 1, None), TypeError),
        ((1, 1, "NoHighlightColor"), ValueError),
        ((1, 1, "red"), ValueError),
    ],
)
def test_entry_validation(fields, error):
    with pytest.raises(error):
        HighlightEntry(*fields)


def test_ledger_construction_sorts_and_deduplicates():
    entries = [HighlightEntry(0x20, 0x24, RED), HighlightEntry(0x10, 0x14, GREEN), HighlightEntry(0x20, 0x24, BLUE)]
    ledger = HighlightLedger.of(entries)
    assert ledger.entries == (HighlightEntry(0x10, 0x14, GREEN), HighlightEntry(0x20, 0x24, BLUE))
    assert len(ledger) == 2
    assert ledger.get(0x20, 0x24) == HighlightEntry(0x20, 0x24, BLUE)
    assert ledger.get(0x20, 0x28) is None
    assert ledger.lookup() == {(0x10, 0x14): ledger.entries[0], (0x20, 0x24): ledger.entries[1]}
    assert len(HighlightLedger()) == 0


def test_ledger_direct_construction_is_validated():
    with pytest.raises(TypeError):
        HighlightLedger([HighlightEntry(1, 1, RED)])  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        HighlightLedger(("entry",))  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        HighlightLedger((HighlightEntry(2, 2, RED), HighlightEntry(1, 1, RED)))
    with pytest.raises(ValueError):
        HighlightLedger((HighlightEntry(1, 1, RED), HighlightEntry(1, 1, BLUE)))
    with pytest.raises(TypeError):
        HighlightLedger.of(["entry"])  # type: ignore[list-item]


def test_merged_and_without():
    base = HighlightLedger.of([HighlightEntry(1, 1, RED), HighlightEntry(1, 2, GREEN)])
    merged = base.merged([HighlightEntry(1, 2, BLUE), HighlightEntry(0, 5, RED)])
    assert merged.entries == (HighlightEntry(0, 5, RED), HighlightEntry(1, 1, RED), HighlightEntry(1, 2, BLUE))
    assert base.entries == (HighlightEntry(1, 1, RED), HighlightEntry(1, 2, GREEN))  # immutable
    assert merged.without([(1, 1), (9, 9)]).entries == (HighlightEntry(0, 5, RED), HighlightEntry(1, 2, BLUE))
    assert merged.without([]) == merged



def test_architecture_is_not_part_of_the_site_key():
    # Two functions of different platforms starting at the same address share a site: the
    # later entry wins and a record listing both is rejected. The module docs say so.
    arm, thumb = HighlightEntry(0x1000, 0x1000, RED, "armv7"), HighlightEntry(0x1000, 0x1000, BLUE, "thumb2")
    assert arm.site == thumb.site == (0x1000, 0x1000)
    assert HighlightLedger.of([arm, thumb]).entries == (thumb,)
    document = {"format": LEDGER_FORMAT, "version": 2, "entries": [["0x1000", "0x1000", RED, "armv7"], ["0x1000", "0x1000", BLUE, "thumb2"]]}
    with pytest.raises(ParseError):
        HighlightLedger.from_json(json.dumps(document))
    doc = " ".join((ledger_module.__doc__ or "").split())
    assert "the architecture is not part of that key" in doc
    assert "functions of different platforms that start at the same address apart" not in doc


def test_ledger_size_limit(monkeypatch):
    monkeypatch.setattr(ledger_module, "MAX_LEDGER_ENTRIES", 2)
    two = HighlightLedger.of([HighlightEntry(1, 1, RED), HighlightEntry(1, 2, RED)])
    with pytest.raises(LimitExceeded):
        two.merged([HighlightEntry(1, 3, RED)])
    assert len(two.merged([HighlightEntry(1, 2, BLUE)])) == 2
    with pytest.raises(LimitExceeded):
        HighlightLedger.from_json(HighlightLedger.of([HighlightEntry(1, n, RED) for n in range(2)]).to_json().replace("]]}", '],["0x1","0x9","RedHighlightColor"]]}'))


def test_to_json_golden():
    ledger = HighlightLedger.of([HighlightEntry(0x401000, 0x401010, RED), HighlightEntry(0x401000, 0x401004, GREEN)])
    assert ledger.to_json() == (
        '{"format":"xref-inspector-highlights","version":2,"entries":'
        '[["0x401000","0x401004","GreenHighlightColor",""],["0x401000","0x401010","RedHighlightColor",""]]}'
    )
    assert HighlightLedger().to_json() == '{"format":"xref-inspector-highlights","version":2,"entries":[]}'


def test_json_round_trip():
    ledger = HighlightLedger.of(
        [HighlightEntry(0, 0, RED), HighlightEntry(MAX_ADDRESS, MAX_ADDRESS, BLUE), HighlightEntry(5, 6, "BlackHighlightColor")]
    )
    assert HighlightLedger.from_json(ledger.to_json()) == ledger
    assert HighlightLedger.from_json(ledger.to_json().encode()) == ledger
    assert HighlightLedger.from_json(ledger.to_json().replace('"0x5"', '"0X5"')) == ledger


def _document(**changes):
    document = {"format": LEDGER_FORMAT, "version": 1, "entries": [["0x10", "0x14", RED]]}
    document.update(changes)
    return document


@pytest.mark.parametrize(
    "document",
    [
        [],
        {"format": LEDGER_FORMAT, "version": 1},
        _document(extra=True),
        _document(format="xref-inspector"),
        _document(version=2),
        _document(version=True),
        _document(entries={}),
        _document(entries=[["0x10", "0x14"]]),
        _document(entries=[["0x10", "0x14", RED, "x"]]),
        _document(entries=[{"func": "0x10"}]),
        _document(entries=[["16", "0x14", RED]]),
        _document(entries=[["0x", "0x14", RED]]),
        _document(entries=[["0x10", "0x1" + "0" * 17, RED]]),
        _document(entries=[["0x10", "0xg", RED]]),
        _document(entries=[["0x10", 20, RED]]),
        _document(entries=[["0x10", "0x14", "Red"]]),
        _document(entries=[["0x10", "0x14", "NoHighlightColor"]]),
        _document(entries=[["0x10", "0x14", None]]),
        _document(entries=[["0x10", "0x14", RED], ["0x10", "0x14", BLUE]]),
    ],
)
def test_from_json_rejects_malformed_records(document):
    with pytest.raises(ParseError):
        HighlightLedger.from_json(json.dumps(document))


def test_newer_records_raise_newer_version_error():
    # A record of a later format is not damaged: callers keep it instead of replacing it.
    for document in (
        {"format": LEDGER_FORMAT, "version": 3, "entries": []},
        {"format": LEDGER_FORMAT, "version": 7, "entries": [["0x10", "0x14", RED, "", "new field"]]},
    ):
        with pytest.raises(NewerVersionError) as caught:
            HighlightLedger.from_json(json.dumps(document))
        assert isinstance(caught.value, ParseError)
    for version in (0, -1, True, "3", None):  # not a newer version: an ordinary defect
        with pytest.raises(ParseError) as plain:
            HighlightLedger.from_json(json.dumps(_document(version=version)))
        assert not isinstance(plain.value, NewerVersionError)
    with pytest.raises(ParseError) as other:
        HighlightLedger.from_json(json.dumps({"format": "something-else", "version": 3, "entries": []}))
    assert not isinstance(other.value, NewerVersionError)


@pytest.mark.parametrize("text", ["", "{", "null", '{"format": "xref-inspector-highlights", "version": 1.0, "entries": []}', "[" * 10 + "]" * 10])
def test_from_json_rejects_invalid_text(text):
    with pytest.raises(ParseError):
        HighlightLedger.from_json(text)


def test_fuzz_round_trip():
    rng = random.Random(42)
    colors = sorted(HIGHLIGHT_COLORS)
    for _ in range(2000):
        entries = [
            HighlightEntry(rng.getrandbits(rng.choice([8, 32, 64])), rng.getrandbits(rng.choice([8, 32, 64])), rng.choice(colors))
            for _ in range(rng.randrange(0, 15))
        ]
        ledger = HighlightLedger.of(entries)
        assert HighlightLedger.from_json(ledger.to_json()) == ledger


def test_fuzz_reader_only_raises_parse_errors():
    rng = random.Random(42)
    seed = HighlightLedger.of([HighlightEntry(0x401000, 0x401000 + n, RED) for n in range(4)]).to_json().encode()
    accepted = 0
    for _ in range(3000):
        raw = bytearray(seed)
        for _ in range(rng.randrange(1, 5)):
            position = rng.randrange(len(raw) + 1)
            action = rng.randrange(3)
            if action == 0 and position < len(raw):
                raw[position] = rng.getrandbits(8)
            elif action == 1:
                raw[position:position] = rng.choice([b"[", b"]", b",", b'"', b"0x", b"{}", b"\xff", b"1e9"])
            else:
                del raw[position : position + rng.randrange(1, 6)]
        try:
            ledger = HighlightLedger.from_json(bytes(raw))
        except ParseError:
            continue
        accepted += 1
        assert HighlightLedger.from_json(ledger.to_json()) == ledger
    assert accepted > 0


def test_full_ledger_round_trips_at_the_entry_limit():
    # Regression: the JSON token cap once assumed four tokens per entry, so any
    # record over 66,668 entries that the plugin itself wrote failed to load.
    limit = ledger_module.MAX_LEDGER_ENTRIES
    color = max(sorted(HIGHLIGHT_COLORS), key=len)
    arch = "a" * ledger_module.MAX_ARCH_NAME
    top = MAX_ADDRESS - limit
    full = HighlightLedger.of(HighlightEntry(MAX_ADDRESS, top + i, color, arch) for i in range(limit))
    text = full.to_json()
    assert len(text.encode("utf-8")) <= ledger_module._MAX_BYTES
    assert HighlightLedger.from_json(text) == full


def test_full_v1_ledger_loads_at_the_entry_limit():
    limit = ledger_module.MAX_LEDGER_ENTRIES
    document = {
        "format": LEDGER_FORMAT,
        "version": 1,
        "entries": [["0x1000", hex(0x2000 + i), "RedHighlightColor"] for i in range(limit)],
    }
    loaded = HighlightLedger.from_json(json.dumps(document, separators=(",", ":")))
    assert len(loaded) == limit
