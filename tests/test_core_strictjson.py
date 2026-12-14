"""The bounded JSON reader shared by the export and highlight-record readers."""

from __future__ import annotations

import json
import random

import pytest

from xref_inspector.core.errors import LimitExceeded, ParseError
from xref_inspector.core.strictjson import MAX_INTEGER_DIGITS, decode_text, load_json

LIMITS = {"max_bytes": 1 << 20, "max_depth": 4, "max_tokens": 64}


def test_known_answers_rfc8259_examples():
    # RFC 8259 section 13, trimmed to fit the limits
    text = '{"Image": {"Width": 800, "Height": 600, "Title": "View from 15th Floor", "Animated": false, "IDs": [116, 943, 234, 38793]}}'
    assert load_json(text, **LIMITS) == {
        "Image": {"Width": 800, "Height": 600, "Title": "View from 15th Floor", "Animated": False, "IDs": [116, 943, 234, 38793]}
    }
    assert load_json('"\\u00e9\\ud83d\\ude00"', **LIMITS) == "\u00e9\U0001F600"
    assert load_json("[]", **LIMITS) == [] and load_json("null", **LIMITS) is None


def test_decode_text():
    assert decode_text(b"\xef\xbb\xbfabc", 10) == "abc"
    assert decode_text("\ufeffabc", 10) == "abc"
    assert decode_text(bytearray(b"x"), 10) == "x"
    assert decode_text(memoryview(b"y"), 10) == "y"
    with pytest.raises(LimitExceeded):
        decode_text(b"x" * 11, 10)
    with pytest.raises(LimitExceeded):
        decode_text("x" * 11, 10)
    with pytest.raises(ParseError):
        decode_text(b"\xed\xa0\x80", 10)  # an encoded surrogate is not UTF-8
    with pytest.raises(ParseError):
        decode_text(b"\x80", 10)
    with pytest.raises(TypeError):
        decode_text(5, 10)


@pytest.mark.parametrize(
    "text, error",
    [
        ('{"a": 1, "a": 2}', ParseError),
        ('{"a": NaN}', ParseError),
        ('{"a": -Infinity}', ParseError),
        ('{"a": 1.5}', ParseError),
        ('{"a": 1e3}', ParseError),
        ('{"a": ' + "9" * (MAX_INTEGER_DIGITS + 1) + "}", LimitExceeded),
        ('{"a": -' + "9" * (MAX_INTEGER_DIGITS + 1) + "}", LimitExceeded),
        ("[[[[[1]]]]]", LimitExceeded),
        ("[" + "1," * 64 + "1]", LimitExceeded),
        ("{'a': 1}", ParseError),
        ("[1,]", ParseError),
        ("\\", ParseError),
        ('"unterminated', ParseError),
        ("", ParseError),
    ],
)
def test_rejections(text, error):
    with pytest.raises(error):
        load_json(text, **LIMITS)


def test_limits_are_inclusive_and_ignore_strings():
    assert load_json("[[[[1]]]]", **LIMITS) == [[[[1]]]]
    assert load_json('["[[[[[[[[,,,,,,{{{{"]', **LIMITS) == ["[[[[[[[[,,,,,,{{{{"]
    assert load_json('["\\"[[[[[[[["]', **LIMITS) == ['"[[[[[[[[']
    assert load_json('["\\\\", "[[[["]', **LIMITS) == ["\\", "[[[["]
    assert load_json("[" + "1," * 61 + "1]", **LIMITS) == [1] * 62
    assert load_json("9" * MAX_INTEGER_DIGITS, **LIMITS) == int("9" * MAX_INTEGER_DIGITS)


def test_deep_nesting_is_refused_before_decoding():
    with pytest.raises(LimitExceeded):
        load_json("[" * 100_000 + "]" * 100_000, max_bytes=1 << 20, max_depth=8, max_tokens=1 << 20)


def test_fuzz_random_json_text():
    rng = random.Random(42)
    pieces = ['{', '}', '[', ']', '"', '\\', ',', ':', '1', '-', '0', 'e', '.', 'true', 'null', 'NaN', ' ', 'a', '\\u00', 'Infinity']
    decoded = 0
    for _ in range(4000):
        text = "".join(rng.choice(pieces) for _ in range(rng.randrange(0, 25)))
        try:
            value = load_json(text, **LIMITS)
        except ParseError:
            continue
        decoded += 1
        assert value == json.loads(text)
    assert decoded > 20


def _random_value(rng: random.Random, depth: int):
    choice = rng.randrange(7)
    if depth >= 3 or choice < 3:
        return rng.choice(
            [None, True, False, 0, -7, 10**20, "", "plain", 'quote"and\\slash', "[{,:}]", "\u00e9\U0001F600", "\x00\n"]
        )
    if choice < 5:
        return [_random_value(rng, depth + 1) for _ in range(rng.randrange(0, 4))]
    return {f"k{index}": _random_value(rng, depth + 1) for index in range(rng.randrange(0, 4))}


def test_fuzz_valid_documents_round_trip():
    rng = random.Random(42)
    for _ in range(3000):
        value = _random_value(rng, 0)
        text = json.dumps(value, ensure_ascii=rng.random() < 0.5)
        assert load_json(text, max_bytes=1 << 20, max_depth=8, max_tokens=10_000) == value
        assert load_json(text.encode("utf-8"), max_bytes=1 << 20, max_depth=8, max_tokens=10_000) == value


def test_fuzz_random_bytes():
    rng = random.Random(42)
    for _ in range(2000):
        data = bytes(rng.getrandbits(8) for _ in range(rng.randrange(0, 40)))
        try:
            load_json(data, **LIMITS)
        except ParseError:
            pass


def test_check_line_lengths_bounds():
    from xref_inspector.core.strictjson import check_line_lengths

    window = 8
    check_line_lengths("", window)
    check_line_lengths("a" * 7 + "\r\n" + "b" * 7 + "\n" + "c" * 7, window)  # shorter lines pass
    check_line_lengths("a" * 4 + "\r" + "b" * 7, window)  # CR alone ends a line
    for offset in range(window):
        with pytest.raises(LimitExceeded):  # 2 * window - 1 characters always fail
            check_line_lengths("x" * offset + "\n" + "y" * (2 * window - 1) + "\n", window)
    for bad in (0, -1, True, 1.5):
        with pytest.raises(ValueError):
            check_line_lengths("abc", bad)  # type: ignore[arg-type]
