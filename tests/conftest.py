"""Test configuration: the fake ``binaryninja`` package must win over any real one."""

from __future__ import annotations

import os
import sys

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(TESTS_DIR)
FAKE_DIR = os.path.join(TESTS_DIR, "fake_binaryninja")

# Order matters: this runs before any test module imports the plugin.
for _path in (REPO_ROOT, FAKE_DIR):
    while _path in sys.path:
        sys.path.remove(_path)
    sys.path.insert(0, _path)
for _name in [
    name
    for name in sys.modules
    if name in ("binaryninja", "binaryninjaui") or name.startswith(("binaryninja.", "binaryninjaui."))
]:
    del sys.modules[_name]

import binaryninja  # noqa: E402  (the fake, by construction)
import pytest  # noqa: E402

assert getattr(binaryninja, "FAKE", False), "the real binaryninja module was imported"

TARGET = 0x404000


@pytest.fixture(autouse=True)
def _fresh_fake_api():
    """Every test starts with an empty fake API state."""
    binaryninja.reset()
    yield
    binaryninja.reset()


@pytest.fixture
def bn():
    return binaryninja


@pytest.fixture
def view():
    """An x86-64 view with a .text-like and a .data-like region (no functions yet)."""
    return binaryninja.FakeBinaryView(
        bytes(0x6000),
        start=0x400000,
        address_size=8,
        segments=[
            binaryninja.FakeSegment(0x400000, 0x1000),
            binaryninja.FakeSegment(0x401000, 0x2000, executable=True),
            binaryninja.FakeSegment(0x404000, 0x2000, writable=True),
        ],
    )
