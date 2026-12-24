"""plugin.json and the repository files must satisfy the Binary Ninja extension repository rules."""

from __future__ import annotations

import json
import os
import re

import pytest

from xref_inspector import __version__

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

REQUIRED = {
    "pluginmetadataversion": int,
    "name": str,
    "type": list,
    "api": list,
    "description": str,
    "longdescription": str,
    "license": dict,
    "platforms": list,
    "installinstructions": dict,
    "dependencies": dict,
    "version": str,
    "author": str,
    "minimumbinaryninjaversion": int,
}
VERSION_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")
ALLOWED_TYPES = {"core", "ui", "architecture", "binaryview", "helper", "sync"}
FORBIDDEN_NAME_WORDS = ("binary ninja", "binja", "plugin", "extension")
PLATFORMS = ["Darwin", "Linux", "Windows"]

MIT_LICENSE = """MIT License

Copyright (c) 2026 Kazuma Matsumoto

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
"""


@pytest.fixture(scope="module")
def manifest() -> dict:
    with open(os.path.join(ROOT, "plugin.json"), encoding="utf-8") as handle:
        return json.load(handle)


def _read(name: str) -> str:
    with open(os.path.join(ROOT, name), encoding="utf-8", newline="") as handle:
        return handle.read()


def test_required_keys_and_types(manifest):
    for key, kind in REQUIRED.items():
        assert key in manifest, f"missing key {key}"
        value = manifest[key]
        assert isinstance(value, kind) and not isinstance(value, bool), f"{key} has type {type(value).__name__}"
    assert set(manifest) == set(REQUIRED), "unexpected keys in plugin.json"


def test_metadata_version(manifest):
    assert manifest["pluginmetadataversion"] == 2


def test_version(manifest):
    version = manifest["version"]
    assert VERSION_RE.fullmatch(version)
    assert version == "1.1.5" == __version__


def test_types(manifest):
    types = manifest["type"]
    assert types and set(types) <= ALLOWED_TYPES
    assert len(types) == len(set(types))
    assert types == ["helper"]


def test_api(manifest):
    assert manifest["api"] == ["python3"]


INSTALL_INSTRUCTION = "Install via the Extension Manager (Plugins > Manage Extensions)."


def test_platforms_and_install_instructions(manifest):
    assert manifest["platforms"] == PLATFORMS
    instructions = manifest["installinstructions"]
    assert sorted(instructions) == PLATFORMS
    assert all(isinstance(text, str) and text.strip() for text in instructions.values())
    assert all(text == INSTALL_INSTRUCTION for text in instructions.values())


def test_name(manifest):
    name = manifest["name"]
    assert 1 <= len(name) <= 64 and name.strip() == name
    lowered = name.lower()
    for word in FORBIDDEN_NAME_WORDS:
        assert word not in lowered, f"name must not contain {word!r}"
    assert name == "Xref Inspector"


def test_descriptions(manifest):
    description = manifest["description"]
    assert 0 < len(description) <= 50 and "\n" not in description
    assert description == "Cross-references classified by access type"


def test_long_description(manifest):
    # 100+ characters: the Extension Manager shows it instead of README.md, whose relative links would not resolve there.
    from xref_inspector import plugin

    long = manifest["longdescription"]
    assert 100 <= len(long) < 4000
    assert "\n## Features\n" in long and "\n## Usage\n" in long
    assert "`Plugins > Xref Inspector`" in long and "`Settings > Xref Inspector`" in long
    for name, _, _, _, _ in plugin.COMMANDS:
        assert name in long, name
    assert not re.search(r"\]\((?!https://)", long), "links in the long description must be absolute"
    assert long.isascii() and "\r" not in long and long == long.strip()


def test_license(manifest):
    license_info = manifest["license"]
    assert set(license_info) == {"name", "text"}
    assert license_info["name"] == "MIT"
    on_disk = _read("LICENSE")
    assert on_disk == MIT_LICENSE
    assert license_info["text"] == MIT_LICENSE


def test_author_and_minimum_version(manifest):
    assert manifest["author"] == "Kazuma Matsumoto"
    minimum = manifest["minimumbinaryninjaversion"]
    assert isinstance(minimum, int) and not isinstance(minimum, bool)
    assert minimum == 10601


def test_dependencies_are_empty(manifest):
    assert manifest["dependencies"] == {}
    assert not os.path.exists(os.path.join(ROOT, "requirements.txt"))


def test_manifest_file_encoding():
    raw = _read("plugin.json")
    assert not raw.startswith("\ufeff") and raw.endswith("\n") and "\r" not in raw
    json.loads(raw)


def test_repository_layout():
    for name in ("plugin.json", "LICENSE", "README.md", "__init__.py", ".gitignore", "pyproject.toml"):
        assert os.path.isfile(os.path.join(ROOT, name)), name
    for name in ("__init__.py", "plugin.py", "bn_adapter.py", "core/__init__.py"):
        assert os.path.isfile(os.path.join(ROOT, "xref_inspector", name)), name
    for name in ("models.py", "classifier.py", "enum_xref.py", "filters.py"):
        assert os.path.isfile(os.path.join(ROOT, "xref_inspector", "core", name)), name
    assert os.path.isfile(os.path.join(ROOT, "tests", "fake_binaryninja", "binaryninja", "__init__.py"))


def test_readme_images_use_absolute_urls():
    readme = _read("README.md")
    for target in re.findall(r"!\[[^\]]*\]\(([^)]+)\)", readme):
        assert target.startswith("https://"), target


def test_gitignore_entries():
    entries = set(_read(".gitignore").split())
    assert {"__pycache__/", "*.pyc", ".pytest_cache/", "*.bndb", "dist/", "*.egg-info/", ".coverage"} <= entries


def test_pytest_configuration():
    text = _read("pyproject.toml")
    assert "[tool.pytest.ini_options]" in text
    assert 'testpaths = ["tests"]' in text
    assert 'addopts = "--import-mode=importlib -q"' in text


def test_gitattributes():
    # Without it, Windows CI checks LICENSE out with CRLF and the license test fails.
    assert _read(".gitattributes") == "* text=auto eol=lf\n"


def test_coverage_threshold():
    text = _read("pyproject.toml")
    assert "fail_under = 90" in text
    assert 'include = ["xref_inspector/core/*"]' in text
    assert "branch = true" in text


def test_ci_matrix():
    text = _read(os.path.join(".github", "workflows", "ci.yml"))
    for runner in ("ubuntu-latest", "windows-latest"):
        assert runner in text, runner
    for version in ("3.10", "3.11", "3.12", "3.13"):
        assert f'"{version}"' in text, version
    assert "fail-fast: false" in text
    assert "python -m coverage report" in text
    assert "macos" not in text.lower()


def test_release_workflow():
    assert "Vector35/plugin_actions@v1" in _read(os.path.join(".github", "workflows", "release.yml"))


# ----------------------------------------------------------------------- README


def _section(readme: str, heading: str) -> str:
    """The text of the ``## heading`` section (up to the next ``## `` heading)."""
    start = readme.index(f"\n## {heading}\n")
    end = readme.find("\n## ", start + 1)
    return readme[start : end if end != -1 else len(readme)]


def test_readme_names_every_command_with_its_menu_path():
    from xref_inspector import plugin

    readme = _read("README.md")
    assert "**Plugins > Xref Inspector**" in readme
    for name, _, _, _, _ in plugin.COMMANDS:
        assert f"`Plugins > Xref Inspector > {name}`" in readme, name


def test_readme_sections():
    readme = _read("README.md")
    for heading in ("Installation", "Commands", "Settings", "Limitations", "Prior art", "Development", "License"):
        assert f"\n## {heading}\n" in readme, heading
    assert "Plugins > Manage Extensions" in _section(readme, "Installation")


def test_readme_credits_prior_art():
    prior_art = _section(_read("README.md"), "Prior art")
    flat = " ".join(prior_art.split())
    for name in ("IDA Pro", "Hex-Rays", "Ghidra", "National Security Agency", "Apache-2.0", "Cross References", "Vector 35"):
        assert name in flat, name
    assert "No code from these projects is used; this implementation follows the public Binary Ninja API documentation." in flat
    assert "not affiliated with or endorsed by Hex-Rays, the National Security Agency or Vector 35" in flat
    assert "thanks" in flat.lower()
    # No priority or superiority claims, and nothing said against another tool.
    banned = r"\b(first|only|best|better|faster|superior|unlike|outperform\w*|unique|novel|lacks?|missing)\b"
    assert not re.search(banned, prior_art.lower())


def test_readme_license_section():
    readme = _read("README.md")
    assert readme.endswith("\nMIT, see [LICENSE](LICENSE).\n")
    assert "Kazuma Matsumoto" not in readme  # no byline; the copyright is in LICENSE
    license_section = " ".join(_section(readme, "License").split())
    for text in (".github/workflows/release.yml", "sample_plugin", "tests/fake_binaryninja", "binaryninja-api", "MIT License"):
        assert text in license_section, text
    for name in (".github/PROVENANCE.md", "tests/fake_binaryninja/PROVENANCE.md"):
        assert name in license_section, name


@pytest.mark.parametrize(
    "name, notice",
    [
        (os.path.join(".github", "PROVENANCE.md"), "Copyright (c) <year> <copyright holders>"),
        (os.path.join("tests", "fake_binaryninja", "PROVENANCE.md"), "Copyright (c) 2015-2026 Vector 35 Inc"),
    ],
)
def test_third_party_notices(name, notice):
    text = _read(name)
    assert notice in text
    assert "Permission is hereby granted, free of charge" in text
    assert "not affiliated with or endorsed by Vector 35" in text


def test_no_ai_attribution_in_shipped_text():
    """Docs, metadata and code carry no AI attribution (the copyright notice is in LICENSE)."""
    banned = ("co-authored-by", "generated with cl" + "aude", "anthro" + "pic", "chat" + "gpt", "open" + "ai")
    names = ["README.md", "plugin.json", "__init__.py", os.path.join(".github", "PROVENANCE.md"), os.path.join("tests", "fake_binaryninja", "PROVENANCE.md")]
    for directory, subdirectories, files in os.walk(os.path.join(ROOT, "xref_inspector")):
        subdirectories[:] = [name for name in subdirectories if name != "__pycache__"]
        names += [os.path.relpath(os.path.join(directory, name), ROOT) for name in files if name.endswith(".py")]
    for name in names:
        text = _read(name).lower()
        assert not [word for word in banned if word in text], name
