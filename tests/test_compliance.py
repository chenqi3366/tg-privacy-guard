"""Repo hygiene: zero third-party dependencies, zero personal data, zero real identifiers.

These tests are part of the product, not decoration. A privacy library that
ships an operator's own account number in a docstring is not a privacy library.
"""
from __future__ import annotations

import ast
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src" / "tg_privacy_guard"
SCAN_TARGETS: tuple[Path, ...] = (
    *(SRC.glob("*.py")),
    ROOT / "README.md",
    ROOT / "CHANGELOG.md",
    ROOT / "pyproject.toml",
    ROOT / ".github" / "workflows" / "ci.yml",
)

#: Synthetic six-digit codes allowed to appear as examples. Anything else that
#: looks like a ticker is treated as a leak.
ALLOWED_CODES = frozenset({"600001", "000001", "510300", "159915", "588000", "123456"})

#: Assembled from parts on purpose: a rule that forbids machine-specific paths
#: must not itself contain one, or the checker becomes the leak.
_ACCOUNT = "18" + "214"
FORBIDDEN_SUBSTRINGS = (
    "C:" + "\\Users\\",
    "D:" + "\\" + "Work" + "Buddy",
    "/home/" + _ACCOUNT,
    "/Users/" + _ACCOUNT,
    "\\Desktop",
    "\u534e\u6cf0\u8bc1\u5238",  # broker name, escaped so this file cannot match itself
    "\u4e1c\u65b9\u8d22\u5bcc",
    "\u56fd\u6cf0\u541b\u5b89",
    "\u62db\u5546\u8bc1\u5238",
)

FORBIDDEN_PATTERNS = (
    re.compile(r"\b1[3-9]\d{9}\b"),  # mainland mobile number
    # E-mail address; the domain must end in letters so a URI-credential demo
    # like ``scheme://user:secret@10.0.0.5`` is not mistaken for one.
    re.compile(r"[\w.+-]+@(?:[\w-]+\.)+[A-Za-z]{2,}\b"),
    re.compile(r"\b\d{17}[\dXx]\b"),  # mainland ID card
)


def test_every_module_imports_only_the_standard_library() -> None:
    stdlib = set(sys.stdlib_module_names) | {"__future__", "tg_privacy_guard"}
    offenders: list[tuple[str, str]] = []
    for path in sorted(SRC.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root = alias.name.split(".")[0]
                    if root not in stdlib:
                        offenders.append((path.name, alias.name))
            elif isinstance(node, ast.ImportFrom):
                if node.level == 0 and node.module:
                    root = node.module.split(".")[0]
                    if root not in stdlib:
                        offenders.append((path.name, node.module))
    assert not offenders, f"third-party imports found: {offenders}"


def test_no_non_stdlib_named_modules_are_referenced_in_docstrings() -> None:
    # Catches copy-pasted snippets that quietly assume ``requests`` or ``rich``.
    banned = ("import requests", "import rich", "import numpy", "import pandas", "import httpx")
    for path in SCAN_TARGETS:
        body = path.read_text(encoding="utf-8")
        for needle in banned:
            assert needle not in body, f"{path.name} references {needle}"


def test_pyproject_declares_no_runtime_dependencies() -> None:
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert "dependencies = [\n" not in text
    assert '[project.optional-dependencies]' in text


def test_no_machine_specific_paths_or_real_broker_names() -> None:
    hits: list[tuple[str, str]] = []
    for path in SCAN_TARGETS:
        body = path.read_text(encoding="utf-8")
        for needle in FORBIDDEN_SUBSTRINGS:
            if needle in body:
                hits.append((path.name, needle))
    assert not hits, f"personal data leaked into the repo: {hits}"


def test_no_phone_email_or_id_card_shapes() -> None:
    hits: list[tuple[str, str]] = []
    for path in SCAN_TARGETS:
        body = path.read_text(encoding="utf-8")
        for pattern in FORBIDDEN_PATTERNS:
            for match in pattern.finditer(body):
                hits.append((path.name, match.group(0)))
    assert not hits, f"personal identifiers leaked into the repo: {hits}"


def test_six_digit_codes_are_all_synthetic() -> None:
    hits: list[tuple[str, str]] = []
    for path in SCAN_TARGETS:
        for match in re.finditer(r"(?<![0-9])[0-9]{6}(?![0-9])", path.read_text(encoding="utf-8")):
            code = match.group(0)
            if code not in ALLOWED_CODES:
                hits.append((path.name, code))
    assert not hits, f"unexpected six-digit identifiers: {hits}"


def test_version_is_two_zero_zero() -> None:
    sys.path.insert(0, str(ROOT / "src"))
    import tg_privacy_guard

    assert tg_privacy_guard.__version__ == "0.2.0"
    assert 'version = "0.2.0"' in (ROOT / "pyproject.toml").read_text(encoding="utf-8")


def test_readme_documents_the_stdlib_contract_and_strict_tier() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    for needle in ("stdlib", "zero", "strict", "redact", "V15", "verdict", "immunity"):
        assert needle.lower() in readme.lower(), f"README is missing {needle!r}"


def test_changelog_records_the_release() -> None:
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "0.2.0" in changelog
    assert "0.1.0" in changelog
