from __future__ import annotations

import tomllib
from pathlib import Path

import pentr_verify


def test_package_version_matches_pyproject():
    pyproject = Path(__file__).resolve().parent.parent / "pyproject.toml"
    declared = tomllib.loads(pyproject.read_text())["project"]["version"]
    assert pentr_verify.__version__ == declared
