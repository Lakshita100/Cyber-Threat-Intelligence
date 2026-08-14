from pathlib import Path

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[3]


@pytest.fixture
def sample_paste_html() -> str:
    path = _REPO_ROOT / "tests" / "fixtures" / "sample_paste.html"
    return path.read_text(encoding="utf-8")


@pytest.fixture
def sample_paste_path() -> Path:
    return _REPO_ROOT / "tests" / "fixtures" / "sample_paste.html"