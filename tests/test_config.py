"""Settings come from the environment first, then a local `.env`; secrets are never required."""

from __future__ import annotations

from pathlib import Path

import pytest

from triage.config import DEFAULT_GEMINI_TIMEOUT_S, DEFAULT_MODEL, REPO_ROOT, load_settings
from triage.config import _read_dotenv as read_dotenv  # bound before conftest swaps it out for each test


def test_dotenv_parses_simple_lines(tmp_path: Path) -> None:
    env = tmp_path / ".env"
    env.write_text("# comment\n\nGEMINI_MODEL = 'gemini-x'\nWEBHOOK_SECRET=\"s3\"\nnot a pair\n", encoding="utf-8")
    assert read_dotenv(env) == {"GEMINI_MODEL": "gemini-x", "WEBHOOK_SECRET": "s3"}
    assert read_dotenv(tmp_path / "absent.env") == {}


def test_defaults_need_no_secrets(tmp_path: Path) -> None:
    settings = load_settings(tmp_path / "absent.env")
    assert settings.gemini_model == DEFAULT_MODEL and settings.gemini_api_key is None
    assert settings.runbook_dir == REPO_ROOT / "runbooks" and settings.rate_limit_per_minute == 30
    assert settings.webhook_url is None and settings.webhook_secret is None
    assert settings.gemini_timeout_s == DEFAULT_GEMINI_TIMEOUT_S


def test_environment_wins_over_dotenv(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr("triage.config._read_dotenv", read_dotenv)
    env = tmp_path / ".env"
    env.write_text("GEMINI_API_KEY=from-file\nGEMINI_MODEL=file-model\nRATE_LIMIT_PER_MINUTE=5\n", encoding="utf-8")
    monkeypatch.setenv("GEMINI_MODEL", "env-model")
    settings = load_settings(env)
    assert (
        settings.gemini_api_key == "from-file"
        and settings.gemini_model == "env-model"
        and settings.rate_limit_per_minute == 5
    )


def test_gemini_timeout_comes_from_the_environment(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("GEMINI_TIMEOUT_S", "45.5")
    assert load_settings(tmp_path / "absent.env").gemini_timeout_s == 45.5
