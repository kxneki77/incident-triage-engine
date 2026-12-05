"""Runtime settings, read once from the environment (and an optional local `.env`).

Secrets (the Gemini key, the webhook secret) only ever come from the environment or a
hosting secret store. Nothing here is taken from a request.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

MAX_LOG_BYTES = 5 * 1024 * 1024
MAX_LOG_LINES = 50_000
MAX_LINE_CHARS = 8192  # a longer line is cut and marked (`ingest.cap_line_length`)
MAX_SIGNAL_CLUSTERS = 20
# 24 of the 26 usable steps in runbooks/ today. A lower cap would cut prompt tokens, but it changes
# what Gemini may choose from, so it stays until a live evaluation can check the change.
MAX_CANDIDATE_STEPS = 24
DEFAULT_MODEL = "gemini-3.8-flash"  # stable, free tier; gemini-2.5-flash was shut down on 1 Dec 2026
DEFAULT_GEMINI_TIMEOUT_S = 90.0  # one Gemini call took 20-84 s under load on 5 Dec 2026
DEFAULT_RATE_LIMIT_PER_MINUTE = 30
REPO_ROOT = Path(__file__).resolve().parents[2]


def _read_dotenv(path: Path) -> dict[str, str]:
    """Parse simple KEY=VALUE lines from a `.env` file without logging any value."""
    if not path.is_file():
        return {}
    values: dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        values[key.strip()] = value.strip().strip('"').strip("'")
    return values


@dataclass(frozen=True)
class Settings:
    """Operator-controlled configuration for the engine, API and webhook."""

    gemini_api_key: str | None
    gemini_model: str
    runbook_dir: Path
    samples_dir: Path
    webhook_url: str | None
    webhook_secret: str | None
    rate_limit_per_minute: int
    gemini_timeout_s: float = DEFAULT_GEMINI_TIMEOUT_S

    @property
    def llm_enabled(self) -> bool:
        """True when a Gemini key is configured; otherwise the offline engine runs."""
        return bool(self.gemini_api_key)


def load_settings(env_file: Path | None = None) -> Settings:
    """Build settings from the process environment, falling back to a local `.env` file."""
    file_values = _read_dotenv(env_file if env_file is not None else REPO_ROOT / ".env")

    def get(name: str) -> str | None:
        value = os.environ.get(name) or file_values.get(name)
        return value or None

    return Settings(
        gemini_api_key=get("GEMINI_API_KEY"),
        gemini_model=get("GEMINI_MODEL") or DEFAULT_MODEL,
        runbook_dir=Path(get("RUNBOOK_DIR") or REPO_ROOT / "runbooks"),
        samples_dir=Path(get("SAMPLES_DIR") or REPO_ROOT / "samples"),
        webhook_url=get("WEBHOOK_URL"),
        webhook_secret=get("WEBHOOK_SECRET"),
        rate_limit_per_minute=int(get("RATE_LIMIT_PER_MINUTE") or DEFAULT_RATE_LIMIT_PER_MINUTE),
        gemini_timeout_s=float(get("GEMINI_TIMEOUT_S") or DEFAULT_GEMINI_TIMEOUT_S),
    )
