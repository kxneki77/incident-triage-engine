"""Write the committed example outputs in `examples/`: offline reports and a signed webhook sample.

    uv run python -m eval.examples

- `examples/<scenario>.offline.json`: the offline report for each sample, byte for byte what
  `triage --logs samples/<scenario>.log --offline --out ...` writes. `tests/test_examples.py` fails
  if the engine's output drifts from them, which is the determinism proof.
- `examples/webhook/`: one signed delivery (headers in `request.http`, exact body bytes in
  `body.json`) signed with a published demo secret, and `verify.py`, the receiver-side check.

The Gemini-mode example is not written here, because it needs a key and is not byte-reproducible:
    uv run triage --logs samples/db-pool-exhaustion.log --out examples/db-pool-exhaustion.gemini.json
"""

from __future__ import annotations

from pathlib import Path

from samples.generate import SCENARIOS
from triage import __version__
from triage.config import REPO_ROOT
from triage.engine import triage
from triage.schema import IncidentReport
from triage.webhook import SIGNATURE_HEADER, TIMESTAMP_HEADER, sign

EXAMPLES_DIR = REPO_ROOT / "examples"
WEBHOOK_DIR = EXAMPLES_DIR / "webhook"
# Published on purpose so anyone can check the sample signature. Never use it for a real receiver.
DEMO_SECRET = "demo-secret-do-not-use"  # noqa: S105
WEBHOOK_SCENARIO = "tls-cert-expired"
WEBHOOK_TIMESTAMP = 1796437200  # 2026-12-05T02:20:00Z, the end of the sample incident


def offline_report(name: str) -> IncidentReport:
    """The offline report for one committed sample log."""
    log_text = (REPO_ROOT / "samples" / f"{name}.log").read_text(encoding="utf-8")
    return triage(log_text, REPO_ROOT / "runbooks")


def offline_example(name: str) -> str:
    """The exact text of `examples/<name>.offline.json` (the CLI's `--out` format)."""
    return offline_report(name).model_dump_json(indent=2) + "\n"


def webhook_body() -> bytes:
    """The exact bytes `webhook.deliver` POSTs for the sample report: compact JSON, no newline."""
    return offline_report(WEBHOOK_SCENARIO).model_dump_json().encode("utf-8")


def webhook_request(body: bytes) -> str:
    """The sample request's headers, as `webhook.deliver` sends them, in `.http` file form."""
    return (
        "POST /hooks/incident HTTP/1.1\n"
        "Host: receiver.example.com\n"
        "Content-Type: application/json\n"
        f"User-Agent: incident-triage-engine/{__version__}\n"
        f"{TIMESTAMP_HEADER}: {WEBHOOK_TIMESTAMP}\n"
        f"{SIGNATURE_HEADER}: {sign(body, DEMO_SECRET, WEBHOOK_TIMESTAMP)}\n"
        "\n"
        "< ./body.json\n"
    )


def write_examples(directory: Path = EXAMPLES_DIR) -> list[Path]:
    """Rewrite the offline reports and the webhook sample; return the files written."""
    written = []
    for scenario in SCENARIOS:
        path = directory / f"{scenario.name}.offline.json"
        path.write_text(offline_example(scenario.name), encoding="utf-8")
        written.append(path)
    webhook = directory / "webhook"
    webhook.mkdir(parents=True, exist_ok=True)
    body = webhook_body()
    (webhook / "body.json").write_bytes(body)
    (webhook / "request.http").write_text(webhook_request(body), encoding="utf-8")
    return [*written, webhook / "body.json", webhook / "request.http"]


if __name__ == "__main__":
    for path in write_examples():
        print(f"wrote {path.relative_to(REPO_ROOT)}")
