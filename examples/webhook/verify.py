"""Receiver side: check the sample webhook delivery's signature.  Run: uv run python examples/webhook/verify.py

A real receiver reads the two headers from the request, keeps the secret in its own environment and
calls `verify_signature` without `now`, so deliveries older than five minutes are refused as replays.
This sample was signed at a fixed past time, so it is checked at that time.
"""

from __future__ import annotations

from pathlib import Path

from triage.webhook import SIGNATURE_HEADER, TIMESTAMP_HEADER, verify_signature

HERE = Path(__file__).resolve().parent
DEMO_SECRET = "demo-secret-do-not-use"  # noqa: S105 - the published demo secret of this sample only


def read_headers(path: Path) -> dict[str, str]:
    """Header name -> value from an `.http` request file (the lines after the request line)."""
    headers = {}
    for line in path.read_text(encoding="utf-8").splitlines()[1:]:
        if not line:
            break
        name, _, value = line.partition(": ")
        headers[name] = value
    return headers


def main() -> None:
    """Verify the committed delivery, then show that one changed byte breaks the signature."""
    headers = read_headers(HERE / "request.http")
    body = (HERE / "body.json").read_bytes()
    timestamp, signature = headers[TIMESTAMP_HEADER], headers[SIGNATURE_HEADER]
    sent_at = int(timestamp)
    valid = verify_signature(body, DEMO_SECRET, timestamp, signature, now=sent_at)
    tampered = verify_signature(body.replace(b'"SEV1"', b'"SEV4"'), DEMO_SECRET, timestamp, signature, now=sent_at)
    replayed = verify_signature(body, DEMO_SECRET, timestamp, signature)  # checked now: far outside 5 minutes
    print(f"signature valid: {valid}; tampered body accepted: {tampered}; replay accepted: {replayed}")


if __name__ == "__main__":
    main()
