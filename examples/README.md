# Examples

Real outputs of the engine on the committed sample logs in `../samples/`.

| File | What it is |
|---|---|
| `<scenario>.offline.json` | The offline report, byte for byte what `uv run triage --logs samples/<scenario>.log --offline --out <file>` writes. `tests/test_examples.py` fails if today's output differs, which proves offline mode is deterministic. Regenerate with `uv run python -m eval.examples`. |
| `db-pool-exhaustion.gemini.json` | **Gemini mode** (`gemini-3.8-flash`), saved from the live evaluation run (`uv run python -m eval.run_eval --reports <dir>`). Not byte-reproducible: Gemini's picks can vary. Recorded at commit `ebc10c0`. Compare it with `db-pool-exhaustion.offline.json`: both take the orders-api HikariPool error as the root and cite the `db-connection-pool` runbook; offline reaches it by rule (the earlier gateway 504 has no stack trace, so it is read as a symptom), Gemini by judging the clusters. Recorded at commit ebc10c0, before `incident.title` became the readable log line (`engine.incident_title`), so its title is the older masked template. |
| `webhook/request.http`, `webhook/body.json` | One signed webhook delivery: the headers, and the exact body bytes that were signed (compact JSON, no trailing newline). |
| `webhook/verify.py` | The receiver-side check with `triage.webhook.verify_signature`. Run `uv run python examples/webhook/verify.py`. |

The webhook sample is signed with the published demo secret `demo-secret-do-not-use`. Never use it for a real receiver: set your own `WEBHOOK_SECRET`.
