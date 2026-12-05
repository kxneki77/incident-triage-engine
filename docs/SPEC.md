# Incident Triage Engine: build spec v1.3 (as built)

This is the design record. The [README](../README.md) is the current truth: the requirement map (challenge phrase → code → test), the evaluation table, the API and the known limits. Where this file and the README differ, the README wins.

## Version history
- **v1.3 (5 Dec 2026, as built).** Rewritten to match the code. Changes from v1.2: determinism is claimed for offline mode only (Gemini 3.6 and later ignore `temperature`); steps keep runbook order (a "non-destructive first" sort put verify steps before the action they verify); 4 scenarios plus one no-runbook case, 5 runbooks; Gemini thinks at level LOW with a configurable timeout (`GEMINI_TIMEOUT_S`) and retries only an invalid reply.
- **v1.2 (5 Dec 2026).** Added per-request `enum` schemas, the free-text command guard, log line numbers in evidence, runbook injection scanning, committed example reports. Cut parameter hints, two scenarios, three runbooks and `docs/ARCHITECTURE.md` (folded into the README).

## Problem and persona
**Challenge 1, AI Incident Triage Engine** (PromptWars, Hack2skill × Google). An on-call SRE is paged at 3 a.m. with thousands of log lines from several services and a folder of team runbooks. They need to know what broke, why and what to run, with proof: in seconds offline, while Gemini adds 20 to 90 s. A downstream tool (PagerDuty, Slack) receives the same report as JSON through a signed webhook.

## The three focus points

| Focus point | How the code guarantees it | Proof |
|---|---|---|
| **Grounding and citation** | Gemini may only return cluster and step IDs, held to `enum` lists of exactly the IDs it was shown. `grounding.ground` checks every ID again and copies each step's action and command word for word from the parsed runbook, with a citation (file, section, line range, the file's SHA-256). Commands the AI writes in free text (backtick spans, known ops tools in any case, `--flags` no cited command contains) are removed and listed under `grounding.rejected`. | `tests/test_engine.py`, `tests/test_grounding.py`, `tests/test_llm.py`; eval column *Citations verbatim* |
| **Deterministic output** | A strict Pydantic report published as `schema/incident_report.v1.json`. `report_id` hashes the inputs and timestamps come from the logs. **Offline mode is byte-identical across runs.** Gemini mode is not (3.6 and later ignore `temperature`), but it stays safe because it can only pick IDs and code writes the rest. Any AI failure falls back to the offline decision, so a valid report always comes back. | `tests/test_engine.py::test_offline_output_is_byte_identical_across_runs`, `tests/test_examples.py` |
| **Noise filtering** | Template mining masks IDs, IPs and numbers so spam collapses into counted clusters; stack traces stay attached to their event; errors, stack traces and change events are kept. | `tests/test_noise.py::test_stress_log_keeps_exactly_the_planted_clusters` (10,000 lines) |

## Pipeline (`engine.triage`)
1. **Ingest and redact:** size limits (5 MB, 50,000 lines), secrets redacted, plain text, JSON lines or a mix parsed with line numbers (logfmt, syslog, klog and level-token lines read by a fallback parser; unread lines that mention failures make the report `escalate`, not an all-clear; with no ERROR/FATAL signal, WARN lines that name a failure are the signal); log lines that read like instructions to an AI are flagged.
2. **Filter noise:** signal clusters with count, first and last seen, services, a sample and any stack trace; at most 20 go on. An optional time window filters records first.
3. **Correlate:** clusters are linked by shared trace IDs, a mention of another cluster's service, or the same service within 300 s. The primary chain is the highest-scoring component (×1.5 if it holds the operator's affected service). Unlinked errors are set aside as red herrings.
4. **Retrieve (RAG):** runbooks are parsed into steps with IDs (`<file>#<section>-<n>`), line ranges and the file's SHA-256. In-house BM25 (k1 1.5, b 0.75, front-matter symptoms boosted) ranks them; each candidate carries its score and matched terms. A runbook step containing an injected instruction is quarantined and never offered to the AI.
5. **Reason:** Gemini (`gemini-3.8-flash`, thinking level LOW) gets a versioned system prompt (`src/triage/prompts/triage_v1.md`) and the redacted clusters, candidate steps and operator context, each fenced as untrusted data. It returns a `TriageDecision`: root cluster ID, summary, reasoning trail, step IDs with a reason each, confidence. An invalid reply is retried once; a `503 UNAVAILABLE` is retried once after a 2 s backoff if the retry still fits in the `GEMINI_TIMEOUT_S` budget; a timeout, a `429` or any other API error falls back at once. With no key, or on any failure, `offline.offline_decision` decides: the root is `offline.offline_root` (the earliest cluster in the chain; when the earliest has no stack trace and is not a change event, the first one with a stack trace, or else the first cluster of a chain service the earliest one names (`-> orders-api`)) and the best runbook's steps, in runbook order, are the fix.
6. **Ground:** check IDs, copy text verbatim, cite, strip invented commands.
7. **Context rules:** severity by stated rules (no signal SEV4; non-prod SEV3; prod with FATAL, 3 or more services or 50 or more errors SEV1; otherwise SEV2), approval gates on destructive steps in prod, and an `escalate` status with an owner hint when no runbook matches. The tool never invents a fix. Steps keep runbook order.
8. **Deliver:** the same JSON through the API (`api.create_app`), the CLI (`cli.main`) and an HMAC-SHA256-signed webhook whose URL comes only from the environment.

## User context
Optional: environment, affected service, change note and time window. They change severity, approval gates, which chain is primary and the analysed window. A change note that names a chain service is quoted in the offline trail and adds 0.1 confidence when the logs record a change event; Gemini also reads the note.

## Report v1 (top-level fields)
`schema_version`, `report_id`, `inputs`, `mode`, `fallback_reason`, `incident`, `root_cause`, `timeline`, `signal_clusters`, `remediation_checklist` (each with `citation` and `retrieval`), `noise_stats`, `grounding`, `security`, `escalation`, `llm_usage`. Full schema: `schema/incident_report.v1.json`.

## Security, efficiency, testing
- Security controls, each with its code and test, are in `SECURITY.md`. The tool never executes commands.
- Five runtime dependencies (fastapi, uvicorn, pydantic, google-genai, python-multipart); no LangChain, vector database or ML framework. One pass over the logs; the runbook index and BM25 model are cached. Per-step costs are in the README.
- pytest with a 90% coverage floor, adversarial tests (injection in logs and runbooks, invented IDs and commands, malformed AI JSON, oversized input), and `eval/run_eval.py` scoring root cause, runbook, citations, schema, noise and latency in both modes. CI runs ruff, `mypy --strict`, bandit, pip-audit, pytest and the offline eval.

## Sample data
The organisers supplied none, so it is synthetic: 4 scenarios (database pool exhaustion where the earliest error is a symptom, a memory leak ending in OOMKilled, an expired TLS certificate, a bad deploy) plus a disk-full log that no runbook covers, built by `samples/generate.py` from a fixed seed. 5 runbooks, one of them a decoy that carries an injected instruction.

## Built after v1.3
- Accessible web page served at `/` (`web/`): semantic HTML, keyboard-only flow, `aria-live` results, severity shown by text not colour alone, WCAG AA contrast. External script and stylesheet only, to fit the CSP.
- `Dockerfile` (uv, Python 3.12, user id 1000, port 7860), built and smoke-tested by CI.
- Hosted demo on Google Cloud Run (https://incident-triage-976608680917.us-central1.run.app) with no key, so it runs the offline engine; a public demo must not carry a key.

## Deliberately not doing
- No embeddings or vector database: BM25 is deterministic, explainable and free at this scale.
- No command execution: a human runs each step.
- No parameter hints: untrusted log text placed next to a command is an injection path.
- No accounts or login.
