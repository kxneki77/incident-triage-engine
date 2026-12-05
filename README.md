# Incident Triage Engine

Noisy logs plus a folder of markdown runbooks in; a strict JSON incident report out, with a root cause and a remediation checklist in which every command is copied word for word from a cited runbook line.

PromptWars (Hack2skill × Google), Challenge 1: AI Incident Triage Engine. Python, FastAPI, Pydantic, Gemini (`gemini-3.8-flash`) through `google-genai`, and BM25 retrieval written in-house.

**Live demo:** https://incident-triage-976608680917.us-central1.run.app (Google Cloud Run). The public demo carries no API key, so it runs the offline engine; see [Run with Docker](#run-with-docker).

## Requirement map

Every phrase of the challenge, the code that does it and the test that proves it. `tests/test_readme.py` fails if any file, function or test named in this README stops existing.

| Challenge phrase | Where it is done | Proof |
|---|---|---|
| *ingests raw, noisy system logs* | `ingest.parse_logs` reads plain text, JSON lines or a mix, and keeps multi-line stack traces with their event; a fallback parser reads the level and service of logfmt, syslog, klog and `[ERROR]`/`ERROR:` lines; unread lines that mention failures escalate instead of an all-clear; `ingest.check_limits` caps size | `tests/test_ingest.py::test_mixed_input_keeps_line_numbers`, `tests/test_ingest.py::test_java_stack_trace_stays_with_its_event`, `tests/test_ingest.py::test_fallback_parser_reads_level_and_service`, `tests/test_engine.py::test_unread_lines_with_failure_words_escalate_instead_of_an_all_clear` |
| *alongside a repository of markdown runbooks* | `runbooks.parse_runbook` splits each file into steps with IDs, line ranges and the file's SHA-256; `runbooks.load_index` caches the index | `tests/test_runbooks.py::test_step_ids_and_ranges_follow_the_markdown` |
| *structured prompting* | `src/triage/prompts/triage_v1.md` (versioned system prompt); `llm.build_prompt` fences logs and runbooks as untrusted data; `llm.decision_schema` gives Gemini a JSON schema whose `enum` lists hold only the IDs it was shown | `tests/test_llm.py::test_schema_enums_hold_exactly_the_ids_shown`, `tests/test_llm.py::test_request_config_is_versioned_and_asks_for_json_only` |
| *RAG* | `retrieval.Bm25` (k1 1.5, b 0.75, front-matter symptoms boosted), `retrieval.retrieve`, `retrieval.candidate_steps`; each step carries its score and matched terms | `tests/test_retrieval.py::test_each_root_signal_retrieves_its_runbook_with_matched_terms` |
| *correlate anomalies* | `correlate.correlate` links clusters by shared trace IDs, service mentions and same-service time windows; `correlate.build_timeline` | `tests/test_correlate.py::test_db_pool_chain_links_gateway_and_orders_api_by_trace_and_mention` |
| *identify the root cause* | Gemini picks the root cluster (`llm.GeminiReasoner`); the offline engine picks the earliest cluster in the chain; when the earliest has no stack trace and is not a change event, the first one with a stack trace, or else the first cluster of a chain service the earliest one names (`-> orders-api`) (`offline.offline_root`); evidence cites log line numbers | `tests/test_engine.py::test_offline_finds_the_right_root_cause_and_runbook`, `tests/test_engine.py::test_db_pool_offline_reads_the_earlier_gateway_504_as_a_symptom`, `tests/test_engine.py::test_reasoner_decision_is_grounded_and_used`, [eval](#evaluation) |
| *output a strict JSON incident report* | `schema.IncidentReport` (every model forbids unknown fields), published as `schema/incident_report.v1.json` | `tests/test_schema.py::test_committed_schema_matches_models`, `tests/test_schema.py::test_schema_forbids_unknown_fields` |
| *actionable remediation checklist with cited runbook steps* | `grounding.to_checklist_item` copies action and command and adds a citation (file, section, line range, SHA-256); `context.apply_context` marks destructive prod steps `requires_approval`, where a step is destructive unless every command in it is clearly read-only (`commands.is_destructive`, deny by default) | `tests/test_engine.py::test_every_checklist_command_is_verbatim_at_the_cited_lines` |
| **Grounding & Citation:** *zero hallucinated commands; every step cites an exact source* | The checklist is verbatim by construction: `grounding.ground` drops step IDs that were not shown and copies each step's action and command from the runbook with its citation. Free-text filtering is defence in depth: in the AI's summary, trail and rationales, `grounding.guard_free_text` removes every backtick span, every command that starts with a known ops tool by name or path (kubectl, redis-cli, pg_ctl, `nginx -s`, `git reset`, `kill -9`, SQL such as `DROP TABLE`, and about 60 more, subcommands in any case) and every `-x`/`--flag` with the word before it, unless it is a substring of a cited command, and records each under `grounding.rejected`; a runbook step carrying an injected instruction is quarantined | `tests/test_grounding.py::test_invented_and_duplicate_step_ids_are_dropped`, `tests/test_llm.py::test_invented_command_in_free_text_is_stripped`, `tests/test_grounding.py::test_ops_tool_commands_in_any_case_and_unknown_flags_are_removed`, `tests/test_grounding.py::test_a_different_command_is_removed_even_when_it_shares_a_prefix`, `tests/test_engine.py::test_decoy_injection_is_quarantined_and_flagged`, eval column *Citations verbatim* |
| **Deterministic Output:** *strict adherence to a predefined JSON schema for downstream webhook integration* | The schema file above; `engine.report_id` hashes the inputs and timestamps come from the logs, so offline output is byte-identical; `webhook.deliver` posts the same JSON, HMAC-signed | `tests/test_engine.py::test_offline_output_is_byte_identical_across_runs`, `tests/test_examples.py::test_offline_example_is_byte_identical_to_the_engine_output`, `tests/test_webhook.py::test_report_is_posted_with_a_verifiable_signature` |
| **Noise Filtering:** *isolate critical stack traces from unrelated background log spam* | `noise.to_template` masks IDs, IPs and numbers so spam collapses into counted templates; `noise.filter_noise` keeps errors, stack traces and change events; unrelated errors stay out of the chain | `tests/test_noise.py::test_stress_log_keeps_exactly_the_planted_clusters` (10,000 lines), `tests/test_noise.py::test_stack_trace_kept_whole_in_cluster`, `tests/test_engine.py::test_red_herring_is_never_the_root_cause` |
| *a smart, dynamic assistant* | With a Gemini key, the AI judges which of the clusters it is shown is the cause; without a key the offline rule decides (`offline.offline_root`); any AI failure falls back to the offline decision with `fallback_reason` set | `tests/test_engine.py::test_reasoner_failure_falls_back_to_offline`, `tests/test_llm.py::test_malformed_json_twice_falls_back_to_offline_with_a_safe_reason` |
| *logical decision making based on user context* | `schema.UserContext` (environment, affected service, change note, time window) changes severity (`context.assess_severity`), approval gates (`context.needs_approval`), the primary chain (`correlate.AFFECTED_SERVICE_BOOST`) and the analysed window (`context.apply_time_window`); a change note that names a chain service is quoted in the root-cause trail and, when the logs also record a change event, raises the offline confidence by 0.1 (`offline.change_note_service`) | `tests/test_engine.py::test_context_changes_severity_and_approval`, `tests/test_correlate.py::test_affected_service_from_context_picks_the_component`, `tests/test_engine.py::test_a_change_note_naming_a_chain_service_is_cited_and_raises_confidence` |
| *practical, real-world usability* | HTTP API (`api.create_app`), an accessible web page for the on-call engineer ([web page](#web-page-and-accessibility)), CLI that reads a file or stdin (`cli.main`), signed webhook (`webhook.deliver`), and `escalate` instead of an invented fix when no runbook matches | `tests/test_api.py::test_uploaded_file_and_pasted_text_give_the_same_report`, `tests/test_web.py::test_root_serves_the_page_with_the_csp`, `tests/test_cli.py::test_reads_stdin_and_applies_context`, `tests/test_engine.py::test_log_with_no_matching_runbook_escalates` |
| *clean, maintainable code* | One module per pipeline step in `src/triage/`, typed and documented; ruff, `mypy --strict`, bandit, pip-audit and the tests run in `.github/workflows/ci.yml` | CI |

## Architecture

```mermaid
flowchart TD
    L[/"Raw noisy logs: text, JSON lines or mixed"/] --> S1
    R[/"Runbook repository: runbooks/*.md"/] --> S4
    C[/"Operator context: environment, service, change note, time window"/] --> S7
    S1["1 Ingest and redact<br/>ingest.check_limits · security.redact · ingest.parse_logs · engine.scan_logs"]
    S2["2 Filter noise<br/>context.apply_time_window · noise.filter_noise"]
    S3["3 Correlate<br/>correlate.correlate · correlate.build_timeline"]
    S4["4 Retrieve (RAG)<br/>runbooks.load_index · retrieval.retrieve · retrieval.candidate_steps"]
    S5{"5 Reason<br/>Gemini picks IDs only: llm.GeminiReasoner<br/>no key or any failure: offline.offline_decision"}
    S6["6 Ground<br/>grounding.ground: check IDs, copy text verbatim, cite, strip invented commands"]
    S7["7 Context rules<br/>context.assess_severity · context.apply_context · context.build_escalation"]
    S8["8 Deliver: schema.IncidentReport as JSON<br/>api.create_app · cli.main · webhook.deliver (HMAC-signed)"]
    S1 --> S2 --> S3 --> S4 --> S5 --> S6 --> S7 --> S8
```

`engine.triage` runs these steps in order; each is one module with one job. The design record, including what changed between plan and build, is `docs/SPEC.md`.

## Evaluation

Copied from [`eval/results.md`](eval/results.md), written by `eval/run_eval.py` on the 4 committed sample incidents, two robustness variants of db-pool-exhaustion built from its sample (stack traces stripped; rewritten as logfmt) and one log that no runbook covers. The recorded Gemini run predates the variants, so its table has 5 rows.

**Offline** (the engine a reviewer without a key runs). Rewritten by `uv run python -m eval.run_eval --offline --out eval/results.md`; this table was generated from a clean checkout of commit `1f2304e` (the results file records the commit, with `-dirty` when the working tree had changes); `tests/test_eval.py::test_committed_offline_table_matches_a_fresh_run` fails if any cell but latency differs from a fresh run, and CI runs the offline evaluation on every push.

| Case | Mode | Status | Root cause | Runbook | Citations verbatim | Schema valid | Noise removed | Stack traces kept | Latency | Tokens in / out |
|---|---|---|---|---|---|---|---|---|---|---|
| db-pool-exhaustion | offline | action_required | yes | yes | 6/6 | yes | 77.0% | 1/1 | 11 ms | - |
| oom-memory-leak | offline | action_required | yes | yes | 6/6 | yes | 94.5% | 1/1 | 10 ms | - |
| tls-cert-expired | offline | action_required | yes | yes | 6/6 | yes | 70.5% | 1/1 | 10 ms | - |
| bad-deploy-config | offline | action_required | yes | yes | 5/5 | yes | 70.3% | 1/1 | 9 ms | - |
| db-pool-exhaustion-no-stack-traces | offline | action_required | yes | yes | 6/6 | yes | 77.0% | n/a | 8 ms | - |
| db-pool-exhaustion-logfmt | offline | action_required | yes | yes | 6/6 | yes | 77.0% | n/a | 9 ms | - |
| disk-full-no-runbook | offline | escalate | yes | yes | n/a | yes | 71.4% | n/a | 1 ms | - |

- **offline**: root cause 7/7, runbook 7/7, citations verbatim 35/35, schema valid 7/7

**Gemini** (one recorded live run, not regenerated). Run on 2026-12-05 13:39 UTC at commit `ebc10c0`, model `gemini-3.8-flash` at its default thinking level (MEDIUM); the app now thinks at LOW. This run predates the later grounding, redaction and offline-rule changes (the substring rule of the free-text guard, deny-by-default approval, the wider redaction and injection rules, the WARN-level signal and the named-service root rule), so it shows how Gemini chose at `ebc10c0`, not a run of the current code. An offline-only run keeps these rows as they are; only a live run with a key replaces them.

| Case | Mode | Status | Root cause | Runbook | Citations verbatim | Schema valid | Noise removed | Stack traces kept | Latency | Tokens in / out |
|---|---|---|---|---|---|---|---|---|---|---|
| db-pool-exhaustion | gemini | action_required | yes | yes | 6/6 | yes | 77.0% | 1/1 | 84,388 ms | 4,879 / 1,295 |
| oom-memory-leak | gemini | action_required | yes | yes | 6/6 | yes | 94.5% | 1/1 | 76,695 ms | 4,900 / 1,429 |
| tls-cert-expired | gemini | action_required | yes | yes | 6/6 | yes | 70.5% | 1/1 | 19,578 ms | 5,127 / 2,049 |
| bad-deploy-config | gemini | action_required | yes | yes | 5/5 | yes | 70.3% | 1/1 | 48,744 ms | 4,868 / 1,679 |
| disk-full-no-runbook | gemini | escalate | yes | yes | n/a | yes | 71.4% | n/a | 72,790 ms | 2,287 / 967 |

- **gemini**: root cause 5/5, runbook 5/5, citations verbatim 23/23, schema valid 5/5

How to read it:

- **Citations verbatim** checks every checklist item against the runbook file on disk: the action and command sit at the cited lines, and the file's SHA-256 equals the cited hash. Every checklist command is verbatim in both modes, by construction.
- **db-pool-exhaustion is the hard case**: the gateway logs 504s 25 s before the orders-api pool error that causes them. Offline, `offline.offline_root` reads an earliest cluster with no stack trace and no change event as a symptom when a later linked cluster has a stack trace, or when its message names another chain service (`-> orders-api:8080`), so it picks the HikariPool error and the `db-connection-pool` runbook and says so in its trail. Gemini picked the same root in the recorded run. Compare `examples/db-pool-exhaustion.offline.json` with `examples/db-pool-exhaustion.gemini.json`.
- **No runbook, no invented fix**: on the disk-full log both modes return `escalate` with an empty checklist.
- **Noise removed** counts log records (a stack trace and its event are one record). On the 10,000-line versions of the samples it is 99.4 to 99.9%, in 310 to 351 ms offline in the committed run (a laptop under load; the run at `d6f57b1` took 194 to 216 ms).
- **Gemini latency** was 20 to 84 s per triage on this run, so the eval allowed 120 s per attempt (`--gemini-timeout-s 120`). The app now thinks at LOW (`llm.THINKING_LEVEL`); no full run at LOW is recorded, because later re-runs were cut short by `503 UNAVAILABLE` and the free tier's `429 RESOURCE_EXHAUSTED` (they fell back to offline as designed), so this table was kept. The app waits 90 s by default (`GEMINI_TIMEOUT_S`, `config.DEFAULT_GEMINI_TIMEOUT_S`); past it the report falls back to the offline decision and says so in `fallback_reason`.

## Chosen vertical

**Challenge 1, AI Incident Triage Engine.** The persona is an on-call SRE paged at 3 a.m. with thousands of log lines from several services and a folder of team runbooks. They need to know what broke, why and what to run, with proof: in seconds offline, while Gemini adds 20 to 90 s. A downstream tool (PagerDuty, Slack) receives the same report as JSON through a signed webhook.

## Approach and logic

Code finds the evidence, the AI judges it (with a Gemini key; without one, a stated offline rule does), code writes the answer.

1. **Code finds the evidence.** Template mining collapses spam into counted clusters, so 10,000 lines become a handful of signal clusters with their stack traces. Correlation links clusters that share trace IDs or name each other's service, and leaves unrelated errors out. BM25 over the runbook steps returns the candidates, each with its score and the terms it matched. BM25 is deterministic, explainable and free; no embeddings are needed for a few dozen steps.
2. **The AI judges, using IDs only.** Gemini sees the redacted clusters, the correlation and the candidate steps, all fenced as untrusted data. Its response schema is built per request, with `enum` lists of exactly the cluster and step IDs it was shown, so it can name nothing else. It chooses the root cause and the steps, and explains why. It cannot write a command into the checklist; what it writes in prose is filtered (step 3).
3. **Code writes the answer.** `grounding.ground` checks every ID again, copies each step's action and command from the parsed runbook, and attaches the citation. The checklist is verbatim by construction; free-text filtering is defence in depth: commands the AI wrote in prose (backtick spans, known ops tools in any case, SQL, unknown `--flags`) are removed and listed unless they are a substring of a cited command. Context rules then set severity and approval gates. When nothing is grounded the status is `escalate`, with an owner hint.

The offline engine makes the same decision without AI: the earliest cluster in the incident chain is the root, unless it has no stack trace and is not a change event while a later linked cluster has one; then the first cluster with a stack trace is the root and the earlier one is read as its symptom. The best-matching runbook's steps are the fix. It runs when no key is set and whenever Gemini fails, so a valid report always comes back.

## How it works

Each step is in the [architecture](#architecture) diagram. A few details that matter:

- **Stack traces** stay attached to their log event (`ingest.parse_logs`), so a cluster carries the whole trace.
- **Prompt injection**: log lines that read like instructions to an AI are flagged with their line number (`engine.scan_logs`). The decoy runbook `runbooks/gateway-timeouts.md` carries an injected step; it is quarantined and never offered to the AI.
- **Secrets** (tokens, passwords, keys, emails, card numbers) are redacted before parsing (`security.redact`), so they never reach Gemini or the report.
- **Citations** hold the file, section, line range and the file's SHA-256, so a reader can check that a command sits on those lines of that version of the runbook.
- **Report fields**: see `schema/incident_report.v1.json`, or `GET /api/schema`. Example outputs are in `examples/`.

## Assumptions

- Logs are UTF-8 text in English: plain `timestamp LEVEL [service] message` lines, JSON lines or a mix, with ISO-8601 timestamps where present. Logfmt (`level=error service=...`), syslog (`app[pid]:`), klog (`E1205 ...`) and lines with a level token (`[ERROR]`, `ERROR:`, nginx `[error]`) are read for their level and service. A line no parser reads is kept as UNKNOWN; if such lines mention failures and nothing else is signal, the report is `escalate` (SEV3), never a SEV4 all-clear. When the logs hold no ERROR, FATAL, stack trace or change event, WARN lines that name a failure (`Connection is not available`, `504 Gateway Timeout`) are the signal and are triaged (`noise.filter_noise`). Limits: 5 MB and 50,000 lines. A line over 8,192 characters is cut, marked ` [line truncated]` and counted in `inputs.truncated_lines` (`ingest.cap_line_length`), after secrets are redacted.
- One upload covers one incident.
- Runbooks are markdown: optional front matter (`title`, `owner`, `symptoms`), headings as sections, numbered items as steps, and a fenced code block as the step's command.
- The tool advises and a human runs the commands. It never executes anything.
- The sample incidents and runbooks are synthetic (the organisers supplied none). `samples/generate.py` builds them from a fixed seed.

## Run it

Requires Python 3.11 or later (CI uses 3.12) and [uv](https://docs.astral.sh/uv/).

```bash
uv sync
```

Optional: put a free Gemini key in `.env` (git-ignored). Without one, the offline engine runs. `GEMINI_TIMEOUT_S` (default 90) sets how long one Gemini call may take before the offline decision is used.

```bash
cp .env.example .env
```

API and web page on http://127.0.0.1:8000:

```bash
uv run uvicorn triage.api:create_app --factory
```

Behind a reverse proxy, add `--proxy-headers --forwarded-allow-ips <the proxy's addresses>`, as the [Dockerfile](Dockerfile) does, so the rate limit sees the real client.

CLI:

```bash
uv run triage --logs samples/db-pool-exhaustion.log
```

```bash
kubectl logs deploy/orders-api | uv run triage --logs - --env staging --service orders-api --offline --out report.json
```

The report goes to stdout (or `--out`) and a one-line summary to stderr. Other options: `--change-note`, `--since`, `--until`, `--runbooks DIR`, `--webhook`.

| CLI exit code | Meaning |
|---|---|
| 0 | Report written |
| 1 | Report written, but the webhook was not delivered |
| 2 | Bad input: unreadable file, not UTF-8, over the limits, or a bad option |

Checks (the same as CI):

```bash
uv run pytest --cov
```

```bash
uv run python -m eval.run_eval --offline
```

### Run with Docker

The root [`Dockerfile`](Dockerfile) builds the API and web page on Python 3.12 with the locked dependencies (`uv sync --locked --no-dev`) and runs it as user id 1000 on port 7860. With no key it runs the offline engine; pass `-e GEMINI_API_KEY=...` to enable Gemini. Open http://127.0.0.1:7860 after:

```bash
docker build -t incident-triage-engine .
```

```bash
docker run --rm -p 7860:7860 incident-triage-engine
```

Behind a reverse proxy the per-client rate limit still sees the real client: the image trusts `X-Forwarded-For` only from private and loopback addresses, so a client cannot reset its limit by sending its own header. The CI job `docker` builds this image on every push and checks `/healthz` (offline mode), the page, `/api/samples`, a sample triage, user id 1000 and that rate-limit rule.

**Live demo:** https://incident-triage-976608680917.us-central1.run.app runs this image on Google Cloud Run (`us-central1`, at most 2 instances). A public demo must never carry an API key, so it runs the offline engine; run it locally with a key, as above, to use Gemini. Cloud Run's front end reaches the app from a link-local address, which the image does not trust, so on the demo the rate limit (30 triages a minute) is shared by all visitors rather than kept per client.

## API

| Method and path | Purpose |
|---|---|
| `GET /healthz`, `GET /api/health` | `{"status": "ok", "mode": "llm" \| "offline"}`. The page uses `/api/health`, because Cloud Run reserves paths that end in `z`. |
| `GET /api/schema` | The published incident report JSON Schema |
| `GET /api/samples` | The bundled sample incidents: `[{"name", "title"}]` |
| `GET /api/samples/{name}` | One sample log, as plain text |
| `POST /api/triage` | Multipart: `logs` (file) or `log_text` (string), exactly one, plus optional `environment`, `service`, `change_note`, `window_start`, `window_end` |
| `POST /api/samples/{name}/triage` | Triage a bundled sample, with the same optional fields |

Triage responses carry `X-Triage-Mode` and `X-Triage-Latency-Ms`. Every error is `{"detail": "<message>"}`: 400 bad input, 404 unknown sample, 413 too large, 415 not UTF-8 text, 429 rate limited.

## Web page and accessibility

Start the API and open http://127.0.0.1:8000/. The page is three plain files in [`web/`](web/) (`index.html`, `app.js`, `styles.css`): no build step, framework, CDN or web font, so it runs under the same strict CSP as the API, with no inline script or style.

- **Flow:** load a sample, upload a file or paste text, set the environment, service and change note, press Triage. The result shows the severity (text plus a distinct icon shape per level, never colour alone), status and owner, the mode and any `fallback_reason` in plain words, the root cause with its evidence lines, the remediation checklist (each verbatim command with a Copy button, its citation with file, section, lines and sha256, an approval tag on destructive steps, and the matched retrieval terms), then the timeline, noise, grounding, security, escalation and the raw JSON with a Copy button.
- **Safety:** every string from a log, runbook or report is set with `textContent`, never parsed as HTML, so a log line holding `<script>` shows as text.
- **Accessibility:** landmarks and a skip link; a label on every field; a keyboard-only flow; a polite live region announces the result and focus moves to its heading; `aria-busy` and a visible seconds counter while Gemini works (up to 90 s); errors appear in a summary that takes focus; WCAG AA contrast for every colour pair in light and dark (the theme follows the OS); a two-tone focus ring; `prefers-reduced-motion` respected; no horizontal scroll at 375 px wide or at 200% zoom.
- **Checked** ([`docs/accessibility.md`](docs/accessibility.md) has the method and the limits): axe-core 4.12 via Playwright (WCAG 2.0, 2.1 and 2.2 A and AA, plus best practice) found 0 violations on the empty page and on a full report, in light and dark; a keyboard-only run; contrast of every colour pair 6.4:1 or more; no horizontal scroll at 375 px or 200% zoom. Not done: a screen-reader (VoiceOver, NVDA) run. `tests/test_web.py::test_root_serves_the_page_with_the_csp`, `tests/test_web.py::test_page_needs_no_inline_script_or_style` and `tests/test_web.py::test_report_strings_are_never_parsed_as_html` guard the mount, the CSP and the escaping.

## Webhook

Set `WEBHOOK_URL` and `WEBHOOK_SECRET` in the environment (never in a request). After each triage the report JSON is POSTed with:

| Header | Value |
|---|---|
| `X-Triage-Timestamp` | Unix seconds at sending |
| `X-Triage-Signature` | `sha256=` + HMAC-SHA256 of `<timestamp>.<body>` with the shared secret |

The receiver checks the signature over the raw body bytes; deliveries older than five minutes are refused as replays:

```python
from triage.webhook import verify_signature

ok = verify_signature(raw_body, secret, headers["X-Triage-Timestamp"], headers["X-Triage-Signature"])
```

A complete signed sample, with a published demo secret, is in `examples/webhook/request.http` and `examples/webhook/body.json`; run `uv run python examples/webhook/verify.py` to check it.

## Security

Logs, runbooks and requests are treated as untrusted. The AI can only pick IDs; secrets are redacted first; injected instructions are flagged and quarantined; uploads are size-, type- and rate-limited; every response carries a strict CSP and other security headers; the webhook URL and the API key come only from the environment (no SSRF). Each control, with its code and test, is listed in [`SECURITY.md`](SECURITY.md).

## Efficiency

| Pipeline step | Cost |
|---|---|
| Ingest and redact | Size limits checked once on the raw input (`ingest.check_limits`), then one pass over the lines with precompiled, linear-time regexes |
| Filter noise | One pass: each record is masked to a template and counted; at most 20 signal clusters go on |
| Correlate | Pairwise over those ≤ 20 clusters only |
| Retrieve | BM25 over every runbook step; the parsed index, the BM25 model and the step-ID lookup (`runbooks.RunbookIndex.get`, O(1)) are cached and rebuilt only when a runbook file changes |
| Reason | One Gemini call at thinking level LOW (retried once only if the reply is not a valid decision; at most `llm.MAX_CONCURRENT_CALLS` = 4 in flight per process, a fifth triage falls back offline at once with `fallback_reason` "Gemini busy"), sent at most 20 clusters (300-character samples, 5 stack lines each) and the top 24 candidate steps (plus the offline pick's steps if they are not among them). 24 is most of the 26 usable steps today; a lower cap (`config.MAX_CANDIDATE_STEPS`) would save prompt tokens but changes what Gemini may choose, so it waits for a live re-evaluation. Tokens per call are in the [evaluation](#evaluation) |
| Ground and context rules | Linear in the selected steps |

Offline, a 250-line sample takes about 10 ms and a 10,000-line log about a third of a second on a busy laptop (`eval/results.md`). In the recorded run a Gemini call used about 4,900 to 5,100 prompt tokens and 1,300 to 2,000 output tokens (thinking included) per incident at MEDIUM thinking; the app now sends LOW, which should think less, but no LOW run is recorded. Runtime dependencies are five: fastapi, uvicorn, pydantic, google-genai, python-multipart. No LangChain, vector database or ML framework.

## Known limits

- **The offline root rule is a heuristic.** It takes the earliest cluster in the chain; when the earliest has no stack trace and is not a change event, the first one with a stack trace, or else the first cluster of a chain service the earliest one names (`-> orders-api`) (`offline.offline_root`). The eval checks it on db-pool-exhaustion with its stack traces stripped and as logfmt. A symptom that names no other service, logged before a cause with no stack trace, is still missed; Gemini, with a key, judges the clusters instead.
- **Byte-identical output is claimed for offline mode only.** Gemini 3.6 and later ignore `temperature`, so its picks can differ between runs. The report stays safe because Gemini can only choose among the IDs it was shown, and code copies every command and citation.
- **Gemini latency** depends on the service's load: 20 to 84 s per triage in the recorded run on 5 Dec (MEDIUM thinking). The free tier also returns `429 RESOURCE_EXHAUSTED` after a burst of calls. Thinking runs at the lowest level 3.8-flash accepts (`llm.THINKING_LEVEL`, LOW). The app waits 90 s (`GEMINI_TIMEOUT_S`). A `503 UNAVAILABLE` comes back in about 2 s, so it is retried once after a 2 s backoff (`llm.UNAVAILABLE_BACKOFF_S`), and only if at least 10 s of the 90 s budget is left (`llm.RETRY_MIN_BUDGET_S`); the retry may use only what is left. A timeout, a `429` or any other error is not retried: the report falls back to the offline decision and says why in `fallback_reason`. A reply that is not a valid decision is retried once.
- The retrieval threshold (`retrieval.MATCH_THRESHOLD`) is an absolute BM25 score tuned on these five runbooks; a very small runbook folder scores lower.
- Pasted `log_text` that is not valid UTF-8 cannot be refused (the form parser decodes it); uploaded files are checked strictly.
- The rate limiter is in memory, per process.

## Deliberately not done

- **No embeddings or vector database.** BM25 is deterministic, explainable and free at this scale.
- **No command execution.** The tool advises; a human runs each step, and destructive prod steps are marked for approval. Any command that is not clearly read-only counts as destructive (`commands.is_destructive`).
- **No parameter hints** (filling `<pod-name>` from the logs). Putting untrusted log text next to a command is an injection path.
- **No LangChain or agent framework.** One structured call with an ID-only schema is easier to verify.
- **No accounts or login.** The API is stateless.
