# Incident Triage Engine: build spec v1.2 (approved)

## v1.2 changes (5 Dec 2026, after a cold AI-judge review; approved by Chaital)
**Added**
- Gemini's response schema is built per request: `TriageDecision`'s JSON schema with `enum` lists holding only the cluster IDs and step IDs it was shown, so it cannot return an unknown ID. The post-check stays as a second guard.
- Free-text command guard: `root_cause.summary`, `reasoning_trail` and each `rationale` are scanned; any command-like text that is not part of a cited runbook step is removed and recorded under `grounding.rejected`.
- Root-cause evidence cites exact log line numbers. Runbooks are scanned for prompt injection too; a flagged step is quarantined and never offered to the AI.
- Committed example reports (`examples/*.json`) and a signed webhook sample, because the judge reads files.
- One scenario where the earliest error is a symptom, not the cause, so the eval shows what the AI adds over the offline heuristic.
- Honest determinism: byte-identical output is claimed for offline mode only. Latency stays out of the report body.

**Cut**
- Parameter hints (untrusted log text placed next to commands is an injection path).
- Scenarios 6 to 4, runbooks 8 to 5 (one decoy runbook that also carries an injected instruction).
- `docs/ARCHITECTURE.md` folded into the README.

**Kept against the review:** the mockup approval gate (shown while the backend builds, so it costs no build time), the 90% coverage target, and the Hugging Face Space as the free host (the portal needs only the repo link).

**Deadline:** 6 Dec 2026, 00:01 IST.

**Vertical:** Challenge 1, AI Incident Triage Engine.
**Persona:** an on-call SRE paged at 3 a.m. with a 10,000-line log dump from several services and a folder of team runbooks. They need to know what broke, why, and what to run, with proof, in under a minute. A downstream tool (PagerDuty, Slack) receives the same report as JSON through a webhook.

## 0. Who scores this: an AI reading the code
The portal says the code is scored by AI on six parameters. Reading the flag colours (hover a flag in the portal to confirm):

| Tier | Parameters | What it changes |
|---|---|---|
| **High** (green) | Code Quality, Problem Statement Alignment | Most build time goes here. Every requirement in the challenge text maps to a named module, function and test, in a table at the top of the README. Small typed files with docstrings and one job each, using the challenge's own words. |
| **Medium** (blue) | Security, Efficiency | Kept as planned, and made easy for a reader to find: one `security.py`, a `SECURITY.md`, and a stated cost for each pipeline step. |
| **Low** (grey) | Testing, Accessibility | Still done properly, because the tests prove the grounding claims. No gold-plating, and the page stays lean but semantic. |

**Rules that follow from an AI judge:**
- **The judge reads files and probably does not run them.** Every claim must be visible in the code or the README, not only in CI results.
- **The judge has a limited reading budget.** No 10,000-line log files in the repo. Committed samples stay under about 300 lines each, and the big stress logs are generated inside the tests from a fixed seed. No generated, vendored or dead code.
- **The README is the first thing it reads.** It opens with the requirement map, the architecture diagram and the eval table, before install steps.
- **The live demo is probably not scored**, since the judge reads code. The Hugging Face Space moves to the last step and is the first thing cut if time runs short.

## 1. How it wins the three PromptWars focus points

| Focus point | How the code guarantees it | Test that proves it |
|---|---|---|
| **Grounding and citation** | The AI may only pick step IDs from the runbook steps it was shown. Code then copies each step's text and command **word for word** from the runbook. Every step carries a citation: file, section, line range and the file's SHA-256 hash. Anything the AI invents is dropped and listed under `grounding.rejected`. | A fake AI reply with an invented step and command gets dropped. For every scenario, each command in the output appears exactly at the cited lines of the cited file. |
| **Deterministic output** | A Pydantic model, published as `schema/incident_report.v1.json`. Temperature 0. Output is validated; on failure the AI is retried once, then the offline engine takes over, so the output is always valid. `report_id` is a hash of the inputs, and timestamps come from the logs, not the clock. | The same input run twice gives byte-identical JSON. Every scenario validates against the schema. |
| **Noise filtering** | Template mining (IDs, IPs and numbers masked), scoring by frequency and severity, multi-line stack traces kept together, duplicates collapsed with counts. | A 10,000-line test log with 3 real errors buried in spam keeps exactly those 3 clusters. The noise ratio is reported. |

## 2. Pipeline
1. **Ingest:** plain text, JSON lines or a mix. Parses timestamp, level, service and message. Limits: 5 MB and 50,000 lines.
2. **Redact:** removes tokens, passwords, keys, emails and card numbers before anything leaves the machine.
3. **Filter noise:** produces signal clusters (template, count, first and last seen, services, a sample line, any stack trace).
4. **Correlate:** orders clusters by first appearance and links them by shared trace or request IDs inside a time window. The earliest error in the causal chain becomes the root-cause candidate. Builds a timeline.
5. **Retrieve (RAG):** parses runbooks into sections and steps (headings, numbered lists, code blocks) with line numbers. Searches them with BM25, boosted by an optional `symptoms:` front matter. Returns the top steps, each with the terms it matched.
6. **Reason (structured prompting):** the prompt lives in a versioned file. Log data is fenced off as untrusted input. Gemini must return a fixed `TriageDecision` shape: root-cause cluster ID, summary, severity, selected step IDs, a reason per step, and confidence.
7. **Ground and assemble:** checks the IDs, copies text verbatim, flags destructive commands as *needs approval*, and records anything rejected.
8. **Deliver:** JSON through the API and CLI, a web page, and an optional signed webhook (HMAC-SHA256, URL set only by the operator).

**Parameter hints:** when a runbook command has a placeholder like `<pod-name>`, the report suggests a value pulled from the logs, citing the log line it came from. The command itself stays verbatim.

## 3. User context (the "smart, dynamic assistant" criterion)
Optional inputs: environment (prod or staging), affected service, a recent deploy or change note, and a time window. These change the decisions:
- severity (SEV1 to SEV4 by stated rules)
- the order of the steps
- approval gates on destructive steps in prod
- an explicit **escalate** status when no runbook matches. The tool never invents a fix.

## 4. JSON report v1 (top-level fields)
`schema_version`, `report_id`, `inputs` (hashes), `mode` (llm or offline), `incident` {title, severity, status, affected_services, time_window}, `root_cause` {summary, evidence_cluster_ids, confidence, reasoning_trail}, `timeline[]`, `signal_clusters[]`, `remediation_checklist[]` {order, step_id, action, command, citation {file, section, line_start, line_end, sha256}, requires_approval, parameter_hints, rationale, retrieval {score, matched_terms}}, `noise_stats`, `grounding` {all_steps_cited, rejected[]}, `security` {redactions, injection_flags[]}, `escalation`.

## 5. Security
- Secrets are redacted before the AI sees anything.
- Logs are treated as untrusted. Each line is checked for prompt injection, the data is fenced off, and the AI can only answer with IDs. Flagged lines appear in the report.
- The tool never executes commands. A human runs them.
- The web page shows log text as plain text only, so a log line cannot inject script (XSS).
- Upload size and type limits, a per-IP rate limit, and security headers (CSP, nosniff and others).
- The API key comes from the environment or a Space secret only. The webhook URL is never taken from user input, which blocks SSRF.
- bandit and pip-audit run in CI.

## 6. Testing and evaluation
- pytest unit and API tests, with a coverage target of at least 90%.
- 6 golden scenarios.
- Adversarial tests: prompt injection, invented IDs, malformed AI JSON, oversized input.
- `eval/run_eval.py` prints a table of root-cause accuracy, citation validity, schema validity, noise removed and latency, in both offline and Gemini modes.
- GitHub Actions CI runs ruff, mypy (strict), bandit, pip-audit and pytest.

## 7. Accessibility
Semantic HTML, a skip link, labelled fields and a keyboard-only flow. Results are announced with `aria-live`, and focus moves to them. Severity is shown by text and icon, never colour alone. WCAG AA contrast, reduced motion respected, works at 200% zoom. Checked with axe-core, with the result in the README.

## 8. Efficiency
- No LangChain, vector database or torch. Runtime dependencies: fastapi, uvicorn, pydantic, google-genai, python-multipart.
- One pass over the logs, compiled regexes, and a runbook index built once and cached.
- Only the top clusters and top steps go to the AI. Token use is reported.
- Repo size under 1 MB.

## 9. Sample data (organisers gave none, so we add it)
- **6 scenarios:** database connection-pool exhaustion, a memory leak ending in OOMKilled, an expired TLS certificate, a full disk, a bad deploy config (NullPointerException after a release), and a DNS failure cascade.
- **About 8 runbooks**, including one decoy and one containing an injected instruction.
- Each committed log is under about 300 lines, with spam plus one unrelated red-herring warning. `samples/generate.py` builds the 10,000-line versions from a fixed seed, and the tests use those.

## 10. Repo layout
`src/triage/` (ingest, redact, noise, correlate, runbooks, retrieval, prompts/, llm, grounding, schema, context, engine, webhook, api, cli), `web/` (index.html, app.js, styles.css), `runbooks/`, `samples/`, `schema/`, `eval/`, `tests/`, `Dockerfile` (for the Hugging Face Space), `.github/workflows/ci.yml`, `README.md`, `docs/ARCHITECTURE.md`.

## 11. Build order (about 10 hours, ordered by score impact)
1. Schema, ingest, noise filter, redaction and their tests: 1.5 h
2. Runbook parser, BM25, correlation, offline engine and tests: 2 h
3. Gemini layer, grounding guard and adversarial tests: 1.5 h
4. API, CLI and webhook: 1 h
5. README with the requirement map, `docs/ARCHITECTURE.md`, eval harness and CI: 1.25 h (*High: alignment*)
6. Code-quality pass: mypy strict, ruff, docstrings, a dead-code sweep and a file-size check: 0.5 h (*High: quality*)
7. **Mockup for your approval**, then the web page and accessibility basics: 1.25 h
8. Hugging Face Space deploy and final audit (size, one branch, secrets scan): 1 h

**If time runs short, cut in this order:** the Hugging Face Space first, then parameter hints, then page polish beyond the accessibility basics. Steps 1 to 6 are never cut.

We submit once at the end and keep attempt 2 for emergencies.

## 11b. Final self-check before submitting
Give a fresh AI reviewer only the repo and the six parameters, and ask it to score each one out of 10 and list the weakest files. Fix whatever it flags, then submit. This copies the real judge without spending an attempt.

## 12. Assumptions
Logs are text and in English. One upload covers one incident. Runbooks are markdown, with commands in code blocks or backticks. The tool advises and a human executes.

## 13. Deliberately not doing
- No embeddings or vector database: BM25 is deterministic, explainable and free.
- No automatic command execution: it is unsafe.
- No React build step: smaller, and full control over accessibility.
- No accounts or login.
