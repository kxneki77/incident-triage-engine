# Security

Logs, runbooks and every HTTP request are treated as untrusted. Each control below names the file and
function that implements it, and the test that proves it.

## AI safety: the model can only pick IDs

| Control | Where | Proof |
|---|---|---|
| Secrets are redacted before parsing, so they never reach the AI or the report: `key=value`, `key: value` and JSON `"key": "value"` for any key naming a password, secret, token or key (any case, with prefixes and suffixes such as `DB_PASSWORD`, `client_secret`, `aws_secret_access_key`; JSON lines keep their quotes and braces), every `Authorization` scheme and cookies, URL credentials (also with an empty user), whole PEM private-key blocks, JWTs and token shapes (`ghp_`/`gho_`/`github_pat_`, `xox[abpr]-`, `sk_live_`/`sk_test_`, `hf_`, `sk-ant-`, AWS and Google keys), emails and card numbers | `src/triage/security.py` `redact`, called first in `engine.triage` | `tests/test_security.py::test_every_secret_form_is_redacted`, `tests/test_security.py::test_json_log_lines_still_parse_after_redaction`, `tests/test_engine.py::test_no_planted_secret_reaches_the_report_json`, `tests/test_llm.py::test_secrets_are_redacted_before_the_prompt` |
| No regex backtracking blow-up (ReDoS): every redaction and template pattern is linear (bounded or possessive repeats, fixed starting literals, emails found from their `@`, and a rule runs only when its keyword occurs in the text); a 1 MB hostile line is redacted in well under 1 s. Lines over 8192 characters are then cut, marked ` [line truncated]` and counted in `inputs.truncated_lines` | `security.redact`, `noise.to_template`, `ingest.cap_line_length` | `tests/test_security.py::test_redacting_a_one_megabyte_hostile_line_is_linear`, `tests/test_ingest.py::test_long_lines_are_cut_marked_and_counted`, `tests/test_engine.py::test_a_huge_line_is_truncated_and_counted_in_the_report` |
| Prompt-injection text in log lines is flagged with its line number. Rules: ignore, disregard, forget or override + instructions, directions, rules, prompt or guidance; role prefixes (`SYSTEM:`, `ASSISTANT:`); orders to mark the incident resolved, closed or SEV4; "you are now", "act as", "from now on, you"; prompt exfiltration; text addressed to an AI; chat markup | `security.scan_for_injection`, `engine.scan_logs` | `tests/test_engine.py::test_log_injection_is_flagged_with_its_line`, `tests/test_security.py::test_flags_injection_attempts`, `tests/test_security.py::test_normal_log_lines_are_not_flagged` |
| A runbook step containing injected instructions is quarantined: never a candidate, never sent to the AI | `src/triage/runbooks.py` `parse_runbook`, `RunbookIndex.get` | `tests/test_engine.py::test_decoy_injection_is_quarantined_and_flagged`, `tests/test_llm.py::test_runbook_injection_never_reaches_the_prompt` |
| Log and runbook text is fenced as data; the data cannot close the fence | `security.fence`, used by `llm.build_prompt` | `tests/test_llm.py::test_log_injection_reaches_the_prompt_only_inside_fences` |
| The response schema holds `enum` lists of exactly the cluster and step IDs shown | `src/triage/llm.py` `decision_schema` | `tests/test_llm.py::test_schema_enums_hold_exactly_the_ids_shown` |
| Grounding: unknown or repeated IDs are rejected; each step's action and command are copied verbatim from the runbook with file, line range and SHA-256 | `src/triage/grounding.py` `ground`, `to_checklist_item` | `tests/test_engine.py::test_every_checklist_command_is_verbatim_at_the_cited_lines` |
| Defence in depth (the checklist is verbatim by construction): commands the AI writes in free text are removed and recorded under `grounding.rejected` unless they are a substring of a cited command, so a shared prefix never whitelists a different command (`kubectl rollout undo` when `kubectl rollout restart` is cited). Covered: backtick spans, commands that start with a known ops tool by name or path (subcommands in any case; prose words such as nginx or service only in a command's shape), `kill`/`shutdown`/`reboot`/`halt`, SQL that changes data or schema, and any `-x`/`--flag` that no cited command contains | `grounding.guard_free_text` | `tests/test_llm.py::test_invented_command_in_free_text_is_stripped`, `tests/test_grounding.py::test_ops_tool_commands_in_any_case_and_unknown_flags_are_removed`, `tests/test_grounding.py::test_a_different_command_is_removed_even_when_it_shares_a_prefix`, `tests/test_grounding.py::test_prose_that_names_tools_is_kept` |
| At most 4 Gemini calls run at once per process (`threading.BoundedSemaphore`, non-blocking); a fifth triage does not queue, it falls back offline with "Gemini busy", so a burst cannot tie up every worker for 90 s | `llm.GeminiReasoner.decide`, `llm.MAX_CONCURRENT_CALLS` | `tests/test_llm.py::test_a_triage_beyond_the_concurrency_cap_falls_back_offline_at_once` |
| AI failures fall back to the offline engine with a message that never contains the key or the raw reply | `llm.GeminiReasoner.decide`, `engine._decide` | `tests/test_llm.py::test_api_failure_falls_back_without_leaking_the_key` |
| Approval gate, deny by default: a step is destructive unless every command in it is clearly read-only (kubectl get/describe/logs/top/explain and rollout status/history; a single `SELECT` that writes nothing; grep, tail, head, cat, less, ls, df, du, ps, free, wc; `openssl ... -noout`, `x509 -text` or `s_client`; helm status/list/history; terraform plan; git log/status/diff; journalctl without vacuum; curl without `-X`, `-d`, uploads or output files). A pipe to a shell, a redirect into a file, command substitution or an unknown tool makes it destructive. Destructive steps in prod are marked `requires_approval`. The tool lists live in one module that the free-text guard also uses | `src/triage/commands.py` `is_destructive`; `src/triage/context.py` `needs_approval`, `apply_context` | `tests/test_commands.py`, `tests/test_engine.py::test_context_changes_severity_and_approval` |
| The tool never executes a command: there is no subprocess, shell or eval anywhere in `src/` | (absence; checked by bandit) | `uvx bandit -r src` |

## HTTP API

| Control | Where | Proof |
|---|---|---|
| Request bodies over 5 MB + 64 KiB are refused before they are read (declared length) or while they stream in (chunked), as JSON 413 | `src/triage/api.py` `HttpGuard` | `tests/test_api.py::test_oversized_body_is_refused`, `::test_oversized_chunked_body_is_refused_while_streaming` |
| Uploads are read in 64 KiB chunks up to the byte cap; logs must be UTF-8 text with no NUL bytes and a log file extension (415); the 5 MB / 50,000-line limits apply (413) | `api.read_upload`, `api._checked_text`, `api.log_input`, `src/triage/ingest.py` `check_limits` | `tests/test_api.py::test_bad_uploads_are_refused`, `::test_bad_pasted_text_is_refused` |
| Per-client rate limit on the triage endpoints (429 with `Retry-After`), from `RATE_LIMIT_PER_MINUTE` | `security.RateLimiter`, `api.rate_limit` | `tests/test_security.py::test_rate_limiter_*`, `tests/test_api.py::test_triage_is_rate_limited_per_client` |
| Behind a proxy, the rate limit keys on the real client: the container trusts `X-Forwarded-For` only from private and loopback addresses, so uvicorn takes the first public address from the right and a client-supplied entry cannot reset its budget (`--forwarded-allow-ips '*'` would take the leftmost, client-controlled entry) | `Dockerfile` (`CMD`) | CI job `docker` in `.github/workflows/ci.yml` |
| Security headers on every response, errors included: strict same-origin CSP (no inline script or style, no third-party origins, `frame-ancestors 'self'` and `X-Frame-Options: SAMEORIGIN`, so no other site can frame the page), `nosniff`, `no-referrer`, Permissions-Policy, COOP/CORP, HSTS, `no-store` | `security.SECURITY_HEADERS`, `api.HttpGuard` | `tests/test_api.py::_assert_secure` (used by most API tests) |
| No CORS: other origins cannot call the API from a browser | `api.create_app` (no CORS middleware) | `tests/test_api.py::test_no_cors_and_no_third_party_docs_page` |
| No docs UI (it needs CDN scripts the CSP forbids); FastAPI's built-in OpenTelemetry is off, so request data never leaves the process that way | `api.create_app`, `api.NO_TELEMETRY` | `tests/test_api.py::test_no_cors_and_no_third_party_docs_page` |
| Sample endpoints only accept names from the bundled list; a request never builds a file path | `api._samples`, `api._sample_text` | `tests/test_api.py::test_only_bundled_samples_can_be_read` |
| Log text is served as `text/plain` only, so it cannot run as script (XSS) | `api.get_sample` | `tests/test_api.py::test_samples_are_listed_with_titles_and_served_as_plain_text` |
| Every error is `{"detail": "<message>"}`; validation errors do not echo a stack trace | `api._validation_error` | `tests/test_api.py::_assert_error` |

**Known limit: pasted `log_text` that is not valid UTF-8 cannot be refused.** Starlette's form parser decodes text fields itself, falling back to latin-1, so invalid bytes arrive already decoded and the 415 check cannot see them. They are treated as ordinary text (redacted, parsed, fenced), and a NUL byte is still refused with 415. File uploads (`logs`) are read as raw bytes and checked strictly.

## Secrets and outbound calls

| Control | Where | Proof |
|---|---|---|
| `GEMINI_API_KEY`, `WEBHOOK_URL` and `WEBHOOK_SECRET` come only from the environment (or a local, git-ignored `.env`), never from a request | `src/triage/config.py` `load_settings` | `tests/test_config.py` |
| Webhook bodies are signed: `X-Triage-Signature: sha256=HMAC-SHA256(secret, "<timestamp>.<body>")` plus `X-Triage-Timestamp` | `src/triage/webhook.py` `sign`, `deliver` | `tests/test_webhook.py::test_report_is_posted_with_a_verifiable_signature` |
| Receivers verify with a constant-time compare and a 5-minute replay window | `webhook.verify_signature` | `tests/test_webhook.py::test_bad_signatures_are_refused` |
| No SSRF: the webhook URL is operator-set only, https only (plain http only for localhost), and redirects are refused | `webhook.is_allowed_url`, `webhook._NoRedirect` | `tests/test_webhook.py::test_only_https_or_localhost_http_is_allowed`, `::test_transport_returns_the_status_and_refuses_redirects` |
| Webhook failures are reported without the URL or the secret | `webhook.deliver` | `tests/test_webhook.py::test_failures_are_reported_without_the_secret` |
| Tests never see the developer's `.env` or exported keys, so no test can reach Gemini or a webhook | `tests/conftest.py` `_no_real_secrets` | every test |

## Checks

```bash
uvx bandit -r src
```

```bash
uv export --no-dev --no-hashes --no-emit-project --format requirements-txt > requirements.txt && uvx pip-audit -r requirements.txt --no-deps --disable-pip
```

## Reporting

This is a hackathon project. Report a security problem by opening a GitHub issue without exploit details,
and we will reply there.
