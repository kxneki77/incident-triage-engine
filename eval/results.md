# Evaluation results

Written by `eval/run_eval.py`. Do not edit by hand.

- `uv run python -m eval.run_eval --offline --out eval/results.md` rewrites the offline sections and keeps the recorded Gemini section.
- A live run with a key (`uv run python -m eval.run_eval --gemini-timeout-s 120 --out eval/results.md`) replaces the Gemini section too.
- Cases: the 4 committed sample incidents (`samples/*.log`, 250 lines each), two robustness variants of db-pool-exhaustion built from its sample (stack traces stripped; rewritten as logfmt) and one log no runbook covers
- Latency: wall time of `engine.triage` on one machine, runbook index already cached; Gemini latency includes the network call

## Offline (rewritten by every run, checked by the tests)

- Date (UTC): 2026-12-05 15:43
- Commit: `bf8e9e2`

| Case | Mode | Status | Root cause | Runbook | Citations verbatim | Schema valid | Noise removed | Stack traces kept | Latency | Tokens in / out |
|---|---|---|---|---|---|---|---|---|---|---|
| db-pool-exhaustion | offline | action_required | yes | yes | 6/6 | yes | 77.0% | 1/1 | 34 ms | - |
| oom-memory-leak | offline | action_required | yes | yes | 6/6 | yes | 94.5% | 1/1 | 22 ms | - |
| tls-cert-expired | offline | action_required | yes | yes | 6/6 | yes | 70.5% | 1/1 | 32 ms | - |
| bad-deploy-config | offline | action_required | yes | yes | 5/5 | yes | 70.3% | 1/1 | 28 ms | - |
| db-pool-exhaustion-no-stack-traces | offline | action_required | yes | yes | 6/6 | yes | 77.0% | n/a | 24 ms | - |
| db-pool-exhaustion-logfmt | offline | action_required | yes | yes | 6/6 | yes | 77.0% | n/a | 32 ms | - |
| disk-full-no-runbook | offline | escalate | yes | yes | n/a | yes | 71.4% | n/a | 2 ms | - |

- **offline**: root cause 7/7, runbook 7/7, citations verbatim 35/35, schema valid 7/7

## 10,000-line logs (offline)

| Scenario | Latency | Noise removed |
|---|---|---|
| db-pool-exhaustion | 1,030 ms | 99.6% |
| oom-memory-leak | 918 ms | 99.9% |
| tls-cert-expired | 910 ms | 99.4% |
| bad-deploy-config | 796 ms | 99.5% |

## Gemini (recorded live run)

Recorded on 2026-12-05 13:39 UTC at commit `ebc10c0`, model `gemini-3.8-flash` at its default thinking level (MEDIUM; the app now sends LOW), HTTP timeout 120 s per attempt. An offline-only run keeps this section as it is; only a live run replaces it.

| Case | Mode | Status | Root cause | Runbook | Citations verbatim | Schema valid | Noise removed | Stack traces kept | Latency | Tokens in / out |
|---|---|---|---|---|---|---|---|---|---|---|
| db-pool-exhaustion | gemini | action_required | yes | yes | 6/6 | yes | 77.0% | 1/1 | 84,388 ms | 4,879 / 1,295 |
| oom-memory-leak | gemini | action_required | yes | yes | 6/6 | yes | 94.5% | 1/1 | 76,695 ms | 4,900 / 1,429 |
| tls-cert-expired | gemini | action_required | yes | yes | 6/6 | yes | 70.5% | 1/1 | 19,578 ms | 5,127 / 2,049 |
| bad-deploy-config | gemini | action_required | yes | yes | 5/5 | yes | 70.3% | 1/1 | 48,744 ms | 4,868 / 1,679 |
| disk-full-no-runbook | gemini | escalate | yes | yes | n/a | yes | 71.4% | n/a | 72,790 ms | 2,287 / 967 |

- **gemini**: root cause 5/5, runbook 5/5, citations verbatim 23/23, schema valid 5/5
