# Evaluation results

Written by `uv run python -m eval.run_eval --out eval/results.md` (`eval/run_eval.py`). Do not edit by hand.

- Date (UTC): 2026-12-05 13:39
- Commit: `ebc10c0`
- Modes: offline, gemini
- Model: `gemini-3.8-flash`, HTTP timeout 120 s per attempt
- Cases: the 4 committed sample incidents (`samples/*.log`, 250 lines each) and one log no runbook covers
- Latency: wall time of `engine.triage` on one machine, runbook index already cached; Gemini latency includes the network call

| Case | Mode | Status | Root cause | Runbook | Citations verbatim | Schema valid | Noise removed | Stack traces kept | Latency | Tokens in / out |
|---|---|---|---|---|---|---|---|---|---|---|
| db-pool-exhaustion | offline | action_required | **no** | **no** | 3/3 | yes | 77.0% | 1/1 | 8 ms | - |
| oom-memory-leak | offline | action_required | yes | yes | 6/6 | yes | 94.5% | 1/1 | 7 ms | - |
| tls-cert-expired | offline | action_required | yes | yes | 6/6 | yes | 70.5% | 1/1 | 8 ms | - |
| bad-deploy-config | offline | action_required | yes | yes | 5/5 | yes | 70.3% | 1/1 | 7 ms | - |
| disk-full-no-runbook | offline | escalate | yes | yes | n/a | yes | 71.4% | n/a | 1 ms | - |
| db-pool-exhaustion | gemini | action_required | yes | yes | 6/6 | yes | 77.0% | 1/1 | 84,388 ms | 4,879 / 1,295 |
| oom-memory-leak | gemini | action_required | yes | yes | 6/6 | yes | 94.5% | 1/1 | 76,695 ms | 4,900 / 1,429 |
| tls-cert-expired | gemini | action_required | yes | yes | 6/6 | yes | 70.5% | 1/1 | 19,578 ms | 5,127 / 2,049 |
| bad-deploy-config | gemini | action_required | yes | yes | 5/5 | yes | 70.3% | 1/1 | 48,744 ms | 4,868 / 1,679 |
| disk-full-no-runbook | gemini | escalate | yes | yes | n/a | yes | 71.4% | n/a | 72,790 ms | 2,287 / 967 |

- **offline**: root cause 4/5, runbook 4/5, citations verbatim 20/20, schema valid 5/5
- **gemini**: root cause 5/5, runbook 5/5, citations verbatim 23/23, schema valid 5/5

## 10,000-line logs (offline)

| Scenario | Latency | Noise removed |
|---|---|---|
| db-pool-exhaustion | 232 ms | 99.6% |
| oom-memory-leak | 230 ms | 99.9% |
| tls-cert-expired | 230 ms | 99.4% |
| bad-deploy-config | 256 ms | 99.5% |
