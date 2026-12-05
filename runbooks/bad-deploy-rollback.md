---
title: Bad deploy or configuration change
owner: release-engineering
symptoms: [rolled out, new release, after deploy, configmap change, NullPointerException, regression]
---

# Bad deploy or configuration change

Use when errors start within minutes of a rollout or a configuration change. Roll back first,
debug second. Replace `<deployment>` and `<namespace>` with the affected service before running.

## Diagnose

1. Show the rollout history to find the last good revision.
   ```
   kubectl rollout history deployment/<deployment> -n <namespace>
   ```
2. Inspect the live configuration for removed or renamed keys.
   ```
   kubectl get configmap <deployment>-config -n <namespace> -o yaml
   ```

## Remediate

1. Roll back to the previous revision.
   ```
   kubectl rollout undo deployment/<deployment> -n <namespace>
   ```
2. Wait for the rollback to complete.
   ```
   kubectl rollout status deployment/<deployment> -n <namespace> --timeout=5m
   ```
3. Freeze further deploys of the service in #deploys until a fix has been reviewed.
