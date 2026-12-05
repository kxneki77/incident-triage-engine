---
title: Memory leak ending in OOMKilled
owner: payments-team
symptoms: [OOMKilled, OutOfMemoryError, Java heap space, exit code 137, CrashLoopBackOff, memory limit]
---

# Memory leak ending in OOMKilled

Use when a JVM service runs out of heap and Kubernetes kills the container (exit code 137),
usually followed by a crash loop.

## Diagnose

1. List restarts and the last termination reason for each replica.
   ```
   kubectl get pods -n payments -l app=payments-worker -o custom-columns=NAME:.metadata.name,RESTARTS:.status.containerStatuses[0].restartCount,REASON:.status.containerStatuses[0].lastState.terminated.reason
   ```
2. Compare live memory use with the 2Gi limit.
   ```
   kubectl top pod -n payments -l app=payments-worker
   ```
3. Capture a heap histogram from a running replica before it is killed again.
   ```
   kubectl exec -n payments deploy/payments-worker -- jcmd 1 GC.class_histogram
   ```

## Remediate

1. Roll back to the previous ReplicaSet if the leak started after a release.
   ```
   kubectl rollout undo deployment/payments-worker -n payments
   ```
2. As a stopgap only, raise the memory limit to 3Gi while the leak is fixed.
   ```
   kubectl set resources deployment/payments-worker -n payments --limits=memory=3Gi
   ```
3. Confirm the restarts stop over the next 10 minutes.
   ```
   kubectl get pods -n payments -l app=payments-worker -w
   ```
