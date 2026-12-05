---
title: Database connection pool exhaustion
owner: orders-team
symptoms: [HikariPool, Connection is not available, SQLTransientConnectionException, connection pool exhausted, too many clients]
---

# Database connection pool exhaustion

Use when application threads time out waiting for a database connection. Gateway 504s on the
same requests are a downstream symptom of this, not a separate incident.

## Diagnose

1. Confirm the pool is saturated (active equals maximum and threads are waiting).
   ```
   kubectl logs deploy/orders-api -n shop --since=15m | grep "HikariPool-1 - Pool stats"
   ```
2. Count open database connections per application and state.
   ```
   psql -h orders-db.internal -U readonly -d orders -c "SELECT application_name, state, count(*) FROM pg_stat_activity GROUP BY 1, 2 ORDER BY 3 DESC;"
   ```
3. Find the long-running transactions that are holding connections.
   ```
   psql -h orders-db.internal -U readonly -d orders -c "SELECT pid, now() - xact_start AS age, left(query, 80) FROM pg_stat_activity WHERE state <> 'idle' ORDER BY age DESC LIMIT 10;"
   ```

## Remediate

1. Terminate sessions stuck idle in a transaction for more than 10 minutes.
   ```
   psql -h orders-db.internal -U admin -d orders -c "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE state = 'idle in transaction' AND now() - state_change > interval '10 minutes';"
   ```
2. Restart the orders-api pods one at a time to release leaked connections.
   ```
   kubectl rollout restart deployment/orders-api -n shop
   ```
3. Watch the pool recover; waiting should fall to 0 within 5 minutes.
   ```
   kubectl logs deploy/orders-api -n shop -f | grep "Pool stats"
   ```

## Escalate

If waiting connections do not reach 0 within 15 minutes, page the database on-call in #db-oncall.
