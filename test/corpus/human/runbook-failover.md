# Runbook: Primary Database Failover

Owner: SRE On-Call
Target RTO: 5 minutes

## Triggers

Start failover only when the primary fails three consecutive health checks from two regions and read replicas remain healthy.

## Steps

1. Confirm replication lag is under 5 seconds using `scripts/check_lag.sh`.
2. Promote the standby in `us-east-1b` with `pg_ctl promote -D /var/lib/pgdata`.
3. Update the `db-primary` DNS record TTL 30 seconds to point at the promoted host.
4. Restart API pods via `kubectl rollout restart deploy/api -n prod`.
5. Watch `http_5xx_rate` and queue depth for ten minutes.

## Rollback

Do not re-attach the old primary until you rebuild it with `pg_basebackup`. Re-pointing traffic back without resyncing risks split-brain writes.
