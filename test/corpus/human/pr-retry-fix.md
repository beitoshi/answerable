Adds exponential backoff with jitter to the retry helper in `services/billing-worker/retry.go`.

On staging under 500 rps, p95 latency dropped from 420ms to 310ms. Only `billing-worker` uses this helper right now; other services are unchanged.

Rollback is safe because the config flag defaults to the previous linear delay.
