# Incident Summary: Queue Stall (2026-12-01)

Workers stopped draining `invoice-jobs` for 18 minutes after a bad schema migration removed an index used by the poller query.

We restored the index at 14:22 UTC and cleared the backlog by 14:35 UTC. Action item: run `EXPLAIN` checks on polling queries in CI before merging migrations.
