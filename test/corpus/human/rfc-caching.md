# RFC: Read-Through Cache for Policy Bundles

Status: Draft
Author: Platform Team

## Problem

Every edge worker fetches the full policy bundle from Postgres on cold start. At peak deploys, 1,400 workers boot within ten seconds and saturate the primary pool.

## Proposal

Place a regional Redis cache in front of the policy endpoint with a 60-second TTL. Workers read by bundle SHA-256 hash so stale entries never serve mismatched rules.

## Tradeoffs

If Redis is unavailable, workers fall back directly to Postgres with a jittered backoff. Memory cost is low because active bundles stay under 4 MB total.

## Rollout

Shadow-read for 48 hours in staging, then enable writes for 10% of production traffic before switching the default.
