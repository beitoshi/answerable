# Security Review Notes: Billing Webhook Handler

Reviewed commit `9a4e12f` on 2026-04-02.

## Findings

1. HMAC verification uses `===` instead of `crypto.timingSafeEqual()`. Switch to constant-time compare after decoding both buffers as UTF-8.
2. Timestamp tolerance is missing. Reject events older than five minutes to block replay attempts.
3. Raw request body parsing works correctly because the webhook route skips `express.json()`.

## Verified OK

- Duplicate event IDs hit the unique index on `webhook_events.external_id` and return HTTP 200 without double-charging.
- Unrecognized event types log at info level and drop silently.
- Secret rotation supports two active keys separated by a comma in `STRIPE_WEBHOOK_SECRETS`.
