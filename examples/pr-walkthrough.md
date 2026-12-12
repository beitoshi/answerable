# PR Walkthrough: Catching Overclaims Against `git diff`

This walkthrough shows Answerable ([skills/answerable/SKILL.md](../skills/answerable/SKILL.md)) running on an AI-drafted PR description checked against the actual code diff.

---

## 1. Context

**Actual `git diff` (`api/auth/login.ts`):**
- Adds an in-memory `Map` rate limiter (`10 req/min` per IP) to `POST /api/login`.
- No Redis dependency, no load test or timing check, and no other endpoints modified.

**AI-drafted PR description (54 words):**
> Let's delve into our upgraded authentication security layer. It's not just a rate limiter—it's a paradigm shift in how we safeguard user accounts. This change introduces a robust distributed Redis rate limiter across all API endpoints, cutting brute-force login attempts by 95% with zero latency impact.

---

## 2. Stage A — Quick Tone Fix (`profile: pr`)

Answerable scans the prose for recognizable AI tells first, before asking any claim questions:

1. **`delve into`** *(cliché vocabulary)* → Cut the opener and start with what changed.
2. **`It's not just a rate limiter—it's a paradigm shift`** *(contrastive formula)* → Drop it and state the concrete change.
3. **`robust`** *(filler adjective)* → Remove.

The writer confirms **yes** to apply the tone fixes first, clearing the noise before the claim check:

> Adds a distributed Redis rate limiter across all API endpoints, cutting brute-force login attempts by 95% with zero latency impact.

---

## 3. Stage B — Claim Check & Grounded Specifics

Next, Answerable cross-checks the remaining high-stakes claims against `git diff` and asks plain-English questions (never forcing the user to type internal mode labels):

| Item | What Answerable flagged | Writer's choice |
| --- | --- | --- |
| **Claim 1 (diff mismatch)** | Draft says *"distributed Redis rate limiter across all API endpoints,"* but `git diff` only adds an in-memory `Map` (`10 req/min` per IP) to `POST /api/login`. | Update to match the diff: in-memory `Map` (`10 req/min` per IP) on `POST /api/login` only. |
| **Claim 2 (unattributed metric)** | *"cutting brute-force login attempts by 95%"* has no benchmark or log data in the diff. | Cut the 95% figure and state the `10 req/min` cap instead. |
| **Claim 3 (unverified performance)** | *"with zero latency impact"* has no timing check in the diff. | Cut *"with zero latency impact"*. |
| **Grounded specifics (`pr` profile)** | Missing a real caveat, verification step, or tradeoff for reviewers. | Add caveat: single-instance only and counters reset on restart (Redis tracked separately). |

---

## 4. Before vs. After

**Before (54 words of inflated, inaccurate AI prose):**
> Let's delve into our upgraded authentication security layer. It's not just a rate limiter—it's a paradigm shift in how we safeguard user accounts. This change introduces a robust distributed Redis rate limiter across all API endpoints, cutting brute-force login attempts by 95% with zero latency impact.

**After (33 words you can defend in code review):**
> Adds an in-memory `Map` rate limiter to `POST /api/login`, capping requests at `10 req/min` per IP.
>
> **Caveat:** Single-instance only; counters reset on restart (a distributed Redis version is tracked separately).

---

## 5. Ship Gate Verdict

```text
Answerable Ship Gate: PASS (profile: pr)
- Tells remaining: 0 (3 fixed)
- Claims triaged: 3 (1 woven, 0 recorded, 2 softened, 0 waived, 0 unsupported)
- Grounded specifics: PASS (single-instance & restart caveat + exact endpoint/limit)
```

*In Phase 2, the CLI will also append a hidden PR receipt footer (`<!-- answerable-receipt: sha256:... -->`) so CI can verify the PR body was defended without adding metadata files to Git.*
