# Pentest Finding Walkthrough: Cutting Bloat Before Pasting into Word

This walkthrough shows Answerable ([skills/answerable/SKILL.md](../skills/answerable/SKILL.md)) running on a raw AI-generated penetration test finding (`profile: finding`) before pasting it into a client Word report.

---

## 1. Context

**AI-generated pentest finding (166 words):**
> **High Severity (CVSS 8.6): Insecure Direct Object Reference (IDOR) Vulnerability**
>
> In today's fast-paced digital landscape, access control is paramount to safeguarding sensitive customer data. Insecure Direct Object Reference (IDOR) is a critical broken access control vulnerability listed in the OWASP Top 10 that occurs when an application provides direct access to objects based on user-supplied input without proper authorization checks. This allows malicious actors to bypass authorization and access resources directly, potentially leading to catastrophic data breaches, regulatory fines under GDPR and HIPAA, and severe reputational damage.
>
> During testing, it was observed that the `/api/v2/invoices/{id}` endpoint allows any unauthenticated attacker to enumerate and download all customer invoices across the entire platform by incrementing the numeric ID parameter. Furthermore, an attacker could leverage this flaw to modify or delete financial records at scale.
>
> **Remediation:** Organizations should adopt a robust, holistic defense-in-depth security posture. Implement strict role-based access control (RBAC), migrate all identifiers to UUIDv4, deploy a Web Application Firewall (WAF) with custom anomaly detection rules, conduct regular security awareness training, and perform quarterly penetration tests.

---

## 2. Stage A: Quick Tone & Bloat Fix (`profile: finding`)

Answerable flags the textbook rambling and AI phrasing first so the pentester can strip padding before auditing technical claims:

1. **Textbook rambling & filler (Paragraph 1):**
   - *"In today's fast-paced digital landscape, access control is paramount..."* (inflated opener)
   - *"Insecure Direct Object Reference (IDOR) is a critical broken access control vulnerability listed in the OWASP Top 10..."* (textbook definition that pads the report)
   - *"...catastrophic data breaches, regulatory fines under GDPR and HIPAA, and severe reputational damage."* (generic compliance boilerplate)
2. **Cliché vocabulary (Paragraphs 2 and 3):** `leverage`, `robust`, `holistic`.
3. **Boilerplate remediation bloat (Paragraph 3):** *"adopt a robust, holistic defense-in-depth security posture"*, *"conduct regular security awareness training"*, and *"perform quarterly penetration tests"* are unrelated to fixing this IDOR.

The writer confirms **yes** to strip the textbook bloat and cliché words first.

---

## 3. Stage B: Claim Check & Grounded Specifics

Next, Answerable asks targeted questions about the technical claims and requires observed evidence:

| Item | What Answerable flagged | Writer's choice |
| --- | --- | --- |
| **Claim 1 (Auth & Scope)** | Draft claims *"any unauthenticated attacker"* can access *"all customer invoices across the entire platform."* | Authenticated user (Tenant A) could read Tenant B invoices, not unauthenticated. |
| **Claim 2 (Unverified Impact)** | Draft claims an attacker can *"modify or delete financial records at scale."* | Note that write/delete methods were not tested. |
| **Claim 3 (CVSS 8.6 & Remediation)** | Unverified CVSS 8.6 and generic WAF/UUIDv4 remediation filler. | Recalculate CVSS for the verified read-only vector (e.g., 6.5) and narrow remediation to server-side tenant ownership checks. |
| **Grounded specifics (`finding` profile)** | Missing observed reproduction evidence. | Include concrete PoC: `GET /api/v2/invoices/1042` with Tenant A token returned `HTTP 200` with Tenant B invoice data. |

---

## 4. Before vs. After

**Before (166 words of bloated, inaccurate AI output):**
> **High Severity (CVSS 8.6): Insecure Direct Object Reference (IDOR) Vulnerability**
>
> In today's fast-paced digital landscape, access control is paramount to safeguarding sensitive customer data. Insecure Direct Object Reference (IDOR) is a critical broken access control vulnerability listed in the OWASP Top 10 that occurs when an application provides direct access to objects based on user-supplied input without proper authorization checks. This allows malicious actors to bypass authorization and access resources directly, potentially leading to catastrophic data breaches, regulatory fines under GDPR and HIPAA, and severe reputational damage.
>
> During testing, it was observed that the `/api/v2/invoices/{id}` endpoint allows any unauthenticated attacker to enumerate and download all customer invoices across the entire platform by incrementing the numeric ID parameter. Furthermore, an attacker could leverage this flaw to modify or delete financial records at scale.
>
> **Remediation:** Organizations should adopt a robust, holistic defense-in-depth security posture. Implement strict role-based access control (RBAC), migrate all identifiers to UUIDv4, deploy a Web Application Firewall (WAF) with custom anomaly detection rules, conduct regular security awareness training, and perform quarterly penetration tests.

**After (86 words, 48% shorter, ready to paste into Word):**
> **Medium/High Severity (recalculate CVSS for authenticated read-only vector, e.g., 6.5): Cross-Tenant IDOR on `/api/v2/invoices/{id}`**
>
> **Summary:** An authenticated user in Tenant A can read invoices belonging to Tenant B by changing the numeric `{id}` path parameter on `GET /api/v2/invoices/{id}`. Write and delete methods (`PUT`/`DELETE`) were not tested.
>
> **Evidence:** Sending `GET /api/v2/invoices/1042` with a valid Tenant A bearer token returned `HTTP 200` containing Tenant B invoice data.
>
> **Remediation:** Enforce server-side tenant ownership checks on `/api/v2/invoices/{id}` before returning any record (verify the requested invoice belongs to the authenticated caller's tenant). Optionally replace sequential numeric IDs with UUIDs as defense in depth.

---

## 5. Ship Gate Verdict

```text
Answerable Ship Gate: PASS (profile: finding)
- Tells & bloat remaining: 0 (3 tells + 2 textbook/filler blocks removed)
- Claims triaged: 3 (1 woven with real scope, 2 softened/narrowed, 0 waived, 0 unsupported)
- Grounded specifics: PASS (observed PoC request/response + scoped tenant auth + targeted remediation)
```
