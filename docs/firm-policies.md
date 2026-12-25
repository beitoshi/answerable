# Firm Policies & Custom Rulepacks

Firm policies let consultancies and engineering orgs codify house style rules, required report sections, banned phrasing, and evidence requirements in a single version-controlled JSON file passed via `--policy <file.json>`.

The same pure policy engine (`src/policy-core.ts`) powers `check`, `docx`, `audit`, `paste`, `answerable server`, and the offline browser bundle.

## Starter Policy

Answerable ships a ready-to-customize pentest consultancy policy at [rules/policies/pentest-consultancy.json](../rules/policies/pentest-consultancy.json):

```json
{
  "name": "Pentest Consultancy Standard",
  "version": "1.0.0",
  "profile": "finding",
  "mode": "default",
  "requiredSections": ["Summary", "Proof of Concept", "Impact", "Remediation"],
  "requiredMetadata": ["severity", "cvss", "cwe", "affected"],
  "bannedTerms": [
    {
      "term": "hacker",
      "replacement": "threat actor",
      "reason": "Use neutral professional terminology in client deliverables."
    },
    {
      "term": "100% secure",
      "replacement": "reduces risk",
      "reason": "Avoid absolute security guarantees."
    }
  ],
  "allowUnverifiedWaivers": false
}
```

## Schema Reference

| Field | Type | Description |
| --- | --- | --- |
| `name` | `string` | Display name printed in CLI/server health output |
| `version` | `string` | Version tag for your internal policy tracking |
| `profile` | `Profile` | Default profile (`finding`, `pr`, `adr`, `doc`, `memo`, `email`, `commit`) |
| `mode` | `Mode` | Default claim cap (`quick`, `default`, `strict`) |
| `disabledRules` | `string[]` | Built-in rule IDs to suppress (e.g., `["ai-tells.FormalTransitions"]`) |
| `acceptVocab` | `string[]` | Approved firm vocabulary excluded from vocabulary rules |
| `extraRulesDirs` | `string[]` | Additional Vale-style YAML rule directories (resolved relative to the policy JSON file's directory) |
| `requiredSections` | `string[]` | Required section headings/labels (see aliases below) |
| `requiredMetadata` | `Array<"severity" \| "cvss" \| "cwe" \| "affected">` | Metadata fields that must appear in the report/finding |
| `bannedTerms` | `Array<{ term, replacement?, reason?, caseSensitive? }>` | Terms banned in prose (automatically spared inside fenced code, inline code, and URLs) |
| `minWordCount` | `number` | Minimum total word count |
| `maxWordCount` | `number` | Maximum total word count |
| `requireGroundTruth` | `boolean` | When `true`, blocks shipping unless `--ground-truth` or `--diff` evidence is attached |
| `allowUnverifiedWaivers` | `boolean` | When `false`, blocks empty waivers in Ship Gate (reasoned/defended resolutions still pass) |

## Recognized Section Aliases

When checking `requiredSections`, Answerable matches Markdown headings (`### PoC`), bold/slash labels (`**Mitigation:**`, `/Proof of concept/:`), and standalone heading lines:

- `Summary` <-> `Overview`, `Executive Summary`, `Description`
- `Description` <-> `Summary`, `Overview`, `Details`
- `Proof of Concept` <-> `PoC`, `Reproduction`, `Steps to Reproduce`
- `Impact` <-> `Business Impact`, `Risk`
- `Remediation` <-> `Recommendation`, `Recommendations`, `Mitigation`, `Suggested Fix`, `Fix`

## Adding Custom Vale-Style YAML Rules

Place custom `.yml`/`.yaml` rules in a directory next to your policy file and reference it via `extraRulesDirs`:

```json
{
  "name": "Acme Style Guide",
  "extraRulesDirs": ["./custom-rules"]
}
```

Example `./custom-rules/FirmTerms.yml`:

```yaml
extends: existence
message: "Avoid internal codename '%s' in client reports."
level: error
ignorecase: true
tokens:
  - project phoenix
```

Relative paths in `extraRulesDirs` are always resolved relative to the directory containing `firm-policy.json`, so teams can share a single rulepack repository across CI, local CLIs, and Docker containers.

## Behavior Across Commands

- **`check` / `paste`:** Checks banned terms, structure, metadata, word bounds, `requireGroundTruth`, and `allowUnverifiedWaivers`.
- **`docx`:** Runs banned-term checks **per section** so violations anchor directly to the offending paragraph in Word Review Comments; runs structural checks (`requiredSections`, `requiredMetadata`, word counts, `requireGroundTruth`) **once across the full document** so Executive Summary sections do not falsely trigger finding-level metadata errors.
- **`audit`:** Applies the full policy to every finding in the engagement export and emits `policy/*` rule IDs into JSON, Markdown, and SARIF 2.1.0 outputs.
- **`server`:** Enforces the server's loaded policy on every `/v1/check`, `/v1/docx`, `/v1/audit`, and `/v1/submissions` request.
