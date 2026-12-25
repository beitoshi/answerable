export type Profile = 'pr' | 'adr' | 'doc' | 'finding' | 'memo' | 'email' | 'commit';

export type Mode = 'quick' | 'default' | 'strict';

export type ResolutionType = 'woven' | 'recorded' | 'softened' | 'waived';

export type LlmProvider = 'ollama' | 'openai' | 'anthropic' | 'gemini' | 'none';

export interface LlmConfig {
  provider: LlmProvider;
  model?: string;
  apiKey?: string;
  baseUrl?: string;
  timeoutMs?: number;
}

export interface TellMatch {
  rule: string;
  category: 'vocabulary' | 'formula' | 'filler' | 'structure';
  match: string;
  message: string;
  suggestion?: string;
  line: number;
  column: number;
  offset: number;
  length: number;
}

export interface BloatMatch {
  rule: string;
  match: string;
  sentence: string;
  message: string;
  line: number;
  column: number;
  offset: number;
  length: number;
}

export interface Claim {
  id: string;
  text: string;
  category: 'metric' | 'scope' | 'causal' | 'remediation' | 'assertion';
  priority: number;
  question: string;
  suggestions: string[];
  quickRewrites?: Array<{ label: string; text: string }>;
  line: number;
  offset?: number;
  diffMismatch?: boolean;
  groundTruthMismatch?: boolean;
  missingEntities?: string[];
  cachedResolution?: ClaimResolution;
}

export interface ClaimResolution {
  claimId: string;
  claimText: string;
  resolution: ResolutionType;
  answer: string;
  reason?: string;
  updatedText?: string;
  fromReceipt?: boolean;
}

export interface DefenseReceipt {
  draftHash: string;
  profile: Profile;
  ruleVersion: string;
  timestamp: string;
  claims: Record<string, {
    resolution: ResolutionType;
    timestamp: string;
  }>;
}

export interface ClarityIssue {
  rule: 'clarity.RunOnSentence' | 'clarity.DenseParagraph' | 'clarity.AbstractFog' | 'clarity.RedundantEcho';
  match: string;
  sentence: string;
  message: string;
  hint?: string;
  canCut?: boolean;
  line: number;
  offset: number;
}

export interface ClarityMetrics {
  sentenceCount: number;
  avgSentenceWords: number;
  longestSentenceWords: number;
  longestSentenceText: string;
  readingTimeSeconds: number;
}

export interface ClarityReport {
  metrics: ClarityMetrics;
  issues: ClarityIssue[];
}

export interface EngagementScope {
  clientName?: string;
  allowedDomains?: string[];
  allowedCidrs?: string[];
  allowedAwsAccounts?: string[];
  forbiddenClients?: string[];
}

export interface ScopeSecurityFinding {
  id: string;
  category: 'cross_client_leak' | 'out_of_scope_asset' | 'unredacted_secret';
  severity: 'critical' | 'high';
  match: string;
  redactedPreview: string;
  message: string;
  line: number;
  offset: number;
  length: number;
  canRedact?: boolean;
  redactedReplacement?: string;
}

export interface FirmBannedTerm {
  term: string;
  replacement?: string;
  reason?: string;
  caseSensitive?: boolean;
}

export interface FirmPolicy {
  name?: string;
  version?: string;
  profile?: Profile;
  mode?: Mode;
  disabledRules?: string[];
  acceptVocab?: string[];
  extraRulesDirs?: string[];
  requiredSections?: string[];
  requiredMetadata?: Array<'severity' | 'cvss' | 'cwe' | 'affected'>;
  bannedTerms?: FirmBannedTerm[];
  maxWordCount?: number;
  minWordCount?: number;
  allowUnverifiedWaivers?: boolean;
  requireGroundTruth?: boolean;
}

export interface PolicyViolation {
  ruleId: string;
  severity: 'error' | 'warning';
  message: string;
  match?: string;
  suggestion?: string;
  line?: number;
  offset?: number;
}

export interface ShipGateReport {
  passed: boolean;
  profile: Profile;
  tellsRemaining: number;
  tellsFixed: number;
  bloatRemaining: number;
  bloatFixed: number;
  claimsTriaged: number;
  counts: {
    woven: number;
    recorded: number;
    softened: number;
    waived: number;
    unsupported: number;
  };
  groundedSpecifics: {
    passed: boolean;
    detail: string;
  };
  claimStatuses?: Record<string, { valid: boolean; reason?: string }>;
  unverifiedWaivers?: number;
  scopeFindingsRemaining?: number;
  policyViolationsRemaining?: number;
  gateStatus?: 'pass_defended' | 'pass_waived' | 'fail';
  clarityRemaining?: number;
  clarityMetrics?: ClarityMetrics;
  receiptHash?: string;
}

export interface AnalysisResult {
  profile: Profile;
  mode: Mode;
  draftHash: string;
  wordCount: number;
  bloatWordCount: number;
  bloatPercent: number;
  tells: TellMatch[];
  bloat: BloatMatch[];
  claims: Claim[];
  groundedSpecifics: {
    passed: boolean;
    detail: string;
  };
  clarity?: ClarityReport;
  scopeFindings?: ScopeSecurityFinding[];
  policyViolations?: PolicyViolation[];
  groundTruthUsed?: boolean;
  evidenceSummary?: string;
  truncatedClaims?: number;
  llmWarning?: string;
}
