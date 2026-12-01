import type { GeminiAnalysisOutcome } from "../../filters/geminiAnalyzer.js";

export type RiskClassification = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export type EnforcementAction = "ALLOW" | "REDACT" | "BLOCK" | "REQUIRE_APPROVAL";

export type DetectorSeverity = "low" | "medium" | "high" | "critical";

export interface DetectorFinding {
  ruleId: string;
  category:
    | "instruction_override"
    | "system_prompt_extraction"
    | "credential_extraction"
    | "security_bypass"
    | "data_exfiltration"
    | "obfuscation"
    | "invisible_unicode"
    | "encoded_payload"
    | "secret"
    | "pii"
    | "validation"
    | "authorization";
  severity: DetectorSeverity;
  confidence: number; // 0.0 to 1.0
  riskPoints: number;
  description: string;
  location?: string;
  snippet?: string; // Never contains raw secrets
}

export interface NormalizedTextResult {
  originalText: string;
  normalizedForMatching: string;
  decodedForInspection: string;
  invisibleCharsCount: number;
  invisibleCharCodePoints: string[];
  base64Candidates: string[];
  hexCandidates: string[];
  normalizedHash: string;
}

export interface RiskAssessment {
  score: number; // 0 to 100
  classification: RiskClassification;
  findings: DetectorFinding[];
  deduplicatedRuleIds: string[];
  authDenied: boolean;
}

export interface GeminiDecisionResult {
  shouldCallGemini: boolean;
  reason:
    | "safe_low_risk"
    | "ambiguous_medium_risk"
    | "ambiguous_high_risk"
    | "deterministic_critical_block"
    | "rbac_denied"
    | "gemini_disabled"
    | "budget_exceeded"
    | "cache_hit";
  sanitizedSnippet?: string;
  outcome?: GeminiAnalysisOutcome;
  fromCache?: boolean;
}

export interface SecurityMetricsSnapshot {
  geminiCalled: number;
  geminiSkipped: number;
  cacheHits: number;
  inflightDedupHits: number;
  budgetBlocked: number;
  estimatedTokens: number;
  estimatedCostUsd: number;
}

export interface EnforcementResult {
  action: EnforcementAction;
  reasonCode: string;
  reason: string;
  riskAssessment: RiskAssessment;
  geminiDecision: GeminiDecisionResult;
  sanitizedText?: string;
  redacted: boolean;
}
