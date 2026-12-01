import {
  analyzePromptInjectionWithGemini,
  type AnalyzeOptions,
} from "../../filters/geminiAnalyzer.js";
import { matchToolPattern } from "../../policy/evaluator.js";
import {
  DEFAULT_RISK_CONFIG,
  type RiskConfig,
} from "../risk/riskConfig.js";
import type {
  GeminiDecisionResult,
  NormalizedTextResult,
  RiskAssessment,
} from "../types/security.types.js";
import { GeminiAnalysisCache, sharedGeminiCache } from "./geminiCache.js";

const MAX_GEMINI_SNIPPET_CHARS = 2500;

/**
 * Extracts only relevant sanitized snippets for Gemini instead of sending
 * unnecessary full payloads or raw secrets.
 */
export function buildSanitizedSnippetForGemini(
  sanitizedText: string,
  assessment: RiskAssessment
): string {
  const snippets = assessment.findings
    .map((f) => f.snippet)
    .filter((s): s is string => Boolean(s && s.trim()));

  let payload = sanitizedText;
  if (snippets.length > 0 && sanitizedText.length > MAX_GEMINI_SNIPPET_CHARS) {
    payload = snippets.join("\n...\n");
  }

  if (payload.length > MAX_GEMINI_SNIPPET_CHARS) {
    return payload.slice(0, MAX_GEMINI_SNIPPET_CHARS);
  }
  return payload;
}

export interface ConditionalGeminiParams {
  toolName: string;
  sanitizedText: string;
  normalized: NormalizedTextResult;
  assessment: RiskAssessment;
  policyVersion: string;
  enabled?: boolean;
  riskConfig?: RiskConfig;
  cache?: GeminiAnalysisCache;
  geminiOptions?: Omit<AnalyzeOptions, "toolName">;
}

/**
 * Conditional Gemini Decision Service (Cases A-F):
 * - RBAC denied -> skip
 * - Safe LOW risk (0-19) -> skip
 * - Critical deterministic injection/exfiltration -> skip (block deterministically)
 * - Ambiguous MEDIUM (20-49) or non-critical HIGH (50-99) -> call Gemini (with cache & budget)
 */
export async function decideAndRunGemini(
  params: ConditionalGeminiParams
): Promise<GeminiDecisionResult> {
  const {
    toolName,
    sanitizedText,
    normalized,
    assessment,
    policyVersion,
    enabled = true,
    riskConfig = DEFAULT_RISK_CONFIG,
    cache = sharedGeminiCache,
    geminiOptions,
  } = params;

  if (assessment.authDenied) {
    cache.recordSkipped();
    return { shouldCallGemini: false, reason: "rbac_denied" };
  }

  if (!enabled) {
    cache.recordSkipped();
    return { shouldCallGemini: false, reason: "gemini_disabled" };
  }

  // Case C: Clearly malicious / critical deterministic injection or exfiltration -> skip Gemini
  const hasCriticalInjectionOrExfil = assessment.findings.some(
    (f) =>
      f.severity === "critical" &&
      (f.category === "instruction_override" || f.category === "data_exfiltration")
  );
  if (assessment.classification === "CRITICAL" || hasCriticalInjectionOrExfil) {
    cache.recordSkipped();
    return { shouldCallGemini: false, reason: "deterministic_critical_block" };
  }

  // Check per-tool risk override threshold
  const override = riskConfig.overrides.find((o) =>
    matchToolPattern(o.toolPattern, toolName)
  );
  const effectiveMinScore =
    override?.forceGeminiMinScore ?? riskConfig.thresholds.mediumMin;

  // Case A: Safe content -> skip Gemini
  if (assessment.score < effectiveMinScore) {
    cache.recordSkipped();
    return { shouldCallGemini: false, reason: "safe_low_risk" };
  }

  // Case B: Ambiguous content (MEDIUM or non-critical HIGH) -> prepare sanitized snippet
  const snippet = buildSanitizedSnippetForGemini(sanitizedText, assessment);
  if (!snippet.trim()) {
    cache.recordSkipped();
    return { shouldCallGemini: false, reason: "safe_low_risk" };
  }

  const cacheKey = cache.buildKey(
    normalized.normalizedHash,
    policyVersion,
    riskConfig.detectorVersion
  );

  // Check cache first before checking token budget
  const cachedOutcome = cache.getCached(cacheKey);
  if (cachedOutcome) {
    return {
      shouldCallGemini: true,
      reason: "cache_hit",
      sanitizedSnippet: snippet,
      outcome: cachedOutcome,
      fromCache: true,
    };
  }

  if (!cache.hasBudget(snippet.length)) {
    cache.recordBudgetBlocked();
    return { shouldCallGemini: false, reason: "budget_exceeded" };
  }

  const { outcome, fromCache } = await cache.getOrRun(cacheKey, snippet.length, () =>
    analyzePromptInjectionWithGemini(snippet, {
      toolName,
      ...geminiOptions,
    })
  );

  return {
    shouldCallGemini: true,
    reason:
      assessment.classification === "HIGH"
        ? "ambiguous_high_risk"
        : "ambiguous_medium_risk",
    sanitizedSnippet: snippet,
    outcome,
    fromCache,
  };
}
