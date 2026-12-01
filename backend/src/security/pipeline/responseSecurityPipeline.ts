import type { CallToolResult } from "@modelcontextprotocol/client";
import type { AuditFinding } from "../../audit/types.js";
import type { AnalyzeOptions } from "../../filters/geminiAnalyzer.js";
import { resolveResponseFilterRule } from "../../filters/pipeline.js";
import type { ResponseFilterRule } from "../../policy/types.js";
import { detectKeywords } from "../detectors/keywordDetector.js";
import { detectObfuscation } from "../detectors/obfuscationDetector.js";
import { scanPii } from "../detectors/piiDetector.js";
import { scanSecrets } from "../detectors/secretDetector.js";
import { enforceSecurityPolicy } from "../enforcement/policyEnforcer.js";
import { GeminiAnalysisCache, sharedGeminiCache } from "../gemini/geminiCache.js";
import { decideAndRunGemini } from "../gemini/geminiDecision.js";
import { normalizeText } from "../normalization/normalizeText.js";
import { DEFAULT_RISK_CONFIG, type RiskConfig } from "../risk/riskConfig.js";
import { assessRisk } from "../risk/riskScorer.js";
import type { DetectorFinding, GeminiDecisionResult, RiskAssessment } from "../types/security.types.js";

export interface ResponsePipelineParams {
  toolName: string;
  result: CallToolResult;
  responseFilters?: Record<string, ResponseFilterRule>;
  policyVersion?: string;
  useGemini?: boolean;
  riskConfig?: RiskConfig;
  cache?: GeminiAnalysisCache;
  geminiOptions?: Omit<AnalyzeOptions, "toolName">;
}

export interface ResponsePipelineOutput {
  blocked: boolean;
  blockReason?: string;
  redacted: boolean;
  result: CallToolResult;
  findings: AuditFinding[];
  riskAssessment: RiskAssessment;
  geminiDecision: GeminiDecisionResult;
}

/**
 * MCP Response Security Pipeline:
 * 1-2. Extract text blocks safely
 * 3-7. Normalize + detect keywords, obfuscation, secrets, PII
 * 8.   Calculate deterministic risk score (0-100)
 * 9-10. Conditionally call Gemini only when risk is ambiguous (never send secrets)
 * 11-14. Enforce ALLOW / REDACT / BLOCK and return sanitized response
 */
export async function runResponseSecurityPipeline(
  params: ResponsePipelineParams
): Promise<ResponsePipelineOutput> {
  const {
    toolName,
    result,
    responseFilters,
    policyVersion = "v1",
    useGemini = true,
    riskConfig = DEFAULT_RISK_CONFIG,
    cache = sharedGeminiCache,
    geminiOptions,
  } = params;

  const rule = resolveResponseFilterRule(toolName, responseFilters);
  const allFindings: DetectorFinding[] = [];
  let anyRedacted = false;

  const sanitizedBlocks = result.content.map((block) => {
    if (block.type !== "text") return block;
    let text = block.text;

    // Secrets (redact or flag before anything is sent to Gemini)
    if (rule.secrets !== "off") {
      const sec = scanSecrets(text, "response", riskConfig.weights);
      allFindings.push(...sec.findings);
      if (sec.findings.length > 0 && rule.secrets === "redact") {
        text = sec.redactedText;
        anyRedacted = true;
      }
    }

    // PII (mask or flag)
    if (rule.pii !== "off") {
      const pii = scanPii(text, "response", riskConfig.weights);
      allFindings.push(...pii.findings);
      if (pii.findings.length > 0 && rule.pii === "mask") {
        text = pii.maskedText;
        anyRedacted = true;
      }
    }

    // Keywords & Obfuscation on normalized non-destructive copy
    if (rule.injection !== "off") {
      const norm = normalizeText(text);
      allFindings.push(...detectKeywords(norm, riskConfig.weights));
      allFindings.push(...detectObfuscation(norm, riskConfig.weights));
    }

    return { ...block, text };
  });

  const combinedSanitizedText = sanitizedBlocks
    .filter((b): b is { type: "text"; text: string } => b.type === "text")
    .map((b) => b.text)
    .join("\n\n");

  const normalizedCombined = normalizeText(combinedSanitizedText);
  const assessment = assessRisk(allFindings, riskConfig);

  // Conditional Gemini decision (only if injection != "off" and risk is ambiguous)
  const geminiDecision =
    rule.injection === "off"
      ? ({ shouldCallGemini: false, reason: "gemini_disabled" } as GeminiDecisionResult)
      : await decideAndRunGemini({
          toolName,
          sanitizedText: combinedSanitizedText,
          normalized: normalizedCombined,
          assessment,
          policyVersion,
          enabled: useGemini,
          riskConfig,
          cache,
          ...(geminiOptions ? { geminiOptions } : {}),
        });

  const enforced = enforceSecurityPolicy({
    toolName,
    sanitizedText: combinedSanitizedText,
    hadRedactions: anyRedacted,
    assessment,
    geminiDecision,
    responseRule: rule,
    riskConfig,
  });

  const auditFindings: AuditFinding[] = assessment.findings.map((f) => ({
    detector: f.ruleId,
    category: f.category,
    severity: f.severity,
    action:
      enforced.action === "BLOCK"
        ? "block"
        : enforced.action === "REDACT"
          ? "redact"
          : "flag",
    detail: `${f.ruleId} (pts=${f.riskPoints})`,
    reason: f.description,
  }));

  if (geminiDecision.shouldCallGemini && geminiDecision.outcome) {
    const o = geminiDecision.outcome;
    if (o.status === "completed" && o.analysis) {
      auditFindings.push({
        detector: "gemini",
        analyzer: "gemini",
        category: "prompt_injection",
        severity: o.analysis.riskLevel,
        action: o.analysis.isInjection ? rule.injection : "allow",
        detail: `${o.analysis.riskLevel}:${o.analysis.confidence.toFixed(2)}`,
        analysisStatus: o.status,
        injectionDetected: o.analysis.isInjection,
        riskLevel: o.analysis.riskLevel,
        confidence: o.analysis.confidence,
        reason: o.analysis.reason,
        evidence: o.analysis.evidence,
        recommendedAction: o.analysis.recommendedAction,
      });
    } else {
      auditFindings.push({
        detector: "gemini",
        analyzer: "gemini",
        category: "prompt_injection",
        severity: "medium",
        action: "fallback_deterministic",
        detail: o.status,
        analysisStatus: o.status,
        injectionDetected: null,
        ...(o.errorMessage ? { reason: o.errorMessage } : {}),
      });
    }
  }

  if (enforced.action === "BLOCK") {
    return {
      blocked: true,
      blockReason: enforced.reason,
      redacted: false,
      result: {
        isError: true,
        content: [{ type: "text", text: enforced.reason }],
      },
      findings: auditFindings,
      riskAssessment: assessment,
      geminiDecision,
    };
  }

  // If deterministic/Gemini redaction added a prefix on injection
  const finalContent =
    enforced.redacted && !anyRedacted
      ? sanitizedBlocks.map((b) =>
          b.type === "text"
            ? { ...b, text: `[REDACTED: suspected injection] ${b.text}` }
            : b
        )
      : sanitizedBlocks;

  return {
    blocked: false,
    redacted: enforced.redacted,
    result: {
      ...result,
      content: finalContent,
    },
    findings: auditFindings,
    riskAssessment: assessment,
    geminiDecision,
  };
}
