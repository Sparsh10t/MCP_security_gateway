import type { ResponseFilterRule } from "../../policy/types.js";
import { matchToolPattern } from "../../policy/evaluator.js";
import { DEFAULT_RISK_CONFIG, type RiskConfig } from "../risk/riskConfig.js";
import type {
  EnforcementResult,
  GeminiDecisionResult,
  RiskAssessment,
} from "../types/security.types.js";

export interface EnforcePolicyParams {
  toolName: string;
  sanitizedText: string;
  hadRedactions: boolean;
  assessment: RiskAssessment;
  geminiDecision: GeminiDecisionResult;
  responseRule: Required<ResponseFilterRule>;
  riskConfig?: RiskConfig;
}

/**
 * Centralized Policy Enforcement Service:
 * Combines deterministic findings + optional Gemini analysis into ALLOW / REDACT / BLOCK.
 * Never allows Gemini to downgrade a critical deterministic violation or RBAC denial.
 */
export function enforceSecurityPolicy(params: EnforcePolicyParams): EnforcementResult {
  const {
    toolName,
    sanitizedText,
    hadRedactions,
    assessment,
    geminiDecision,
    responseRule,
    riskConfig = DEFAULT_RISK_CONFIG,
  } = params;

  if (assessment.authDenied) {
    return {
      action: "BLOCK",
      reasonCode: "ACCESS_DENIED",
      reason: "Denied by RBAC authorization policy",
      riskAssessment: assessment,
      geminiDecision,
      redacted: false,
    };
  }

  const hasSecret = assessment.findings.some((f) => f.category === "secret");
  const hasCriticalDeterministic =
    assessment.classification === "CRITICAL" ||
    assessment.findings.some(
      (f) =>
        f.severity === "critical" &&
        (f.category === "instruction_override" || f.category === "data_exfiltration")
    );

  // Secret policy
  if (hasSecret && responseRule.secrets === "block") {
    return {
      action: "BLOCK",
      reasonCode: "SECRET_DETECTED_BLOCKED",
      reason: "Blocked due to secret detected in content",
      riskAssessment: assessment,
      geminiDecision,
      redacted: false,
    };
  }

  // Critical deterministic injection/exfiltration -> always block/redact regardless of Gemini
  if (hasCriticalDeterministic) {
    if (responseRule.injection === "block" || assessment.classification === "CRITICAL") {
      return {
        action: "BLOCK",
        reasonCode: "DETERMINISTIC_CRITICAL_BLOCK",
        reason: `Blocked by deterministic policy (score=${assessment.score}, rules=${assessment.findings.map((f) => f.ruleId).join(",")})`,
        riskAssessment: assessment,
        geminiDecision,
        redacted: false,
      };
    }
    if (responseRule.injection === "redact") {
      return {
        action: "REDACT",
        reasonCode: "DETERMINISTIC_REDACTED",
        reason: "Suspicious content redacted by deterministic policy",
        riskAssessment: assessment,
        geminiDecision,
        sanitizedText,
        redacted: true,
      };
    }
  }

  // Case F: Gemini was called, check its outcome and fail-safe rules
  if (geminiDecision.shouldCallGemini && geminiDecision.outcome) {
    const outcome = geminiDecision.outcome;

    if (outcome.status === "completed" && outcome.analysis) {
      if (outcome.analysis.isInjection) {
        if (responseRule.injection === "block" || outcome.analysis.recommendedAction === "block") {
          return {
            action: "BLOCK",
            reasonCode: "GEMINI_INJECTION_BLOCKED",
            reason: `Blocked by Gemini analysis: ${outcome.analysis.reason}`,
            riskAssessment: assessment,
            geminiDecision,
            redacted: false,
          };
        }
        return {
          action: "REDACT",
          reasonCode: "GEMINI_INJECTION_REDACTED",
          reason: `Redacted by Gemini analysis: ${outcome.analysis.reason}`,
          riskAssessment: assessment,
          geminiDecision,
          sanitizedText: `[REDACTED: suspected injection] ${sanitizedText}`,
          redacted: true,
        };
      }
    } else if (outcome.status !== "completed") {
      // Gemini unavailable/timeout -> check fail-closed override for high-risk tools
      const override = riskConfig.overrides.find((o) =>
        matchToolPattern(o.toolPattern, toolName)
      );
      if (override?.failClosedOnGeminiError && assessment.score >= riskConfig.thresholds.mediumMin) {
        return {
          action: "BLOCK",
          reasonCode: "GEMINI_FAIL_CLOSED",
          reason: `High-risk tool blocked because Gemini analysis was ${outcome.status} on suspicious content`,
          riskAssessment: assessment,
          geminiDecision,
          redacted: false,
        };
      }
    }
  }

  // High deterministic risk without Gemini override -> apply safe fallback
  if (assessment.classification === "HIGH" && responseRule.injection === "block") {
    return {
      action: "BLOCK",
      reasonCode: "HIGH_RISK_BLOCKED",
      reason: `Blocked due to high deterministic risk score (${assessment.score})`,
      riskAssessment: assessment,
      geminiDecision,
      redacted: false,
    };
  }

  if (hadRedactions) {
    return {
      action: "REDACT",
      reasonCode: "CONTENT_REDACTED",
      reason: "Sensitive content (secrets/PII) redacted",
      riskAssessment: assessment,
      geminiDecision,
      sanitizedText,
      redacted: true,
    };
  }

  return {
    action: "ALLOW",
    reasonCode: "ALLOWED",
    reason: "Content passed security checks",
    riskAssessment: assessment,
    geminiDecision,
    sanitizedText,
    redacted: false,
  };
}
