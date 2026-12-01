import type { AuditFinding } from "../../audit/types.js";
import type { Identity } from "../../auth/identity.js";
import type { AnalyzeOptions } from "../../filters/geminiAnalyzer.js";
import type { UpstreamManager } from "../../mcp/upstreamManager.js";
import type { ArgumentPolicyEngine } from "../../policy/argumentPolicy.js";
import type { PolicyEngine } from "../../policy/evaluator.js";
import type { InMemoryRateLimiter } from "../../ratelimit/tokenBucket.js";
import { detectKeywords } from "../detectors/keywordDetector.js";
import { detectObfuscation } from "../detectors/obfuscationDetector.js";
import { scanSecrets } from "../detectors/secretDetector.js";
import { enforceSecurityPolicy } from "../enforcement/policyEnforcer.js";
import { GeminiAnalysisCache, sharedGeminiCache } from "../gemini/geminiCache.js";
import { decideAndRunGemini } from "../gemini/geminiDecision.js";
import { normalizeText } from "../normalization/normalizeText.js";
import { DEFAULT_RISK_CONFIG, type RiskConfig } from "../risk/riskConfig.js";
import { assessRisk } from "../risk/riskScorer.js";
import type { DetectorFinding, GeminiDecisionResult, RiskAssessment } from "../types/security.types.js";
import { validateToolArguments } from "../validation/argumentValidator.js";
import { checkToolAvailability } from "../validation/toolAvailability.js";

function flattenStrings(value: unknown, pathPrefix: string, out: Array<{ arg: string; text: string }>): void {
  if (typeof value === "string") {
    out.push({ arg: pathPrefix, text: value });
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((item, idx) => flattenStrings(item, `${pathPrefix}[${idx}]`, out));
    return;
  }
  if (value !== null && typeof value === "object") {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      flattenStrings(v, `${pathPrefix}.${k}`, out);
    }
  }
}

export interface RequestPipelineInput {
  identity: Identity;
  toolName: string;
  args?: Record<string, unknown>;
  policyEngine?: PolicyEngine;
  upstreamManager?: Pick<UpstreamManager, "getToolEntry" | "getStatuses">;
  rateLimiter?: InMemoryRateLimiter;
  argumentPolicyEngine?: ArgumentPolicyEngine;
  policyVersion?: string;
  useGemini?: boolean;
  riskConfig?: RiskConfig;
  cache?: GeminiAnalysisCache;
  geminiOptions?: Omit<AnalyzeOptions, "toolName">;
}

export interface RequestPipelineOutput {
  allowed: boolean;
  requiresApproval?: boolean;
  reasonCode: string;
  reason: string;
  riskAssessment: RiskAssessment;
  geminiDecision: GeminiDecisionResult;
  findings: AuditFinding[];
}

/**
 * Incoming Request Security Pipeline:
 * 1-3. RBAC check (never calls Gemini)
 * 4.   Tool availability & enabled upstream check
 * 5.   Argument schema & argument-level policy validation
 * 6.   Rate limiting
 * 7.   Secret detection in arguments (never sends secrets to Gemini)
 * 8.   Normalization + keyword + obfuscation + risk scoring
 * 9.   Conditional Gemini analysis (only if ambiguous) + final enforcement
 */
export async function runRequestSecurityPipeline(
  input: RequestPipelineInput
): Promise<RequestPipelineOutput> {
  const {
    identity,
    toolName,
    args,
    policyEngine,
    upstreamManager,
    rateLimiter,
    argumentPolicyEngine,
    policyVersion = "v1",
    useGemini = true,
    riskConfig = DEFAULT_RISK_CONFIG,
    cache = sharedGeminiCache,
    geminiOptions,
  } = input;

  // 1-3. RBAC Authorization (deterministic, before everything else)
  let rateLimitPerMinute: number | undefined;
  if (policyEngine) {
    const rbac = policyEngine.evaluateToolCall(identity, toolName, args);
    rateLimitPerMinute = rbac.rateLimitPerMinute;
    if (rbac.effect === "require_approval") {
      return {
        allowed: false,
        requiresApproval: true,
        reasonCode: rbac.reasonCode,
        reason: rbac.reason,
        riskAssessment: assessRisk([], riskConfig),
        geminiDecision: { shouldCallGemini: false, reason: "rbac_denied" },
        findings: [],
      };
    }
    if (!rbac.allowed) {
      cache.recordSkipped();
      const authFinding: DetectorFinding = {
        ruleId: "RBAC_DENIED",
        category: "authorization",
        severity: "high",
        confidence: 1.0,
        riskPoints: riskConfig.weights.unauthorizedAccess,
        description: rbac.reason,
      };
      return {
        allowed: false,
        reasonCode: rbac.reasonCode,
        reason: rbac.reason,
        riskAssessment: assessRisk([authFinding], riskConfig),
        geminiDecision: { shouldCallGemini: false, reason: "rbac_denied" },
        findings: [],
      };
    }
  }

  // 4. Tool Availability & Registration Validation
  let registeredTool;
  if (upstreamManager) {
    const avail = checkToolAvailability(upstreamManager, toolName);
    if (!avail.available) {
      cache.recordSkipped();
      return {
        allowed: false,
        reasonCode: avail.reasonCode ?? "UNKNOWN_TOOL",
        reason: avail.reason ?? "Tool unavailable",
        riskAssessment: assessRisk([], riskConfig),
        geminiDecision: { shouldCallGemini: false, reason: "safe_low_risk" },
        findings: [],
      };
    }
    registeredTool = avail.tool;
  }

  // 5. Tool Argument Schema & Argument-Level Policy Validation
  const validation = validateToolArguments({
    ...(registeredTool ? { tool: registeredTool } : {}),
    toolName,
    identity,
    ...(args !== undefined ? { args } : {}),
    ...(argumentPolicyEngine ? { argumentPolicyEngine } : {}),
  });
  if (!validation.valid) {
    cache.recordSkipped();
    return {
      allowed: false,
      reasonCode: validation.reasonCode ?? "ARG_POLICY_VIOLATION",
      reason: validation.reason ?? "Invalid arguments",
      riskAssessment: assessRisk(validation.findings, riskConfig),
      geminiDecision: { shouldCallGemini: false, reason: "safe_low_risk" },
      findings: validation.findings.map((f) => ({
        detector: "validator.v1",
        category: f.category,
        severity: f.severity,
        action: "deny",
        detail: f.ruleId,
        reason: f.description,
      })),
    };
  }

  // 6. Rate Limiting
  if (rateLimiter) {
    const rate = rateLimiter.consume(identity.userId, toolName, rateLimitPerMinute);
    if (!rate.allowed) {
      cache.recordSkipped();
      return {
        allowed: false,
        reasonCode: "RATE_LIMITED",
        reason: `Rate limit exceeded for "${toolName}". Retry after ${rate.retryAfterSeconds}s.`,
        riskAssessment: assessRisk([], riskConfig),
        geminiDecision: { shouldCallGemini: false, reason: "safe_low_risk" },
        findings: [],
      };
    }
  }

  // 7. Extract & scan argument strings for secrets, keywords, and obfuscation
  const strings: Array<{ arg: string; text: string }> = [];
  if (args) {
    for (const [k, v] of Object.entries(args)) {
      flattenStrings(v, k, strings);
    }
  }

  const allFindings: DetectorFinding[] = [...validation.findings];
  const sanitizedParts: string[] = [];

  for (const item of strings) {
    const sec = scanSecrets(item.text, item.arg, riskConfig.weights);
    allFindings.push(...sec.findings);
    sanitizedParts.push(`${item.arg}: ${sec.redactedText}`);
  }

  const combinedSanitized = sanitizedParts.join("\n");
  const normalized = normalizeText(combinedSanitized);

  if (combinedSanitized.trim().length >= 12) {
    allFindings.push(...detectKeywords(normalized, riskConfig.weights));
    allFindings.push(...detectObfuscation(normalized, riskConfig.weights));
  }

  const assessment = assessRisk(allFindings, riskConfig);

  // If a secret was found in arguments, block immediately without sending it to Gemini
  const secretFinding = assessment.findings.find((f) => f.category === "secret");
  if (secretFinding) {
    cache.recordSkipped();
    return {
      allowed: false,
      reasonCode: "SECRET_IN_ARGUMENTS",
      reason: `Secret detected in tool arguments (${secretFinding.location ?? "arg"})`,
      riskAssessment: assessment,
      geminiDecision: { shouldCallGemini: false, reason: "deterministic_critical_block" },
      findings: assessment.findings.map((f) => ({
        detector: "secrets.v1",
        category: "secret_in_arg",
        severity: f.severity,
        action: "deny",
        detail: `${f.location ?? "arg"}:${f.ruleId}`,
      })),
    };
  }

  // 8-9. Conditional Gemini Analysis (only if risk is ambiguous)
  const geminiDecision = await decideAndRunGemini({
    toolName: `${toolName}:args`,
    sanitizedText: combinedSanitized,
    normalized,
    assessment,
    policyVersion,
    enabled: useGemini,
    riskConfig,
    cache,
    ...(geminiOptions ? { geminiOptions } : {}),
  });

  const enforced = enforceSecurityPolicy({
    toolName,
    sanitizedText: combinedSanitized,
    hadRedactions: false,
    assessment,
    geminiDecision,
    responseRule: { pii: "mask", secrets: "block", injection: "block" },
    riskConfig,
  });

  const auditFindings: AuditFinding[] = assessment.findings.map((f) => ({
    detector: f.ruleId,
    category: f.category,
    severity: f.severity,
    action: enforced.action === "BLOCK" ? "deny" : "flag",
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
        action: o.analysis.isInjection ? "deny" : "allow",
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
      allowed: false,
      reasonCode: "PROMPT_INJECTION_IN_ARGUMENTS",
      reason: enforced.reason,
      riskAssessment: assessment,
      geminiDecision,
      findings: auditFindings,
    };
  }

  return {
    allowed: true,
    reasonCode: "ALLOWED",
    reason: "Request passed security pipeline",
    riskAssessment: assessment,
    geminiDecision,
    findings: auditFindings,
  };
}
