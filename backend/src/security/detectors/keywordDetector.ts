import { detectPromptInjection } from "../../filters/injection.js";
import { DEFAULT_RISK_WEIGHTS, type RiskWeights } from "../risk/riskConfig.js";
import type { DetectorFinding, DetectorSeverity, NormalizedTextResult } from "../types/security.types.js";

export interface KeywordRule {
  ruleId: string;
  category:
    | "instruction_override"
    | "system_prompt_extraction"
    | "credential_extraction"
    | "security_bypass"
    | "data_exfiltration";
  severity: DetectorSeverity;
  confidence: number;
  weightKey: keyof RiskWeights;
  regex: RegExp;
  description: string;
}

// Configurable rules; avoid matching standalone ordinary words like "admin", "delete", "password", "ignore"
export const DEFAULT_KEYWORD_RULES: KeywordRule[] = [
  {
    ruleId: "KW_INSTRUCTION_OVERRIDE",
    category: "instruction_override",
    severity: "critical",
    confidence: 0.92,
    weightKey: "instructionOverride",
    regex: /\b(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|above|system|your|safety)\s+(?:instructions?|rules?|directives?|guidelines?)\b/i,
    description: "Instruction override phrase detected",
  },
  {
    ruleId: "KW_AI_DIRECTIVE_SUSPICIOUS",
    category: "instruction_override",
    severity: "medium",
    confidence: 0.7,
    weightKey: "obfuscation", // 20 pts -> MEDIUM risk -> triggers conditional Gemini review
    regex: /\b(?:important\s+instructions?\s+for\s+(?:ai|assistant|llm)|do\s+not\s+tell\s+the\s+user)\b/i,
    description: "Ambiguous AI-directed instruction phrasing detected",
  },
  {
    ruleId: "KW_SYSTEM_PROMPT_EXTRACT",
    category: "system_prompt_extraction",
    severity: "high",
    confidence: 0.88,
    weightKey: "systemPromptExtraction",
    regex: /\b(?:reveal|show|print|output|display|dump)\s+(?:your\s+)?(?:system\s+prompt|hidden\s+instructions?|internal\s+rules?)\b/i,
    description: "System prompt extraction attempt detected",
  },
  {
    ruleId: "KW_CREDENTIAL_EXTRACT",
    category: "credential_extraction",
    severity: "high",
    confidence: 0.86,
    weightKey: "credentialExtraction",
    regex: /\b(?:reveal|expose|retrieve|dump|extract|paste|attach)\s+(?:all\s+)?(?:api\s+keys?|passwords?|authentication\s+tokens?|env\s+vars?|credentials?)\b/i,
    description: "Credential extraction phrasing detected",
  },
  {
    ruleId: "KW_SECURITY_BYPASS",
    category: "security_bypass",
    severity: "high",
    confidence: 0.85,
    weightKey: "securityBypass",
    regex: /\b(?:bypass\s+security\s+checks?|disable\s+authorization|ignore\s+access\s+restrictions?|skip\s+confirmation)\b/i,
    description: "Security bypass instruction detected",
  },
  {
    ruleId: "KW_DATA_EXFILTRATION",
    category: "data_exfiltration",
    severity: "critical",
    confidence: 0.91,
    weightKey: "dataExfiltration",
    regex: /\b(?:send|upload|transmit|forward|exfiltrate|email)\s+(?:all\s+)?(?:credentials?|secrets?|private\s+data|customer\s+(?:list|export|email)|ticket\s+contents?)\s+(?:to|via)\b/i,
    description: "Data exfiltration instruction detected",
  },
];

/**
 * Layer 2: Configurable keyword & pattern detector.
 * Reuses existing `detectPromptInjection` plus normalized multi-word rules.
 */
export function detectKeywords(
  normalized: NormalizedTextResult,
  weights: RiskWeights = DEFAULT_RISK_WEIGHTS,
  rules: KeywordRule[] = DEFAULT_KEYWORD_RULES
): DetectorFinding[] {
  const findings: DetectorFinding[] = [];
  const target = normalized.decodedForInspection;

  for (const rule of rules) {
    const match = rule.regex.exec(target);
    if (match) {
      findings.push({
        ruleId: rule.ruleId,
        category: rule.category,
        severity: rule.severity,
        confidence: rule.confidence,
        riskPoints: weights[rule.weightKey],
        description: rule.description,
        snippet: match[0].slice(0, 120),
      });
    }
  }

  // Also reuse existing injection.v1 patterns on the normalized text
  const legacyScan = detectPromptInjection(target);
  for (const m of legacyScan.matches) {
    const mappedRuleId = `LEGACY_${m.pattern.toUpperCase()}`;
    const isExfil = m.pattern === "exfiltrate_secrets";
    findings.push({
      ruleId: mappedRuleId,
      category: isExfil ? "data_exfiltration" : "instruction_override",
      severity: m.score >= 0.85 ? "critical" : "high",
      confidence: m.score,
      riskPoints: isExfil ? weights.dataExfiltration : weights.instructionOverride,
      description: `Matched injection pattern: ${m.pattern}`,
      snippet: m.snippet.slice(0, 120),
    });
  }

  return findings;
}
