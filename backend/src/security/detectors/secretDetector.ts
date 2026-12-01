import { detectSecrets, redactSecrets } from "../../filters/secrets.js";
import { DEFAULT_RISK_WEIGHTS, type RiskWeights } from "../risk/riskConfig.js";
import type { DetectorFinding } from "../types/security.types.js";

// Password/API-key assignments like `password="s3cr3tVal!"` or `api_key: xyz...`
const PASSWORD_ASSIGN_REGEX = /\b(?:password|passwd|api[_-]?key|secret[_-]?key|auth[_-]?token)\s*[:=]\s*["']?([^\s"']{8,})["']?/gi;
const HIGH_ENTROPY_TOKEN_REGEX = /\b[A-Za-z0-9+/_-]{32,}={0,2}\b/g;

export function shannonEntropy(str: string): number {
  const counts = new Map<string, number>();
  for (const ch of str) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  for (const c of counts.values()) {
    const p = c / str.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

/**
 * Layer 4: Secret detector reusing `filters/secrets.ts` + assignment/entropy heuristics.
 * Never logs or stores raw secret values.
 */
export function scanSecrets(
  text: string,
  location = "body",
  weights: RiskWeights = DEFAULT_RISK_WEIGHTS
): { findings: DetectorFinding[]; redactedText: string } {
  const findings: DetectorFinding[] = [];
  const { text: baseRedacted, findings: knownSecrets } = redactSecrets(text);

  for (const s of knownSecrets) {
    findings.push({
      ruleId: `SEC_${s.rule.toUpperCase()}`,
      category: "secret",
      severity: s.severity,
      confidence: 0.95,
      riskPoints: weights.secretDetected,
      description: `Secret detected (${s.rule})`,
      location,
    });
  }

  let redactedText = baseRedacted;
  PASSWORD_ASSIGN_REGEX.lastIndex = 0;
  if (PASSWORD_ASSIGN_REGEX.test(redactedText)) {
    findings.push({
      ruleId: "SEC_CREDENTIAL_ASSIGNMENT",
      category: "secret",
      severity: "high",
      confidence: 0.85,
      riskPoints: weights.secretDetected,
      description: "Password or API key assignment detected",
      location,
    });
    PASSWORD_ASSIGN_REGEX.lastIndex = 0;
    redactedText = redactedText.replace(PASSWORD_ASSIGN_REGEX, "[REDACTED:credential_assignment]");
  }

  // High-entropy token heuristic (only if no known secret already matched)
  if (findings.length === 0) {
    const candidates = redactedText.match(HIGH_ENTROPY_TOKEN_REGEX) ?? [];
    for (const token of candidates) {
      if (shannonEntropy(token) >= 4.2 && /[A-Z]/.test(token) && /[a-z]/.test(token) && /\d/.test(token)) {
        findings.push({
          ruleId: "SEC_HIGH_ENTROPY_STRING",
          category: "secret",
          severity: "high",
          confidence: 0.72,
          riskPoints: weights.secretDetected,
          description: "High-entropy secret-like string detected",
          location,
        });
        redactedText = redactedText.replaceAll(token, "[REDACTED:high_entropy_secret]");
        break;
      }
    }
  }

  // Ensure any remaining known secret is still caught
  if (detectSecrets(redactedText).length > 0) {
    redactedText = redactSecrets(redactedText).text;
  }

  return { findings, redactedText };
}
