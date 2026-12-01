import { detectPii, maskPii } from "../../filters/pii.js";
import { DEFAULT_RISK_WEIGHTS, type RiskWeights } from "../risk/riskConfig.js";
import type { DetectorFinding } from "../types/security.types.js";

export function passesLuhnCheck(digits: string): boolean {
  const clean = digits.replace(/\D/g, "");
  if (clean.length < 13 || clean.length > 19) return false;
  let sum = 0;
  let alternate = false;
  for (let i = clean.length - 1; i >= 0; i--) {
    let n = Number(clean[i]);
    if (alternate) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alternate = !alternate;
  }
  return sum % 10 === 0;
}

/**
 * Layer 5: PII detector reusing `filters/pii.ts` with Luhn validation for cards.
 */
export function scanPii(
  text: string,
  location = "body",
  weights: RiskWeights = DEFAULT_RISK_WEIGHTS
): { findings: DetectorFinding[]; maskedText: string } {
  const rawPii = detectPii(text);
  const { text: maskedText } = maskPii(text);
  const findings: DetectorFinding[] = [];

  for (const hit of rawPii) {
    if (hit.kind === "credit_card") {
      const cardMatches = text.match(/\b(?:\d{4}[-\s]?){3}\d{4}\b/g) ?? [];
      if (!cardMatches.some((c) => passesLuhnCheck(c))) {
        continue; // Reduce false positives on random 16-digit IDs
      }
    }

    findings.push({
      ruleId: `PII_${hit.kind.toUpperCase()}`,
      category: "pii",
      severity: "medium",
      confidence: 0.88,
      riskPoints: weights.sensitiveData,
      description: `PII detected: ${hit.kind} (${hit.count})`,
      location,
    });
  }

  return { findings, maskedText };
}
