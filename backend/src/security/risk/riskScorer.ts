import {
  classifyRiskScore,
  DEFAULT_RISK_CONFIG,
  type RiskConfig,
} from "./riskConfig.js";
import type { DetectorFinding, RiskAssessment } from "../types/security.types.js";

/**
 * Layer 8: Deterministic Risk Scoring Engine.
 * - Deduplicates related findings (same ruleId or same category) so duplicate regex hits don't inflate score blindly.
 * - Keeps authorization failures separate from prompt-injection scores.
 * - Caps final score at 100.
 */
export function assessRisk(
  findings: DetectorFinding[],
  config: RiskConfig = DEFAULT_RISK_CONFIG
): RiskAssessment {
  const authDenied = findings.some((f) => f.category === "authorization");
  const contentFindings = findings.filter((f) => f.category !== "authorization");

  // Deduplicate by (ruleId) and keep the highest-scoring finding per category group
  const bestByRule = new Map<string, DetectorFinding>();
  for (const f of contentFindings) {
    const existing = bestByRule.get(f.ruleId);
    if (!existing || f.riskPoints > existing.riskPoints) {
      bestByRule.set(f.ruleId, f);
    }
  }

  // Also avoid double-counting legacy + v2 rules in the exact same category
  const bestByCategory = new Map<string, DetectorFinding>();
  const deduplicatedRuleIds: string[] = [];

  for (const f of bestByRule.values()) {
    const prev = bestByCategory.get(f.category);
    if (!prev) {
      bestByCategory.set(f.category, f);
    } else if (f.riskPoints > prev.riskPoints) {
      deduplicatedRuleIds.push(prev.ruleId);
      bestByCategory.set(f.category, f);
    } else {
      deduplicatedRuleIds.push(f.ruleId);
    }
  }

  let rawScore = 0;
  for (const f of bestByCategory.values()) {
    rawScore += f.riskPoints;
  }

  const score = Math.min(100, Math.max(0, rawScore));
  const classification = classifyRiskScore(score, config.thresholds);

  return {
    score,
    classification,
    findings: Array.from(bestByRule.values()),
    deduplicatedRuleIds,
    authDenied,
  };
}
