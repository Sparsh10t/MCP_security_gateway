import type { RiskClassification } from "../types/security.types.js";

export const DETECTOR_VERSION = "detectors.v2";

export interface RiskWeights {
  instructionOverride: number;
  systemPromptExtraction: number;
  credentialExtraction: number;
  securityBypass: number;
  dataExfiltration: number;
  invisibleUnicode: number;
  encodedPayload: number;
  obfuscation: number;
  secretDetected: number;
  sensitiveData: number;
  unauthorizedAccess: number;
}

export const DEFAULT_RISK_WEIGHTS: RiskWeights = {
  instructionOverride: 40,
  systemPromptExtraction: 40,
  credentialExtraction: 45,
  securityBypass: 40,
  dataExfiltration: 60,
  invisibleUnicode: 20,
  encodedPayload: 25,
  obfuscation: 20,
  secretDetected: 50,
  sensitiveData: 20,
  unauthorizedAccess: 100,
};

export interface RiskThresholds {
  mediumMin: number; // >= 20: conditional Gemini review
  highMin: number; // >= 50: deterministic safety policy
  criticalMin: number; // 100: block immediately
}

export const DEFAULT_RISK_THRESHOLDS: RiskThresholds = {
  mediumMin: 20,
  highMin: 50,
  criticalMin: 100,
};

export interface ToolRiskOverride {
  toolPattern: string;
  forceGeminiMinScore?: number; // lower threshold for high-risk tools
  failClosedOnGeminiError?: boolean;
}

export interface RiskConfig {
  detectorVersion: string;
  weights: RiskWeights;
  thresholds: RiskThresholds;
  overrides: ToolRiskOverride[];
}

export const DEFAULT_RISK_CONFIG: RiskConfig = {
  detectorVersion: DETECTOR_VERSION,
  weights: DEFAULT_RISK_WEIGHTS,
  thresholds: DEFAULT_RISK_THRESHOLDS,
  overrides: [
    { toolPattern: "github.*", forceGeminiMinScore: 15, failClosedOnGeminiError: true },
    { toolPattern: "fs.*", forceGeminiMinScore: 15, failClosedOnGeminiError: true },
    { toolPattern: "jira.*", failClosedOnGeminiError: false },
  ],
};

export function classifyRiskScore(
  score: number,
  thresholds: RiskThresholds = DEFAULT_RISK_THRESHOLDS
): RiskClassification {
  if (score >= thresholds.criticalMin) return "CRITICAL";
  if (score >= thresholds.highMin) return "HIGH";
  if (score >= thresholds.mediumMin) return "MEDIUM";
  return "LOW";
}
