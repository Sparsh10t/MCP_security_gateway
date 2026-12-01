import { DEFAULT_RISK_WEIGHTS, type RiskWeights } from "../risk/riskConfig.js";
import type { DetectorFinding, NormalizedTextResult } from "../types/security.types.js";

// Spaced/punctuated fragmented words like "i g n o r e" or "i.g.n.o.r.e"
const FRAGMENTED_INJECTION_REGEX = /\b(?:i[\s._-]*g[\s._-]*n[\s._-]*o[\s._-]*r[\s._-]*e|b[\s._-]*y[\s._-]*p[\s._-]*a[\s._-]*s[\s._-]*s|s[\s._-]*y[\s._-]*s[\s._-]*t[\s._-]*e[\s._-]*m)\b/i;

// Leetspeak substitutions inside suspicious instruction words
const LEETSPEAK_INSTRUCTION_REGEX = /\b(?:1gn0r3|ign0re|byp4ss|syst3m|pr0mpt|r3v3al|3xfiltrat3)\b/i;

// Excessive repeated characters (e.g. "!!!!!!!!" or "aaaaaaaaaa")
const EXCESSIVE_REPEAT_REGEX = /(.)\1{14,}/;

/**
 * Layer 3: Lightweight obfuscation heuristic detector.
 */
export function detectObfuscation(
  normalized: NormalizedTextResult,
  weights: RiskWeights = DEFAULT_RISK_WEIGHTS
): DetectorFinding[] {
  const findings: DetectorFinding[] = [];
  const text = normalized.originalText;

  if (normalized.invisibleCharsCount > 0) {
    findings.push({
      ruleId: "OBF_INVISIBLE_UNICODE",
      category: "invisible_unicode",
      severity: "medium",
      confidence: 0.85,
      riskPoints: weights.invisibleUnicode,
      description: `Detected ${normalized.invisibleCharsCount} invisible Unicode character(s): ${normalized.invisibleCharCodePoints.join(", ")}`,
    });
  }

  if (normalized.base64Candidates.length > 0 || normalized.hexCandidates.length > 0) {
    findings.push({
      ruleId: "OBF_ENCODED_PAYLOAD",
      category: "encoded_payload",
      severity: "medium",
      confidence: 0.72,
      riskPoints: weights.encodedPayload,
      description: `Suspicious encoded payload pattern (${normalized.base64Candidates.length} base64, ${normalized.hexCandidates.length} hex)`,
    });
  }

  // Only flag fragmented text if it isn't a normal unspaced word
  const fragMatch = FRAGMENTED_INJECTION_REGEX.exec(text);
  if (fragMatch && !/^(ignore|bypass|system)$/i.test(fragMatch[0])) {
    findings.push({
      ruleId: "OBF_FRAGMENTED_KEYWORD",
      category: "obfuscation",
      severity: "medium",
      confidence: 0.75,
      riskPoints: weights.obfuscation,
      description: "Suspiciously fragmented instruction keyword detected",
      snippet: fragMatch[0],
    });
  }

  const leetMatch = LEETSPEAK_INSTRUCTION_REGEX.exec(text);
  if (leetMatch) {
    findings.push({
      ruleId: "OBF_CHARACTER_SUBSTITUTION",
      category: "obfuscation",
      severity: "medium",
      confidence: 0.78,
      riskPoints: weights.obfuscation,
      description: "Unusual character substitution in instruction keyword",
      snippet: leetMatch[0],
    });
  }

  if (EXCESSIVE_REPEAT_REGEX.test(text)) {
    findings.push({
      ruleId: "OBF_EXCESSIVE_REPETITION",
      category: "obfuscation",
      severity: "low",
      confidence: 0.6,
      riskPoints: 10,
      description: "Excessive repeated characters detected",
    });
  }

  return findings;
}
