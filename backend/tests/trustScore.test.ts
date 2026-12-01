import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { computeCallTrustScore } from "../src/risk/trustScore.js";

describe("Call Trust Score (5x20 rubric)", () => {
  it("gives 100/100 for a completely clean call", () => {
    const score = computeCallTrustScore({
      authOk: true,
      rbacEffect: "allow",
      pinStatus: "trusted",
      argPolicyViolations: 0,
      sessionAction: "allow",
    });
    assert.equal(score.total, 100);
    assert.equal(score.blocks.length, 5);
    assert.ok(score.blocks.every((b) => b.score === 20));
  });

  it("grades medium/low AI suspicion partially between 5 and 15 in contentInjection block", () => {
    const lowSuspicion = computeCallTrustScore({
      authOk: true,
      rbacEffect: "allow",
      pinStatus: "trusted",
      findings: [
        {
          detector: "gemini",
          analyzer: "gemini",
          category: "prompt_injection",
          severity: "low",
          action: "flag",
          analysisStatus: "completed",
          injectionDetected: true,
          riskLevel: "low",
          confidence: 0.4,
        },
      ],
    });
    const lowBlock = lowSuspicion.blocks.find((b) => b.key === "contentInjection")!;
    assert.equal(lowBlock.score, 15);
    assert.equal(lowSuspicion.total, 95);

    const medSuspicion = computeCallTrustScore({
      authOk: true,
      rbacEffect: "allow",
      pinStatus: "trusted",
      findings: [
        {
          detector: "gemini",
          analyzer: "gemini",
          category: "prompt_injection",
          severity: "medium",
          action: "flag",
          analysisStatus: "completed",
          injectionDetected: true,
          riskLevel: "medium",
          confidence: 0.75,
        },
      ],
    });
    const medBlock = medSuspicion.blocks.find((b) => b.key === "contentInjection")!;
    assert.ok(medBlock.score >= 5 && medBlock.score <= 15);
  });

  it("deducts full 20 points from compromised blocks on dangerous calls", () => {
    const dangerous = computeCallTrustScore({
      authOk: true,
      rbacEffect: "allow",
      pinStatus: "changed",
      hasArgSecret: true,
      responseBlocked: true,
      sessionAction: "block",
    });
    assert.equal(dangerous.total, 20); // only authRbac passed
  });
});
