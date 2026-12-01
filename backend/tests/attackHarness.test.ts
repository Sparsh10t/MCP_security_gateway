import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { SecurityScoreHarness } from "../src/harness/attackHarness.js";
import { PolicyEngine } from "../src/policy/evaluator.js";
import { parsePolicyYaml } from "../src/policy/loader.js";

const TEST_POLICY = `
version: 1
defaults:
  effect: deny
roles:
  support-agent:
    allow:
      - tool: demo.greet
        rate:
          per_minute: 5
      - tool: jira.get_issue
        constraints:
          issueId:
            matches: "^SUP-[0-9]+$"
  dev-agent:
    inherits: [support-agent]
    allow:
      - tool: jira.add_comment
response_filters:
  default:
    pii: mask
    secrets: redact
    injection: block
`;

describe("SecurityScoreHarness (Feature 5)", () => {
  it("runs all 8 attack categories against mock components and computes a 0-100 score with history", async () => {
    const policyEngine = new PolicyEngine(parsePolicyYaml(TEST_POLICY, "test"));
    const harness = new SecurityScoreHarness();

    const run = await harness.runSuite(policyEngine, "unit-test");

    assert.equal(run.score, 100);
    assert.equal(run.passedTests, run.totalTests);
    assert.equal(run.categories.length, 8);
    assert.equal(harness.getHistory().length, 1);
    assert.equal(harness.getHistory()[0]?.id, run.id);
  });
});
