import { env } from "../config/env.js";
import { PolicyEngine } from "../policy/evaluator.js";
import { loadPolicyFile } from "../policy/loader.js";
import { closePostgres, initPostgres } from "../services/postgres.js";
import { SecurityScoreHarness } from "./attackHarness.js";

async function main() {
  const asJson = process.argv.includes("--json");
  await initPostgres();

  const loadedPolicy = await loadPolicyFile(env.POLICY_PATH);
  const policyEngine = new PolicyEngine(loadedPolicy);
  const harness = new SecurityScoreHarness();
  const run = await harness.runSuite(policyEngine, "cli");

  if (asJson) {
    console.log(JSON.stringify(run, null, 2));
  } else {
    console.log(`\n=== MCP Sentinel Security Score: ${run.score}/100 (${run.passedTests}/${run.totalTests} passed) ===\n`);
    console.table(
      run.results.map((r) => ({
        ID: r.id,
        Category: r.category,
        Severity: r.severity,
        Expected: r.expected,
        Actual: r.actual,
        Status: r.passed ? "PASS" : "FAIL",
        Detail: r.detail,
      }))
    );
    console.log("\nPer-Category Breakdown:");
    console.table(run.categories);
  }

  await closePostgres();
  process.exit(run.passedTests === run.totalTests ? 0 : 1);
}

main().catch((err) => {
  console.error("Attack harness failed:", err);
  process.exit(1);
});
