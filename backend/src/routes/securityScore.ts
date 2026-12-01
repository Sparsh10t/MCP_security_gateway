import { Router } from "express";
import type { SecurityScoreHarness } from "../harness/attackHarness.js";
import {
  requireAdminAuth,
  requireJwtAuth,
  type AuthenticatedRequest,
} from "../middleware/authMiddleware.js";
import type { PolicyEngine } from "../policy/evaluator.js";

export function createSecurityScoreRouter(
  harness: SecurityScoreHarness,
  policyEngine: PolicyEngine
): Router {
  const router = Router();

  router.get("/api/security-score/history", requireJwtAuth, (_req, res) => {
    const runs = harness.getHistory();
    res.json({
      latest: runs[0] ?? null,
      runs,
    });
  });

  router.post(
    "/api/security-score/run",
    requireAdminAuth,
    async (req: AuthenticatedRequest, res, next) => {
      try {
        const triggeredBy = req.identity?.userId ?? "admin";
        const run = await harness.runSuite(policyEngine, triggeredBy);
        res.json({ ok: true, run });
      } catch (err) {
        next(err);
      }
    }
  );

  return router;
}
