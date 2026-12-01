import { Router } from "express";
import { requireAdminAuth, requireJwtAuth } from "../middleware/authMiddleware.js";
import type { MultiTurnChainAnalyzer } from "../risk/chainAnalyzer.js";

export function createSessionsRouter(chainAnalyzer: MultiTurnChainAnalyzer): Router {
  const router = Router();

  router.get("/api/sessions/risk", requireJwtAuth, (_req, res) => {
    res.json({
      enabled: chainAnalyzer.isEnabled(),
      thresholds: chainAnalyzer.getThresholds(),
      sessions: chainAnalyzer.listSessions(),
    });
  });

  router.post("/api/sessions/:sessionId/reset", requireAdminAuth, (req, res) => {
    const sessionId = decodeURIComponent(String(req.params["sessionId"] ?? ""));
    const removed = chainAnalyzer.resetSession(sessionId);
    res.json({ ok: true, removed });
  });

  return router;
}
