import { Router } from "express";
import type { UpstreamManager } from "../mcp/upstreamManager.js";
import {
  requireAdminAuth,
  requireJwtAuth,
  type AuthenticatedRequest,
} from "../middleware/authMiddleware.js";
import type { ToolPinningManager } from "../pinning/toolPinning.js";

export function createPinningRouter(
  pinningManager: ToolPinningManager,
  upstreamManager: UpstreamManager
): Router {
  const router = Router();

  router.get("/api/pinned-tools", requireJwtAuth, (_req, res) => {
    res.json({
      enabled: pinningManager.isEnabled(),
      mode: pinningManager.getConfig().mode,
      tools: pinningManager.listPinnedTools(),
    });
  });

  router.post(
    "/api/pinned-tools/refresh",
    requireAdminAuth,
    async (_req, res, next) => {
      try {
        await upstreamManager.refreshAllTools();
        res.json({
          ok: true,
          tools: pinningManager.listPinnedTools(),
        });
      } catch (err) {
        next(err);
      }
    }
  );

  router.post(
    "/api/pinned-tools/:name/approve",
    requireAdminAuth,
    async (req: AuthenticatedRequest, res, next) => {
      try {
        const name = decodeURIComponent(String(req.params["name"] ?? ""));
        const adminId = req.identity?.userId ?? "admin";
        const updated = await pinningManager.approveTool(name, adminId);
        if (!updated) {
          res.status(404).json({ error: "not_found", message: `Tool "${name}" not found` });
          return;
        }
        res.json({ ok: true, tool: updated });
      } catch (err) {
        next(err);
      }
    }
  );

  router.post(
    "/api/pinned-tools/:name/revoke",
    requireAdminAuth,
    async (req: AuthenticatedRequest, res, next) => {
      try {
        const name = decodeURIComponent(String(req.params["name"] ?? ""));
        const adminId = req.identity?.userId ?? "admin";
        const updated = await pinningManager.revokeTool(name, adminId);
        if (!updated) {
          res.status(404).json({ error: "not_found", message: `Tool "${name}" not found` });
          return;
        }
        res.json({ ok: true, tool: updated });
      } catch (err) {
        next(err);
      }
    }
  );

  return router;
}
