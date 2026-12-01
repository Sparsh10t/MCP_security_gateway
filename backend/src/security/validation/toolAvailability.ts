import type { Tool } from "@modelcontextprotocol/client";
import type { UpstreamManager } from "../../mcp/upstreamManager.js";

export interface ToolAvailabilityResult {
  available: boolean;
  reasonCode?: "UNKNOWN_TOOL" | "UPSTREAM_DISABLED" | "UPSTREAM_UNAVAILABLE";
  reason?: string;
  upstreamName?: string;
  tool?: Tool;
}

/**
 * Layer 7 (Availability): Deterministic check that tool is registered,
 * its upstream is enabled, and the upstream connection is healthy.
 * Never calls Gemini.
 */
export function checkToolAvailability(
  upstreamManager: Pick<UpstreamManager, "getToolEntry" | "getStatuses">,
  toolName: string
): ToolAvailabilityResult {
  const entry = upstreamManager.getToolEntry(toolName);
  if (entry) {
    const status = upstreamManager.getStatuses().find((s) => s.name === entry.upstreamName);
    if (status && !status.enabled) {
      return {
        available: false,
        reasonCode: "UPSTREAM_DISABLED",
        reason: `Upstream server "${entry.upstreamName}" is disabled`,
        upstreamName: entry.upstreamName,
      };
    }
    if (status && !status.connected) {
      return {
        available: false,
        reasonCode: "UPSTREAM_UNAVAILABLE",
        reason: `Upstream server "${entry.upstreamName}" is not connected`,
        upstreamName: entry.upstreamName,
      };
    }
    return {
      available: true,
      upstreamName: entry.upstreamName,
      tool: entry.tool,
    };
  }

  // Check if the prefix refers to a disabled/disconnected upstream
  const prefix = toolName.includes(".") ? toolName.split(".")[0] : undefined;
  if (prefix) {
    const status = upstreamManager.getStatuses().find((s) => s.name === prefix);
    if (status && !status.enabled) {
      return {
        available: false,
        reasonCode: "UPSTREAM_DISABLED",
        reason: `Upstream server "${prefix}" is disabled`,
        upstreamName: prefix,
      };
    }
    if (status && !status.connected) {
      return {
        available: false,
        reasonCode: "UPSTREAM_UNAVAILABLE",
        reason: `Upstream server "${prefix}" is unavailable`,
        upstreamName: prefix,
      };
    }
  }

  return {
    available: false,
    reasonCode: "UNKNOWN_TOOL",
    reason: `Tool "${toolName}" is not registered`,
  };
}
