/**
 * Mock Filesystem MCP Upstream Server (stdio)
 *
 * Demonstrates sandboxed file tools. In production, swap this entry in
 * `config/upstreams.yaml` with `@modelcontextprotocol/server-filesystem`.
 */
import { McpServer } from "@modelcontextprotocol/server";
import { StdioServerTransport } from "@modelcontextprotocol/server/stdio";
import * as z from "zod/v4";

const VIRTUAL_FILES: Record<string, string> = {
  "/workspace/docs/readme.md": "# MCP Sentinel Docs\nWelcome to the internal engineering handbook.",
  "/workspace/docs/api.md": "# Gateway API\nEndpoints: /health, /api/audit, /api/policy, /api/approvals.",
  "/tmp/public/status.txt": "All systems operational.",
};

const server = new McpServer({
  name: "fs-upstream-server",
  version: "1.0.0",
});

server.registerTool(
  "read_file",
  {
    description: "Read a file from the workspace",
    inputSchema: z.object({
      path: z.string().min(1),
    }),
  },
  async ({ path }) => {
    const content = VIRTUAL_FILES[path];
    if (!content) {
      return {
        isError: true,
        content: [{ type: "text", text: `File not found: ${path}` }],
      };
    }
    return {
      content: [{ type: "text", text: content }],
    };
  }
);

server.registerTool(
  "list_dir",
  {
    description: "List files inside a workspace directory",
    inputSchema: z.object({
      path: z.string().min(1),
    }),
  },
  async ({ path }) => {
    const prefix = path.endsWith("/") ? path : `${path}/`;
    const matches = Object.keys(VIRTUAL_FILES).filter((f) => f.startsWith(prefix));
    return {
      content: [{ type: "text", text: JSON.stringify({ path, files: matches }, null, 2) }],
    };
  }
);

async function main() {
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

main().catch(console.error);
