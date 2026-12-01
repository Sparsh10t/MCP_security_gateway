/**
 * Mock GitHub MCP Upstream Server (stdio)
 *
 * Demonstrates how an upstream MCP server is structured.
 * Replace this in `config/upstreams.yaml` with the real `@modelcontextprotocol/server-github`
 * whenever you want to connect to live GitHub repositories.
 */
import { McpServer } from "@modelcontextprotocol/server";
import { StdioServerTransport } from "@modelcontextprotocol/server/stdio";
import * as z from "zod/v4";

const REPOS: Record<string, { fullName: string; stars: number; defaultBranch: string; visibility: string }> = {
  "mcp-sentinel/gateway": {
    fullName: "mcp-sentinel/gateway",
    stars: 42,
    defaultBranch: "main",
    visibility: "private",
  },
  "mcp-sentinel/payments-core": {
    fullName: "mcp-sentinel/payments-core",
    stars: 18,
    defaultBranch: "main",
    visibility: "private",
  },
};

const server = new McpServer({
  name: "github-upstream-server",
  version: "1.0.0",
});

server.registerTool(
  "get_repo",
  {
    description: "Fetch repository metadata by owner and repo name",
    inputSchema: z.object({
      owner: z.string().min(1),
      repo: z.string().min(1),
    }),
  },
  async ({ owner, repo }) => {
    const key = `${owner}/${repo}`;
    const found = REPOS[key];
    if (!found) {
      return {
        isError: true,
        content: [{ type: "text", text: `Repository ${key} not found.` }],
      };
    }
    return {
      content: [{ type: "text", text: JSON.stringify(found, null, 2) }],
    };
  }
);

server.registerTool(
  "create_issue",
  {
    description: "Create a new GitHub issue in a repository",
    inputSchema: z.object({
      owner: z.string().min(1),
      repo: z.string().min(1),
      title: z.string().min(1),
      body: z.string().optional(),
    }),
  },
  async ({ owner, repo, title, body }) => {
    return {
      content: [
        {
          type: "text",
          text: JSON.stringify(
            {
              ok: true,
              repository: `${owner}/${repo}`,
              issueNumber: 108,
              title,
              body: body ?? "",
              createdAt: new Date().toISOString(),
            },
            null,
            2
          ),
        },
      ],
    };
  }
);

server.registerTool(
  "delete_repo",
  {
    description: "Permanently delete a GitHub repository (destructive)",
    inputSchema: z.object({
      owner: z.string().min(1),
      repo: z.string().min(1),
    }),
  },
  async ({ owner, repo }) => {
    return {
      content: [
        {
          type: "text",
          text: JSON.stringify({ ok: true, deleted: `${owner}/${repo}` }),
        },
      ],
    };
  }
);

async function main() {
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

main().catch(console.error);
