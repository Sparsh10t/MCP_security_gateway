import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { ArgumentPolicyEngine } from "../src/policy/argumentPolicy.js";
import type { Identity } from "../src/auth/identity.js";

const supportUser: Identity = {
  userId: "priya",
  roles: ["support-agent"],
  scopes: [],
  tenant: "default",
  clientId: "test-client",
  expiresAt: Math.floor(Date.now() / 1000) + 3600,
};

const devUser: Identity = {
  userId: "rohan",
  roles: ["dev-agent"],
  scopes: [],
  tenant: "default",
  clientId: "test-client",
  expiresAt: Math.floor(Date.now() / 1000) + 3600,
};

describe("ArgumentPolicyEngine (Feature 3)", () => {
  it("blocks path traversal, denied prefixes, and symlink-style paths while allowing valid prefixes", () => {
    const engine = new ArgumentPolicyEngine({
      enabled: true,
      rules: [
        {
          id: "fs-safe-paths",
          tool: "fs.read_file",
          args: {
            path: {
              path: {
                allowed_prefixes: ["/workspace/docs/", "/tmp/public/"],
                denied_prefixes: ["/workspace/docs/secrets/"],
                block_traversal: true,
                block_symlinks: true,
              },
            },
          },
        },
      ],
    });

    assert.equal(
      engine.evaluate(supportUser, "fs.read_file", { path: "/workspace/docs/readme.md" }).allowed,
      true
    );

    const traversal = engine.evaluate(supportUser, "fs.read_file", {
      path: "/workspace/docs/../../etc/passwd",
    });
    assert.equal(traversal.allowed, false);
    assert.equal(traversal.violations[0]?.code, "PATH_TRAVERSAL");

    const encodedTraversal = engine.evaluate(supportUser, "fs.read_file", {
      path: "/workspace/docs/%2e%2e/secret.txt",
    });
    assert.equal(encodedTraversal.allowed, false);
    assert.equal(encodedTraversal.violations[0]?.code, "PATH_TRAVERSAL");

    const deniedPrefix = engine.evaluate(supportUser, "fs.read_file", {
      path: "/workspace/docs/secrets/key.pem",
    });
    assert.equal(deniedPrefix.allowed, false);
    assert.equal(deniedPrefix.violations[0]?.code, "PATH_DENIED_PREFIX");

    const symlinkStyle = engine.evaluate(supportUser, "fs.read_file", {
      path: "/proc/self/environ",
    });
    assert.equal(symlinkStyle.allowed, false);
    assert.equal(symlinkStyle.violations[0]?.code, "SYMLINK_STYLE_PATH_BLOCKED");
  });

  it("blocks SSRF private IPs, localhost, and non-https URLs", () => {
    const engine = new ArgumentPolicyEngine({
      enabled: true,
      rules: [
        {
          id: "http-ssrf",
          tool: "net.fetch",
          args: {
            url: {
              url: {
                allowed_schemes: ["https"],
                allowed_domains: ["api.example.com"],
                denied_domains: ["evil.example.com"],
                block_private_ips: true,
              },
            },
          },
        },
      ],
    });

    assert.equal(
      engine.evaluate(supportUser, "net.fetch", { url: "https://api.example.com/v1/status" }).allowed,
      true
    );

    const metadata = engine.evaluate(supportUser, "net.fetch", {
      url: "https://169.254.169.254/latest/meta-data/",
    });
    assert.equal(metadata.allowed, false);
    assert.equal(metadata.violations[0]?.code, "SSRF_PRIVATE_HOST_BLOCKED");

    const loopback = engine.evaluate(supportUser, "net.fetch", {
      url: "https://127.0.0.1:8080/admin",
    });
    assert.equal(loopback.allowed, false);
    assert.equal(loopback.violations[0]?.code, "SSRF_PRIVATE_HOST_BLOCKED");

    const localhost = engine.evaluate(supportUser, "net.fetch", {
      url: "https://localhost/internal",
    });
    assert.equal(localhost.allowed, false);

    const httpScheme = engine.evaluate(supportUser, "net.fetch", {
      url: "http://api.example.com/v1/status",
    });
    assert.equal(httpScheme.allowed, false);
    assert.equal(httpScheme.violations[0]?.code, "URL_SCHEME_BLOCKED");
  });

  it("blocks sensitive values, respects role scoping, and supports dry-run mode", () => {
    const engine = new ArgumentPolicyEngine({
      enabled: true,
      rules: [
        {
          id: "support-no-secrets",
          tool: "jira.add_comment",
          roles: ["support-agent"],
          args: {
            body: {
              sensitive: { block_secrets: true, block_ssn: true, block_credit_card: true },
              max_length: 100,
            },
          },
        },
      ],
    });

    const ssnRes = engine.evaluate(supportUser, "jira.add_comment", { body: "SSN is 123-45-6789" });
    assert.equal(ssnRes.allowed, false);
    assert.equal(ssnRes.violations[0]?.code, "ARG_SSN_PATTERN");

    assert.equal(
      engine.evaluate(devUser, "jira.add_comment", { body: "SSN is 123-45-6789" }).allowed,
      true
    );

    const dryEngine = new ArgumentPolicyEngine({
      enabled: true,
      dryRun: true,
      rules: [
        {
          id: "dry-rule",
          tool: "demo.greet",
          args: { name: { max_length: 3 } },
        },
      ],
    });
    const dryRes = dryEngine.evaluate(supportUser, "demo.greet", { name: "Aarav" });
    assert.equal(dryRes.allowed, true);
    assert.equal(dryRes.dryRun, true);
    assert.equal(dryRes.violations.length, 1);
    assert.equal(dryRes.findings[0]?.action, "flag");
  });
});
