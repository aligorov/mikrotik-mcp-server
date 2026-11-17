import { describe, it, type TestContext } from "node:test";
import assert from "node:assert/strict";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { RouterManager } from "../src/clients/router-manager.js";
import { RouterRegistry } from "../src/config/loader.js";
import { RouterProfileSchema } from "../src/config/schema.js";
import { registerGatewayTools } from "../src/tools/gateway-tools.js";

async function profileFixture(t: TestContext, tls = true, explicitPorts = false) {
  const profile = RouterProfileSchema.parse({
    id: "profile-test",
    host: "192.0.2.1",
    username: "mcp",
    password: "stored-profile-secret",
    rest: { protocol: tls ? "https" : "http", port: explicitPorts ? 8443 : undefined },
    api: { tls, port: explicitPorts ? 18729 : undefined },
  });
  const registry = new RouterRegistry([profile], profile.id);
  const manager = new RouterManager(registry);
  const invalidate = t.mock.method(manager, "invalidateRouter");
  const server = new McpServer({ name: "profile-security-test", version: "1.0.0" });
  registerGatewayTools(server, manager);
  const client = new Client({ name: "profile-security-client", version: "1.0.0" });
  t.after(async () => {
    await client.close();
    await server.close();
    await manager.closeAll();
  });
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await server.connect(serverTransport);
  await client.connect(clientTransport);
  return {
    registry,
    profile,
    invalidate,
    update: (args: Record<string, unknown>) => client.callTool({
      name: "mikrotik_manage_router_profile",
      arguments: { action: "update", id: profile.id, response_format: "json", ...args },
    }),
  };
}

describe("Router profile endpoint and TLS credential guards", () => {
  for (const tls of [true, false]) {
    it(`accepts explicit current ${tls ? "TLS" : "plaintext"} default ports without a password`, async (t) => {
      const { update, registry, profile } = await profileFixture(t, tls);
      const restPort = tls ? 443 : 80;
      const apiPort = tls ? 8729 : 8728;
      const result = await update({ restPort, apiPort });
      assert.notEqual(result.isError, true);
      const updated = registry.resolve(profile.id);
      assert.equal(updated.rest.port, restPort);
      assert.equal(updated.api.port, apiPort);
      assert.equal(updated.password, profile.password);
      assert.equal(JSON.stringify(result).includes(profile.password), false);
    });
  }

  const blocked: Array<{ name: string; tls?: boolean; explicitPorts?: boolean; args: Record<string, unknown> }> = [
    { name: "host change", args: { host: "198.51.100.2" } },
    { name: "REST port change", args: { restPort: 8443 } },
    { name: "Binary port change", args: { apiPort: 18729 } },
    { name: "HTTPS downgrade", args: { restProtocol: "http" } },
    { name: "Binary TLS downgrade", args: { apiTls: false } },
    { name: "HTTPS downgrade at unchanged port", args: { restProtocol: "http", restPort: 443 } },
    { name: "Binary TLS downgrade at unchanged port", args: { apiTls: false, apiPort: 8729 } },
    { name: "REST verification disabled", args: { restTlsVerify: false } },
    { name: "Binary verification disabled", args: { apiTlsVerify: false } },
    { name: "REST implicit port move on TLS upgrade", tls: false, args: { restProtocol: "https" } },
    { name: "Binary implicit port move on TLS upgrade", tls: false, args: { apiTls: true } },
    { name: "REST explicit port move", explicitPorts: true, args: { restPort: 443 } },
    { name: "Binary explicit port move", explicitPorts: true, args: { apiPort: 8729 } },
  ];
  for (const entry of blocked) {
    it(`blocks ${entry.name} without re-supplied credentials, then allows explicit credentials`, async (t) => {
      const { update, registry, profile, invalidate } = await profileFixture(t, entry.tls, entry.explicitPorts);
      const result = await update(entry.args);
      assert.equal(result.isError, true);
      assert.match(JSON.stringify(result), /requires explicitly re-supplying 'password'/);
      assert.equal(JSON.stringify(result).includes(profile.password), false);
      assert.deepEqual(registry.resolve(profile.id), profile);
      assert.equal(invalidate.mock.callCount(), 0);

      const allowed = await update({ ...entry.args, password: "new-profile-secret" });
      assert.notEqual(allowed.isError, true);
      assert.equal(registry.resolve(profile.id).password, "new-profile-secret");
      assert.equal(invalidate.mock.callCount(), 1);
      assert.equal(JSON.stringify(allowed).includes("new-profile-secret"), false);
    });
  }

  it("allows same-endpoint TLS upgrades and metadata changes without re-supplied credentials", async (t) => {
    const { update, registry, profile } = await profileFixture(t, false, true);
    const result = await update({
      restProtocol: "https",
      apiTls: true,
      restPort: profile.rest.port,
      apiPort: profile.api.port,
      description: "Same endpoint, stronger TLS",
    });
    assert.notEqual(result.isError, true);
    const updated = registry.resolve(profile.id);
    assert.equal(updated.rest.protocol, "https");
    assert.equal(updated.api.tls, true);
    assert.equal(updated.password, profile.password);
    assert.equal(updated.description, "Same endpoint, stronger TLS");
  });
});
