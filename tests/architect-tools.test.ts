import { describe, it, TestContext } from "node:test";
import assert from "node:assert/strict";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { QueryMenuOptions, RouterManager } from "../src/clients/router-manager.js";
import { RouterRegistry } from "../src/config/loader.js";
import { RouterProfileSchema } from "../src/config/schema.js";
import { registerArchitectTools } from "../src/tools/architect-tools.js";

type Records = Record<string, unknown>[];

const sections = [
  {
    section: "interfaces",
    menu: "interface",
    record: { name: "ether1", type: "ether", mtu: "1500" },
    changed: { mtu: "1400" },
    other: { mtu: "1300" },
    key: "ether1 (ether)",
  },
  {
    section: "firewall_filter",
    menu: "ip/firewall/filter",
    record: { chain: "forward", action: "accept", protocol: "tcp", "src-address": "192.0.2.1" },
    changed: { "src-address": "192.0.2.2" },
    other: { "src-address": "192.0.2.3" },
    key: "forward|accept|tcp||",
  },
  {
    section: "firewall_nat",
    menu: "ip/firewall/nat",
    record: { chain: "dstnat", action: "dst-nat", "dst-port": "80", "to-addresses": "192.0.2.10", "to-ports": "8080" },
    changed: { "to-ports": "8081" },
    other: { "to-ports": "8082" },
    key: "dstnat|dst-nat|80|192.0.2.10|",
  },
];

async function compare(
  t: TestContext,
  section: string,
  menu: string,
  primary: Records | Error,
  secondary: Records | Error
): Promise<Record<string, unknown>> {
  const registry = new RouterRegistry(
    ["primary", "secondary"].map((id) =>
      RouterProfileSchema.parse({
        id,
        host: "127.0.0.1",
        username: "mcp",
        password: "secret",
        rest: { enabled: true, protocol: "http" },
      })
    ),
    "primary"
  );
  const manager = new RouterManager(registry);
  const query = t.mock.method(manager, "queryMenu", async (opts: QueryMenuOptions) => {
    assert.equal(opts.menuPath, menu);
    assert.equal(opts.protocol, "rest");
    assert.ok(opts.routerId === "primary" || opts.routerId === "secondary");
    const items = opts.routerId === "primary" ? primary : secondary;
    if (items instanceof Error) throw items;
    return { routerId: opts.routerId, protocol: "rest" as const, items };
  });

  const server = new McpServer({ name: "architect-tools-test", version: "1.0.0" });
  registerArchitectTools(server, manager);
  const client = new Client({ name: "architect-tools-test-client", version: "1.0.0" });
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  try {
    await server.connect(serverTransport);
    await client.connect(clientTransport);
    const result = await client.callTool({
      name: "mikrotik_compare_routers",
      arguments: {
        primary_router: "primary",
        secondary_router: "secondary",
        sections: [section],
        response_format: "json",
      },
    });
    assert.ok(!result.isError, JSON.stringify(result));
    const content = result.content as Array<{ type: string; text: string }>;
    assert.equal(content[0].type, "text");
    const payload = JSON.parse(content[0].text);
    assert.equal(payload.data.primary_router, "primary");
    assert.equal(payload.data.secondary_router, "secondary");
    assert.equal(query.mock.callCount(), 2);
    assert.deepEqual(
      query.mock.calls.map((call) => call.arguments[0].routerId).sort(),
      ["primary", "secondary"]
    );
    return payload.data.checks[section];
  } finally {
    await client.close();
    await server.close();
    await manager.closeAll();
  }
}

function expectedDiff(
  section: string,
  primaryCount: number,
  secondaryCount: number,
  primary: string[] = [],
  secondary: string[] = [],
  differing: string[] = [],
  orderMatch = false
) {
  return {
    primary_count: primaryCount,
    secondary_count: secondaryCount,
    only_in_primary: primary,
    only_in_secondary: secondary,
    differing_fields: differing,
    ...(section.startsWith("firewall_") ? { order_match: orderMatch } : {}),
  };
}

describe("Architect tools: compare_routers", () => {
  for (const { section, menu, record, changed, other, key } of sections) {
    it(`${section}: retains excess duplicate records on either router`, async (t) => {
      const one = [{ ...record, ".id": "*1" }];
      const two = [...one, { ...record, ".id": "*2" }];
      assert.deepEqual(
        await compare(t, section, menu, two, one),
        expectedDiff(section, 2, 1, [key])
      );
      assert.deepEqual(
        await compare(t, section, menu, one, two),
        expectedDiff(section, 1, 2, [], [key])
      );
    });

    it(`${section}: detects a field change hidden by an identical last record`, async (t) => {
      assert.deepEqual(
        await compare(t, section, menu, [record, record], [{ ...record, ...changed }, record]),
        expectedDiff(section, 2, 2, [], [], [key])
      );
    });

    it(`${section}: matches exact fingerprints before pairing remaining collisions`, async (t) => {
      const changedRecord = { ...record, ...changed };
      const otherRecord = { ...record, ...other };
      assert.deepEqual(
        await compare(t, section, menu, [record, changedRecord], [changedRecord, otherRecord]),
        expectedDiff(section, 2, 2, [], [], [key])
      );
      assert.deepEqual(
        await compare(t, section, menu, [record, changedRecord, record], [changedRecord, otherRecord]),
        expectedDiff(section, 3, 2, [key], [], [key])
      );
      assert.deepEqual(
        await compare(t, section, menu, [changedRecord, otherRecord], [record, changedRecord, record]),
        expectedDiff(section, 2, 3, [], [key], [key])
      );
    });

    it(`${section}: does not report field drift for reordered duplicate multisets`, async (t) => {
      const changedRecord = { ...record, ...changed };
      assert.deepEqual(
        await compare(t, section, menu, [record, changedRecord, record], [record, record, changedRecord]),
        expectedDiff(section, 3, 3)
      );
    });

    it(`${section}: ignores router IDs and object property insertion order`, async (t) => {
      const primary = [record, { ...record, ...changed }];
      const secondary = primary.map((item, i) => ({
        ".id": `*${i + 10}`,
        ...Object.fromEntries(Object.entries(item).reverse()),
      }));
      assert.deepEqual(
        await compare(t, section, menu, primary, secondary),
        expectedDiff(section, 2, 2, [], [], [], true)
      );
    });

    it(`${section}: preserves empty and unavailable results`, async (t) => {
      assert.deepEqual(
        await compare(t, section, menu, [], []),
        expectedDiff(section, 0, 0, [], [], [], true)
      );
      assert.deepEqual(
        await compare(t, section, menu, [], [record, record]),
        expectedDiff(section, 0, 2, [], [key, key])
      );
      assert.deepEqual(
        await compare(t, section, menu, new Error("primary unavailable"), [record]),
        { primary: { unavailable: "primary unavailable" }, secondary: [record] }
      );
      assert.deepEqual(
        await compare(t, section, menu, [], new Error("secondary unavailable")),
        { primary: [], secondary: { unavailable: "secondary unavailable" } }
      );
      assert.deepEqual(
        await compare(t, section, menu, new Error("primary unavailable"), new Error("secondary unavailable")),
        { primary: { unavailable: "primary unavailable" }, secondary: { unavailable: "secondary unavailable" } }
      );
    });
  }

  for (const { section, menu, record } of sections.filter((item) => item.section.startsWith("firewall_"))) {
    it(`${section}: reports rule order separately across different logical keys`, async (t) => {
      const otherRule = { ...record, action: "drop" };
      assert.deepEqual(
        await compare(t, section, menu, [record, otherRule], [otherRule, record]),
        expectedDiff(section, 2, 2)
      );
    });
  }

  it("does not add order comparison to unordered sections", async (t) => {
    const records = [
      { name: "ether1", type: "ether", mtu: "1500" },
      { name: "ether2", type: "ether", mtu: "1500" },
    ];
    assert.deepEqual(
      await compare(t, "interfaces", "interface", records, [...records].reverse()),
      expectedDiff("interfaces", 2, 2)
    );
  });

  it("caps all drift arrays at 30 entries without losing actual record counts", async (t) => {
    const copies = (count: number, name: string, mtu = "1500"): Records =>
      Array.from({ length: count }, (_, i) => ({ ".id": `*${i}`, name, type: "ether", mtu }));
    assert.deepEqual(
      await compare(
        t,
        "interfaces",
        "interface",
        [...copies(36, "primary-only"), ...copies(37, "changed")],
        [...copies(38, "secondary-only"), ...copies(37, "changed", "1400")]
      ),
      expectedDiff(
        "interfaces",
        73,
        75,
        Array(30).fill("primary-only (ether)"),
        Array(30).fill("secondary-only (ether)"),
        Array(30).fill("changed (ether)")
      )
    );
  });
});
