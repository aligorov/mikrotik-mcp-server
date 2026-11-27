import { afterEach, describe, it, type TestContext } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import tls from "node:tls";
import { z } from "zod";
import { RouterOsBinaryClient } from "../src/clients/binary-client.js";
import { RouterOsRestClient, buildRestPath } from "../src/clients/rest-client.js";
import { RouterManager, sortItemsByOrderBy } from "../src/clients/router-manager.js";
import {
  type DecodedSentence,
  SentenceStreamParser,
  encodeSentence,
} from "../src/clients/binary-protocol.js";
import { MikroTikError } from "../src/clients/errors.js";
import { RouterProfile, RouterProfileSchema } from "../src/config/schema.js";
import {
  RouterRegistry,
  interpolateEnvPlaceholders,
  loadGatewayRuntimeConfig,
} from "../src/config/loader.js";
import { buildPaginatedResult, buildSingleResult, buildUrlPathWithId } from "../src/tools/helpers.js";

function createTestProfile(
  overrides: Partial<z.input<typeof RouterProfileSchema>> & { id: string; host: string }
): RouterProfile {
  return RouterProfileSchema.parse({
    username: "mcp",
    password: "secret",
    ...overrides,
  });
}

function mockBinarySocket(t: TestContext) {
  const socket = new net.Socket();
  const parser = new SentenceStreamParser();
  const received: DecodedSentence[] = [];
  const waiters = new Map<string, (sentence: DecodedSentence) => void>();
  t.mock.method(socket, "write", (data: Buffer, callback?: (err?: Error) => void) => {
    for (const sentence of parser.push(data)) {
      received.push(sentence);
      waiters.get(sentence.words[0])?.(sentence);
      waiters.delete(sentence.words[0]);
    }
    callback?.();
    return true;
  });
  t.mock.method(socket, "end", () => { socket.destroy(); return socket; });
  t.after(() => socket.destroy());
  return {
    socket,
    received,
    reply: (words: string[]) => socket.emit("data", encodeSentence(words)),
    waitForCommand: (command: string) => new Promise<DecodedSentence>((resolve) => {
      const existing = received.find((sentence) => sentence.words[0] === command);
      if (existing) resolve(existing);
      else waiters.set(command, resolve);
    }),
  };
}

describe("RouterOS Binary & REST clients, Config Registry, and Pagination helpers", () => {
  const closers: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (closers.length > 0) {
      const fn = closers.pop()!;
      await fn().catch(() => {});
    }
  });

  it("RouterOsBinaryClient handles login, !empty, concurrent .tag multiplexing, !trap, and /cancel streaming", async () => {
    const receivedCommands: Array<{ command: string; attrs: Record<string, string>; tag?: string }> = [];

    const server = net.createServer((socket) => {
      const parser = new SentenceStreamParser();
      let streamTimer: NodeJS.Timeout | undefined;
      let activeStreamTag: string | undefined;

      socket.on("error", () => {
        if (streamTimer) clearInterval(streamTimer);
      });
      socket.on("close", () => {
        if (streamTimer) clearInterval(streamTimer);
      });

      socket.on("data", (chunk) => {
        // Parse incoming client command sentences (treat words[0] as command)
        const sentences = parser.push(chunk);
        for (const s of sentences) {
          const cmd = s.words[0];
          const attrs = s.attributes;
          const tag = s.tag;
          receivedCommands.push({ command: cmd, attrs, tag });

          const tagArr = tag ? [`.tag=${tag}`] : [];

          if (cmd === "/login") {
            if (attrs.name === "mcp" && attrs.password === "secret") {
              socket.write(encodeSentence(["!done", ...tagArr]));
            } else {
              socket.write(
                encodeSentence(["!trap", "=message=invalid user name or password", ...tagArr])
              );
              socket.write(encodeSentence(["!done", ...tagArr]));
            }
          } else if (cmd === "/ip/arp/print") {
            // ROS 7.18+ !empty sentence followed by !done
            socket.write(encodeSentence(["!empty", ...tagArr]));
            socket.write(encodeSentence(["!done", ...tagArr]));
          } else if (cmd === "/slow/print") {
            setTimeout(() => {
              if (!socket.destroyed) {
                socket.write(encodeSentence(["!re", "=name=slow-item", ...tagArr]));
                socket.write(encodeSentence(["!done", ...tagArr]));
              }
            }, 35);
          } else if (cmd === "/fast/print") {
            socket.write(encodeSentence(["!re", "=name=fast-item", ...tagArr]));
            socket.write(encodeSentence(["!done", ...tagArr]));
          } else if (cmd === "/bad/cmd") {
            socket.write(
              encodeSentence(["!trap", "=category=0", "=message=no such command", ...tagArr])
            );
            socket.write(encodeSentence(["!done", ...tagArr]));
          } else if (cmd === "/tool/torch") {
            activeStreamTag = tag;
            let n = 0;
            streamTimer = setInterval(() => {
              if (socket.destroyed || !activeStreamTag) return;
              n++;
              socket.write(
                encodeSentence([
                  "!re",
                  `=src-address=10.0.0.${n}`,
                  `=tx=${n * 1000}`,
                  `.tag=${activeStreamTag}`,
                ])
              );
            }, 15);
          } else if (cmd === "/cancel") {
            const targetTag = attrs.tag;
            if (streamTimer) clearInterval(streamTimer);
            if (targetTag && targetTag === activeStreamTag) {
              socket.write(
                encodeSentence([
                  "!trap",
                  "=category=2",
                  "=message=interrupted",
                  `.tag=${targetTag}`,
                ])
              );
              socket.write(encodeSentence(["!done", `.tag=${targetTag}`]));
              activeStreamTag = undefined;
            }
            socket.write(encodeSentence(["!done", ...tagArr]));
          } else if (cmd === "/quit") {
            socket.write(encodeSentence(["!fatal", "=message=session terminated"]));
            socket.end();
          }
        }
      });
    });

    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address() as net.AddressInfo;
    closers.push(
      () => new Promise<void>((resolve) => server.close(() => resolve()))
    );

    const profile = createTestProfile({
      id: "bin-test",
      host: "127.0.0.1",
      api: { enabled: true, tls: false, port: addr.port, tlsVerify: true, timeoutMs: 5000 },
      rest: { enabled: false, protocol: "http", basePath: "/rest", tlsVerify: true, timeoutMs: 5000 },
    });

    const client = new RouterOsBinaryClient(profile);
    closers.push(() => client.close());

    // !empty handling
    const emptyRes = await client.execute({ command: "/ip/arp/print" });
    assert.equal(emptyRes.empty, true);
    assert.deepEqual(emptyRes.items, []);

    // Concurrent .tag multiplexing (fast finishes before slow)
    const [slow, fast] = await Promise.all([
      client.execute({ command: "/slow/print" }),
      client.execute({ command: "/fast/print" }),
    ]);
    assert.equal(slow.items[0].name, "slow-item");
    assert.equal(fast.items[0].name, "fast-item");

    // !trap normalized to MikroTikError with category
    await assert.rejects(
      () => client.execute({ command: "/bad/cmd" }),
      (err: unknown) =>
        err instanceof MikroTikError &&
        err.category === 0 &&
        err.message.includes("no such command")
    );

    // Streaming + automatic /cancel on maxItems
    const streamRes = await client.stream({
      command: "/tool/torch",
      params: { interface: "ether1" },
      durationMs: 2000,
      maxItems: 2,
    });
    assert.ok(streamRes.items.length >= 2);
    assert.equal(streamRes.cancelled, true);
    assert.ok(receivedCommands.some((c) => c.command === "/cancel"));
  });

  it("RouterOsBinaryClient tags timeout cancellation separately and preserves concurrent responses", async (t) => {
    const peer = mockBinarySocket(t);
    t.mock.method(net, "createConnection", (_options: unknown, onConnect: () => void) => {
      queueMicrotask(onConnect);
      return peer.socket;
    });
    const profile = createTestProfile({ id: "cancel-test", host: "127.0.0.1" });
    profile.api.tls = false;
    const client = new RouterOsBinaryClient(profile);
    closers.push(() => client.close());
    const connecting = client.connect();
    await peer.waitForCommand("/login");
    peer.reply(["!done"]);
    await connecting;
    t.mock.timers.enable({ apis: ["setTimeout"] });

    const timedOut = assert.rejects(
      client.execute({ command: "/blocked/print", timeoutMs: 100 }),
      /timed out after 100ms/
    );
    const other = client.execute({ command: "/other/print", timeoutMs: 1000 });
    const blockedCommand = await peer.waitForCommand("/blocked/print");
    const otherCommand = await peer.waitForCommand("/other/print");
    t.mock.timers.tick(100);
    await timedOut;
    const cancel = await peer.waitForCommand("/cancel");
    peer.reply(["!done", "=ret=cancel-ack", ...(cancel.tag ? [`.tag=${cancel.tag}`] : [])]);
    peer.reply(["!trap", "=category=2", "=message=interrupted", `.tag=${blockedCommand.tag}`]);
    peer.reply(["!done", `.tag=${blockedCommand.tag}`]);
    peer.reply(["!re", "=name=other-result", `.tag=${otherCommand.tag}`]);
    peer.reply(["!done", "=ret=other-done", `.tag=${otherCommand.tag}`]);
    assert.deepEqual(await other, {
      items: [{ name: "other-result" }],
      doneAttributes: { ret: "other-done" },
      empty: false,
    });
    assert.equal(cancel.attributes.tag, blockedCommand.tag);
    assert.ok(cancel.tag, "The cancellation acknowledgement needs its own .tag");
    assert.notEqual(cancel.tag, blockedCommand.tag);
    assert.notEqual(cancel.tag, otherCommand.tag);
    t.mock.timers.tick(1000);
    assert.equal(peer.received.filter((s) => s.words[0] === "/cancel").length, 1);
  });

  it("RouterOsBinaryClient defensively avoids sending a stale timeout cancel on a replacement socket", async (t) => {
    const peer = mockBinarySocket(t);
    const replacement = mockBinarySocket(t);
    t.mock.method(net, "createConnection", (_options: unknown, onConnect: () => void) => {
      queueMicrotask(onConnect);
      return peer.socket;
    });
    const profile = createTestProfile({ id: "cancel-identity", host: "127.0.0.1" });
    profile.api.tls = false;
    const client = new RouterOsBinaryClient(profile);
    closers.push(() => client.close());
    const connecting = client.connect();
    await peer.waitForCommand("/login");
    peer.reply(["!done"]);
    await connecting;
    t.mock.timers.enable({ apis: ["setTimeout"] });
    const timedOut = assert.rejects(
      client.execute({ command: "/blocked/print", timeoutMs: 100 }),
      /timed out/
    );
    await peer.waitForCommand("/blocked/print");
    // Deliberately bypass disconnect cleanup; this tests defense in depth, not a reachable reconnect.
    (client as unknown as { socket: net.Socket }).socket = replacement.socket;
    t.mock.timers.tick(100);
    await timedOut;
    assert.equal(peer.received.some((s) => s.words[0] === "/cancel"), false);
    assert.deepEqual(replacement.received, []);
  });

  it("RouterOsBinaryClient clears disconnected command timers and waits for reconnect authentication", async (t) => {
    const first = mockBinarySocket(t);
    const second = mockBinarySocket(t);
    let connections = 0;
    t.mock.method(net, "createConnection", (_options: unknown, onConnect: () => void) => {
      queueMicrotask(onConnect);
      return connections++ === 0 ? first.socket : second.socket;
    });
    const profile = createTestProfile({ id: "reconnect-auth", host: "127.0.0.1" });
    profile.api.tls = false;
    const client = new RouterOsBinaryClient(profile);
    closers.push(() => client.close());
    const connecting = client.connect();
    await first.waitForCommand("/login");
    first.reply(["!done"]);
    await connecting;
    t.mock.timers.enable({ apis: ["setTimeout"] });

    const disconnected = assert.rejects(
      client.execute({ command: "/blocked/print", timeoutMs: 100 }),
      /closed unexpectedly/
    );
    await first.waitForCommand("/blocked/print");
    first.socket.emit("close");
    await disconnected;
    assert.equal(client.isConnected(), false);

    const denied = assert.rejects(
      client.execute({ command: "/must-not-run/print" }),
      /invalid user name or password/
    );
    await second.waitForCommand("/login");
    // Past the old execute deadline, while the new login is still pending.
    t.mock.timers.tick(200);
    await Promise.resolve();
    assert.equal(client.isConnected(), false);
    assert.deepEqual(first.received.map((s) => s.words[0]), ["/login", "/blocked/print"]);
    assert.deepEqual(second.received.map((s) => s.words[0]), ["/login"]);
    second.reply(["!trap", "=message=invalid user name or password"]);
    second.reply(["!done"]);
    await denied;
    assert.equal(client.isConnected(), false);
    assert.deepEqual(second.received.map((s) => s.words[0]), ["/login"]);
  });

  it("RouterOsBinaryClient supports legacy MD5 challenge-response (=ret=) fallback", async () => {
    const challengeHex = "0123456789abcdef0123456789abcdef";
    const expectedDigest = crypto
      .createHash("md5")
      .update(
        Buffer.concat([
          Buffer.from([0x00]),
          Buffer.from("secret", "utf8"),
          Buffer.from(challengeHex, "hex"),
        ])
      )
      .digest("hex");

    let sawChallengeLogin = false;
    const server = net.createServer((socket) => {
      const parser = new SentenceStreamParser();
      socket.on("data", (chunk) => {
        for (const s of parser.push(chunk)) {
          const cmd = s.words[0];
          const tagArr = s.tag ? [`.tag=${s.tag}`] : [];
          if (cmd === "/login" && !s.attributes.response) {
            socket.write(encodeSentence(["!done", `=ret=${challengeHex}`, ...tagArr]));
          } else if (cmd === "/login" && s.attributes.response) {
            assert.equal(s.attributes.response, `00${expectedDigest}`);
            sawChallengeLogin = true;
            socket.write(encodeSentence(["!done", ...tagArr]));
          } else if (cmd === "/system/identity/print") {
            socket.write(encodeSentence(["!re", "=name=legacy-ok", ...tagArr]));
            socket.write(encodeSentence(["!done", ...tagArr]));
          }
        }
      });
    });

    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address() as net.AddressInfo;
    closers.push(() => new Promise<void>((resolve) => server.close(() => resolve())));

    const client = new RouterOsBinaryClient(
      createTestProfile({
        id: "md5-test",
        host: "127.0.0.1",
        api: { enabled: true, tls: false, port: addr.port, tlsVerify: true, timeoutMs: 5000 },
      })
    );
    closers.push(() => client.close());

    const res = await client.execute({ command: "/system/identity/print" });
    assert.equal(sawChallengeLogin, true);
    assert.equal(res.items[0].name, "legacy-ok");
  });

  it("RouterOsRestClient sends spec-compliant GET/PUT/PATCH/DELETE/POST print & normalizes errors", async () => {
    const requests: Array<{
      method: string;
      url: string;
      auth: string | undefined;
      contentType: string | undefined;
      body: unknown;
    }> = [];

    const httpServer = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        const rawBody = Buffer.concat(chunks).toString("utf8");
        const body = rawBody ? JSON.parse(rawBody) : undefined;
        requests.push({
          method: req.method ?? "",
          url: req.url ?? "",
          auth: req.headers.authorization,
          contentType: req.headers["content-type"],
          body,
        });

        res.setHeader("Content-Type", "application/json");
        if (req.url === "/rest/system/identity") {
          res.writeHead(200);
          res.end(JSON.stringify({ name: "MikroTik-Lab" }));
          return;
        }
        if (req.url === "/rest/ip/address" && req.method === "PUT") {
          res.writeHead(201);
          res.end(JSON.stringify({ ".id": "*A1", address: body.address }));
          return;
        }
        if (req.url === "/rest/ip/firewall/filter/print" && req.method === "POST") {
          res.writeHead(200);
          res.end(JSON.stringify([{ ".id": "*1", chain: "forward", action: "accept" }]));
          return;
        }
        if (req.url === "/rest/timeout-test" && req.method === "POST") {
          res.writeHead(400);
          res.end(JSON.stringify({ error: 400, message: "Bad Request", detail: "Session closed" }));
          return;
        }
        res.writeHead(200);
        res.end(JSON.stringify({ ok: true }));
      });
    });

    await new Promise<void>((resolve) => httpServer.listen(0, "127.0.0.1", resolve));
    const addr = httpServer.address() as net.AddressInfo;
    closers.push(() => new Promise<void>((resolve) => httpServer.close(() => resolve())));

    const client = new RouterOsRestClient(
      createTestProfile({
        id: "rest-test",
        host: "127.0.0.1",
        rest: { enabled: true, protocol: "http", port: addr.port, basePath: "/rest", tlsVerify: true, timeoutMs: 5000 },
      })
    );

    const idRes = await client.get<{ name: string }>("system/identity");
    assert.equal(idRes.name, "MikroTik-Lab");

    const addRes = await client.put<{ ".id": string }>("ip/address", {
      address: "10.10.10.1/24",
      interface: "ether1",
    });
    assert.equal(addRes[".id"], "*A1");

    const printed = await client.print({
      menuPath: "/ip/firewall/filter",
      proplist: [".id", "chain", "action"],
      query: ["chain=forward", "disabled=false", "#&"],
      orderBy: "-bytes",
    });
    assert.equal(printed.length, 1);

    const postReq = requests.find((r) => r.url === "/rest/ip/firewall/filter/print");
    assert.ok(postReq);
    assert.equal(postReq.contentType, "application/json");
    assert.equal(
      postReq.auth,
      `Basic ${Buffer.from("mcp:secret", "utf8").toString("base64")}`
    );
    assert.deepEqual(postReq.body, {
      ".proplist": ".id,chain,action",
      ".query": ["chain=forward", "disabled=false", "#&"],
      "order-by": "-bytes",
    });

    await assert.rejects(
      () => client.post("timeout-test", {}),
      (err: unknown) =>
        err instanceof MikroTikError &&
        err.statusCode === 400 &&
        (err.hint?.includes("60-second") ?? false)
    );
  });

  it("RouterRegistry loads YAML configs with ${VAR:-default} env interpolation and multi-router rules", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mikrotik-mcp-test-"));
    closers.push(async () => {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    });

    const prevToken = process.env.TEST_MT_PASS;
    process.env.TEST_MT_PASS = "interpolated-pw";
    try {
      assert.equal(
        interpolateEnvPlaceholders("u=${UNSET_VAR:-fallback},p=${TEST_MT_PASS}"),
        "u=fallback,p=interpolated-pw"
      );

      const yamlPath = path.join(tmpDir, "routers.yaml");
      fs.writeFileSync(
        yamlPath,
        [
          "defaultRouter: edge-1",
          "routers:",
          "  edge-1:",
          "    host: 192.0.2.1",
          "    username: mcp",
          '    password: "${TEST_MT_PASS}"',
          "    tags: [vrrp, primary]",
          "  edge-2:",
          "    host: 192.0.2.2",
          "    username: mcp",
          '    password: "${TEST_MT_PASS_2:-default2}"',
          "    tags: [vrrp, backup]",
        ].join("\n"),
        "utf8"
      );

      const runtime = loadGatewayRuntimeConfig([
        "--http",
        "--config",
        yamlPath,
        "--port",
        "0",
      ]);
      const registry = RouterRegistry.fromEnvironment(runtime);

      assert.equal(registry.list().length, 2);
      assert.equal(registry.resolve().id, "edge-1");
      assert.equal(registry.resolve().password, "interpolated-pw");
      assert.equal(registry.resolve("edge-2").password, "default2");

      registry.setDefaultRouter(undefined);
      assert.throws(
        () => registry.resolve(),
        (err: unknown) =>
          err instanceof MikroTikError && err.message.includes("Multiple routers configured")
      );
    } finally {
      if (prevToken === undefined) delete process.env.TEST_MT_PASS;
      else process.env.TEST_MT_PASS = prevToken;
    }
  });

  it("buildPaginatedResult strictly enforces UTF-8 byte bounds via binary search", () => {
    const items = Array.from({ length: 40 }, (_, i) => ({
      ".id": `*${i + 1}`,
      comment: `Кириллица ${i}: ` + "x".repeat(400),
    }));

    const res = buildPaginatedResult({
      title: "Large List",
      router: "r1",
      protocol: "rest",
      menu: "ip/firewall/filter",
      allItems: items,
      limit: 40,
      offset: 0,
      responseFormat: "json",
      maxBytes: 4096,
    });

    assert.notEqual(res.isError, true);
    const text = res.content[0].type === "text" ? res.content[0].text : "";
    assert.ok(Buffer.byteLength(text, "utf8") <= 4096);

    const parsed = JSON.parse(text);
    assert.equal(parsed.truncated_for_size, true);
    assert.equal(parsed.has_more, true);
    assert.ok(parsed.count > 0 && parsed.count < 40);
    assert.equal(parsed.next_offset, parsed.count);
  });

  it("buildSingleResult gracefully truncates oversized single outputs without error", () => {
    const hugeText = "A".repeat(50000);
    const res = buildSingleResult({
      title: "Huge Command",
      router: "r1",
      protocol: "rest",
      data: hugeText,
      responseFormat: "markdown",
      maxBytes: 1000,
    });

    assert.equal(res.isError, undefined);
    assert.ok(res.content[0]);
    const text = (res.content[0] as { text: string }).text;
    assert.ok(text.includes("[OUTPUT TRUNCATED:"));
    assert.ok(Buffer.byteLength(text, "utf8") <= 1000);
  });

  it("RouterOsRestClient enforces maxConcurrent=1 per (device, account) and FIFO waiters", async () => {
    const client = new RouterOsRestClient(createTestProfile({ id: "rest-fifo", host: "127.0.0.1" }));
    closers.push(async () => client.close());
    const slots = client as unknown as {
      withSlot: (fn: () => Promise<void>) => Promise<void>;
      activeRequests: number;
    };
    const started: number[] = [];
    const releases = new Map<number, () => void>();
    const failure = new Error("synthetic request failure");
    let running = 0;
    let peak = 0;
    const start = (id: number) => slots.withSlot(() => {
      started.push(id);
      peak = Math.max(peak, ++running);
      return new Promise<void>((resolve, reject) => {
        releases.set(id, () => {
          releases.delete(id);
          running--;
          if (id === 3) reject(failure);
          else resolve();
        });
      });
    }).catch((err: unknown) => err);
    const tasks = [0, 1, 2, 3, 4].map(start);
    assert.deepEqual(started, [0]);

    releases.get(0)!();
    // This arrival runs after release, but before the awakened waiter's continuation.
    queueMicrotask(() => tasks.push(start(5)));
    await new Promise<void>((resolve) => setImmediate(resolve));
    const afterHandoff = [...started];
    const reserved = slots.activeRequests;

    // Drain successes and a queued failure, including any waiter awakened by that failure.
    while (releases.size > 0) {
      for (const release of [...releases.values()]) release();
      await new Promise<void>((resolve) => setImmediate(resolve));
    }
    const outcomes = await Promise.all(tasks);
    assert.deepEqual(afterHandoff, [0, 1]);
    assert.equal(reserved, 1);
    assert.equal(peak, 1);
    assert.deepEqual(started, [0, 1, 2, 3, 4, 5]);
    assert.equal(outcomes[3], failure);
    assert.equal(slots.activeRequests, 0);
  });

  it("TLS clients fail closed on missing or unreadable configured CA files without leaking paths", async (t) => {
    const secret = "ca-test-secret";
    const missingPath = path.join(os.tmpdir(), `${secret}-${crypto.randomUUID()}.pem`);
    // No network access is allowed even if a regression silently drops the CA.
    const dial = t.mock.method(tls, "connect", () => { throw new Error("Unexpected TLS dial"); });
    for (const caCertPath of [missingPath, os.tmpdir()]) {
      for (const tlsVerify of [true, false]) {
        const profile = createTestProfile({
          id: "ca-failure",
          host: "127.0.0.1",
          password: secret,
          rest: { enabled: true, protocol: "https", basePath: "/rest", tlsVerify, caCertPath, timeoutMs: 5000 },
          api: { enabled: true, tls: true, tlsVerify, caCertPath, timeoutMs: 5000 },
        });
        const checkError = (protocol: "rest" | "api") => (err: unknown) => {
          assert.ok(err instanceof MikroTikError);
          assert.equal(err.protocol, protocol);
          assert.match(err.message, /CA certificate/i);
          assert.equal(err.cause, undefined);
          const output = err.toActionableString() + JSON.stringify(err);
          assert.equal(output.includes(secret), false);
          assert.equal(output.includes(caCertPath), false);
          return true;
        };
        assert.throws(() => new RouterOsRestClient(profile), checkError("rest"));
        const binary = new RouterOsBinaryClient(profile);
        closers.push(() => binary.close());
        await assert.rejects(() => binary.connect(), checkError("api"));
        assert.equal(binary.isConnected(), false);
      }
    }
    assert.equal(dial.mock.callCount(), 0);
  });

  it("clients preserve default trust when CA is omitted and ignore CA paths on plaintext transports", async (t) => {
    const profile = createTestProfile({ id: "ca-optional", host: "127.0.0.1" });
    const rest = new RouterOsRestClient(profile);
    closers.push(async () => rest.close());
    const agent = (rest as unknown as { httpsAgent: { options: tls.ConnectionOptions } }).httpsAgent;
    assert.equal(agent.options.ca, undefined);
    assert.equal(agent.options.rejectUnauthorized, true);

    const stopBeforeNetwork = new Error("test stops before network access");
    const tlsDial = t.mock.method(tls, "connect", (options: tls.ConnectionOptions) => {
      assert.equal(options.ca, undefined);
      assert.equal(options.rejectUnauthorized, true);
      throw stopBeforeNetwork;
    });
    const binary = new RouterOsBinaryClient(profile);
    closers.push(() => binary.close());
    await assert.rejects(() => binary.connect(), (err) => err === stopBeforeNetwork);
    assert.equal(tlsDial.mock.callCount(), 1);

    const missingPath = path.join(os.tmpdir(), `missing-${crypto.randomUUID()}.pem`);
    const plainProfile = createTestProfile({
      ...profile,
      rest: { ...profile.rest, protocol: "http", caCertPath: missingPath },
      api: { ...profile.api, tls: false, caCertPath: missingPath },
    });
    const plainRest = new RouterOsRestClient(plainProfile);
    closers.push(async () => plainRest.close());
    const tcpDial = t.mock.method(net, "createConnection", () => { throw stopBeforeNetwork; });
    const plainBinary = new RouterOsBinaryClient(plainProfile);
    closers.push(() => plainBinary.close());
    await assert.rejects(() => plainBinary.connect(), (err) => err === stopBeforeNetwork);
    assert.equal(tcpDial.mock.callCount(), 1);
    assert.equal(tlsDial.mock.callCount(), 1);
  });

  it("RouterOsRestClient caps concurrent requests and retries transient ECONNRESET on GET", async () => {
    let currentInFlight = 0;
    let maxInFlight = 0;
    let retryAttempts = 0;

    const httpServer = http.createServer((req, res) => {
      const reqUrl = (req.url ?? "/").split("?")[0];
      if (reqUrl === "/rest/slow") {
        currentInFlight++;
        if (currentInFlight > maxInFlight) maxInFlight = currentInFlight;
        setTimeout(() => {
          currentInFlight--;
          res.setHeader("Content-Type", "application/json");
          res.end(JSON.stringify({ ok: true }));
        }, 35);
        return;
      }

      if (reqUrl === "/rest/retry-test") {
        retryAttempts++;
        if (retryAttempts === 1) {
          // Simulate premature TCP reset before HTTP headers from busy RouterOS www service
          req.socket.destroy();
          return;
        }
        res.setHeader("Content-Type", "application/json");
        res.end(JSON.stringify({ ok: true, attempt: retryAttempts }));
        return;
      }

      res.statusCode = 404;
      res.end(JSON.stringify({ error: 404, message: "Not Found" }));
    });

    await new Promise<void>((r) => httpServer.listen(0, "127.0.0.1", r));
    const addr = httpServer.address() as net.AddressInfo;
    closers.push(
      () =>
        new Promise<void>((resolve) => {
          httpServer.closeAllConnections?.();
          httpServer.close(() => resolve());
        })
    );

    const client = new RouterOsRestClient(
      createTestProfile({
        id: "rest-limit",
        host: "127.0.0.1",
        rest: { enabled: true, protocol: "http", port: addr.port, basePath: "/rest", tlsVerify: true, timeoutMs: 5000 },
      })
    );

    const slowResults = await Promise.all(
      Array.from({ length: 6 }, (_, i) => client.get<{ ok: boolean }>("slow", { i }))
    );
    assert.equal(slowResults.length, 6);
    assert.equal(maxInFlight, 1, `Expected maxInFlight=1 per (device, account), got ${maxInFlight}`);

    // Separate user account on the same router gets its own independent serialized queue
    const readClient = new RouterOsRestClient(
      createTestProfile({
        id: "rest-limit-read",
        host: "127.0.0.1",
        username: "mcp-reader",
        password: "secret",
        rest: { enabled: true, protocol: "http", port: addr.port, basePath: "/rest", tlsVerify: true, timeoutMs: 5000 },
      })
    );
    closers.push(async () => readClient.close());
    maxInFlight = 0;
    await Promise.all([
      client.get<{ ok: boolean }>("slow", { acct: "write" }),
      readClient.get<{ ok: boolean }>("slow", { acct: "read" }),
    ]);
    assert.equal(maxInFlight, 2, `Separate accounts on the same router should run concurrently, got ${maxInFlight}`);

    const retried = await client.get<{ ok: boolean; attempt: number }>("retry-test");
    assert.equal(retried.ok, true);
    assert.equal(retried.attempt, 2);
    assert.equal(retryAttempts, 2);
  });

  it("RouterManager.queryMenu falls back to sortItemsByOrderBy when Binary API rejects =order-by=", async () => {
    const preSorted = sortItemsByOrderBy(
      [
        { ".id": "*1", bytes: "50", name: "b" },
        { ".id": "*2", bytes: "200", name: "a" },
        { ".id": "*3", bytes: "200", name: "c" },
      ],
      "-bytes,name"
    );
    assert.deepEqual(
      preSorted.map((x) => x[".id"]),
      ["*2", "*3", "*1"]
    );

    const seenWords: string[][] = [];
    const serverSockets = new Set<net.Socket>();
    const apiServer = net.createServer((socket) => {
      serverSockets.add(socket);
      socket.on("close", () => serverSockets.delete(socket));
      const parser = new SentenceStreamParser();
      socket.on("error", () => {});
      socket.on("data", (chunk) => {
        for (const s of parser.push(chunk)) {
          const cmd = s.words[0];
          seenWords.push(s.words);
          const tagArr = s.tag ? [`.tag=${s.tag}`] : [];
          if (cmd === "/login") {
            socket.write(encodeSentence(["!done", ...tagArr]));
          } else if (cmd === "/ip/firewall/filter/print") {
            const hasOrderBy = s.words.some((w) => w.startsWith("=order-by="));
            if (hasOrderBy) {
              socket.write(
                encodeSentence(["!trap", "=message=unknown parameter (order-by)", ...tagArr])
              );
              socket.write(encodeSentence(["!done", ...tagArr]));
            } else {
              for (const row of [
                { ".id": "*1", bytes: "50", name: "b" },
                { ".id": "*2", bytes: "200", name: "a" },
                { ".id": "*3", bytes: "200", name: "c" },
              ]) {
                socket.write(
                  encodeSentence([
                    "!re",
                    `=.id=${row[".id"]}`,
                    `=bytes=${row.bytes}`,
                    `=name=${row.name}`,
                    ...tagArr,
                  ])
                );
              }
              socket.write(encodeSentence(["!done", ...tagArr]));
            }
          } else if (cmd === "/quit") {
            socket.end();
          } else {
            socket.write(encodeSentence(["!done", ...tagArr]));
          }
        }
      });
    });

    await new Promise<void>((r) => apiServer.listen(0, "127.0.0.1", r));
    const apiPort = (apiServer.address() as net.AddressInfo).port;
    const registry = new RouterRegistry(
      [
        createTestProfile({
          id: "api-r1",
          host: "127.0.0.1",
          rest: { enabled: false },
          api: { enabled: true, tls: false, port: apiPort },
        }),
      ],
      "api-r1"
    );
    const manager = new RouterManager(registry);
    // Push apiServer close first so afterEach pops manager.closeAll() before closing the TCP listener
    closers.push(
      () =>
        new Promise<void>((resolve) => {
          for (const sock of serverSockets) sock.destroy();
          apiServer.close(() => resolve());
        })
    );
    closers.push(() => manager.closeAll());

    const res = await manager.queryMenu({
      routerId: "api-r1",
      menuPath: "ip/firewall/filter",
      orderBy: "-bytes,name",
      protocol: "api",
    });

    assert.equal(res.protocol, "api");
    assert.deepEqual(
      res.items.map((x) => x[".id"]),
      ["*2", "*3", "*1"]
    );
    const filterCalls = seenWords.filter((w) => w[0] === "/ip/firewall/filter/print");
    assert.equal(filterCalls.length, 2);
    assert.ok(filterCalls[0].some((w) => w === "=order-by=-bytes,name"));
    assert.ok(!filterCalls[1].some((w) => w.startsWith("=order-by=")));
  });

  it("blocks REST path traversal and omits Basic Auth credentials from error causes", async () => {
    assert.equal(buildRestPath("/rest", "file/*F1"), "/rest/file/*F1");
    assert.equal(buildUrlPathWithId("file", "*F1"), "file/*F1");

    assert.throws(() => buildRestPath("/rest", "ip/address/../../system/shutdown"));
    assert.throws(() => buildRestPath("/rest", "ip/address/%2e%2e/system"));
    assert.throws(() => buildRestPath("/rest", "ip/address?foo=1"));
    assert.throws(() => buildUrlPathWithId("ip/address", "../system"));
    assert.throws(() => buildUrlPathWithId("ip/address", "*1/extra"));

    const httpServer = http.createServer((_req, res) => {
      res.statusCode = 401;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: 401, message: "Unauthorized" }));
    });
    await new Promise<void>((r) => httpServer.listen(0, "127.0.0.1", r));
    const port = (httpServer.address() as net.AddressInfo).port;
    closers.push(
      () =>
        new Promise<void>((resolve) => {
          httpServer.closeAllConnections?.();
          httpServer.close(() => resolve());
        })
    );

    const secretPw = "ultra-secret-router-password-999";
    const client = new RouterOsRestClient(
      createTestProfile({
        id: "cred-check",
        host: "127.0.0.1",
        password: secretPw,
        rest: { enabled: true, protocol: "http", port, tlsVerify: false },
      })
    );

    await assert.rejects(
      () => client.get("system/resource"),
      (err: unknown) => {
        assert.ok(err instanceof MikroTikError);
        const serialized = JSON.stringify({
          msg: err.toActionableString(),
          causeMsg: err.cause instanceof Error ? err.cause.message : err.cause,
          causeKeys: err.cause && typeof err.cause === "object" ? Object.keys(err.cause) : [],
        });
        assert.equal(serialized.includes(secretPw), false);
        assert.equal("config" in ((err.cause as object) ?? {}), false);
        return true;
      }
    );
  });

  it("RouterOsBinaryClient rejects in-flight commands on close() and ignores stale old-socket close events on reconnect", async () => {
    const serverSockets: net.Socket[] = [];
    let notifySlowNoop: (() => void) | undefined;
    const slowNoopSeen = new Promise<void>((r) => {
      notifySlowNoop = r;
    });
    const apiServer = net.createServer((socket) => {
      serverSockets.push(socket);
      const parser = new SentenceStreamParser();
      socket.on("error", () => {});
      socket.on("data", (chunk) => {
        for (const s of parser.push(chunk)) {
          const cmd = s.words[0];
          const tagArr = s.tag ? [`.tag=${s.tag}`] : [];
          if (cmd === "/login") {
            socket.write(encodeSentence(["!done", ...tagArr]));
          } else if (cmd === "/slow/noop") {
            // Intentionally never reply to test close() rejection
            notifySlowNoop?.();
          } else if (cmd === "/system/identity/print") {
            socket.write(encodeSentence(["!re", "=name=reconnected-ok", ...tagArr]));
            socket.write(encodeSentence(["!done", ...tagArr]));
          } else if (cmd === "/quit") {
            // Delay TCP close by 20ms so it races after client reconnects
            setTimeout(() => socket.end(), 20);
          }
        }
      });
    });

    await new Promise<void>((r) => apiServer.listen(0, "127.0.0.1", r));
    const apiPort = (apiServer.address() as net.AddressInfo).port;
    const client = new RouterOsBinaryClient(
      createTestProfile({
        id: "bin-race",
        host: "127.0.0.1",
        api: { enabled: true, tls: false, port: apiPort, timeoutMs: 5000 },
      })
    );
    closers.push(
      () =>
        new Promise<void>((resolve) => {
          for (const sock of serverSockets) sock.destroy();
          apiServer.close(() => resolve());
        })
    );
    closers.push(() => client.close());

    await client.connect();
    const inflight = client.execute({ command: "/slow/noop" });
    await slowNoopSeen;
    await client.close();

    // Calling close() must immediately reject pending execute() rather than waiting 5000ms
    await assert.rejects(() => inflight, /closed/);

    // Reconnect immediately while old server socket closes ~20ms later
    await client.connect();
    await new Promise((r) => setTimeout(r, 40));
    assert.equal(client.isConnected(), true);
    const after = await client.execute({ command: "/system/identity/print" });
    assert.equal(after.items[0]?.name, "reconnected-ok");
  });

  it("RouterRegistry preserves ${ENV_VAR} placeholders on unmodified entries and enables tlsVerify when caCertPath is set", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mikrotik-persist-test-"));
    closers.push(async () => {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    });

    const prevEnv = {
      PASS: process.env.TEST_MT_RAW_PASS,
      HOST: process.env.MIKROTIK_HOST,
      CA: process.env.MIKROTIK_CA_CERT_PATH,
      VERIFY: process.env.MIKROTIK_TLS_VERIFY,
    };

    try {
      process.env.TEST_MT_RAW_PASS = "resolved-secret-value";
      const yamlPath = path.join(tmpDir, "routers.yaml");
      fs.writeFileSync(
        yamlPath,
        [
          "defaultRouter: edge-1",
          "routers:",
          "  edge-1:",
          "    host: 192.0.2.10",
          "    username: mcp",
          '    password: "${TEST_MT_RAW_PASS}"',
        ].join("\n"),
        "utf8"
      );

      const runtime = loadGatewayRuntimeConfig(["--stdio", "--config", yamlPath]);
      const registry = RouterRegistry.fromEnvironment(runtime);
      assert.equal(registry.resolve("edge-1").password, "resolved-secret-value");

      const rawPersistEntry = registry.getEntryForPersistence("edge-1") as Record<string, unknown>;
      assert.equal(rawPersistEntry.password, "${TEST_MT_RAW_PASS}");

      // When MIKROTIK_CA_CERT_PATH is set without MIKROTIK_TLS_VERIFY, tlsVerify defaults to true
      process.env.MIKROTIK_HOST = "192.0.2.50";
      process.env.MIKROTIK_CA_CERT_PATH = "/etc/ssl/certs/custom-ca.pem";
      delete process.env.MIKROTIK_TLS_VERIFY;
      const singleReg = RouterRegistry.fromEnvironment(
        loadGatewayRuntimeConfig(["--stdio"])
      );
      const singleProf = singleReg.resolve("default");
      assert.equal(singleProf.rest.tlsVerify, true);
      assert.equal(singleProf.api.tlsVerify, true);
    } finally {
      if (prevEnv.PASS === undefined) delete process.env.TEST_MT_RAW_PASS;
      else process.env.TEST_MT_RAW_PASS = prevEnv.PASS;
      if (prevEnv.HOST === undefined) delete process.env.MIKROTIK_HOST;
      else process.env.MIKROTIK_HOST = prevEnv.HOST;
      if (prevEnv.CA === undefined) delete process.env.MIKROTIK_CA_CERT_PATH;
      else process.env.MIKROTIK_CA_CERT_PATH = prevEnv.CA;
      if (prevEnv.VERIFY === undefined) delete process.env.MIKROTIK_TLS_VERIFY;
      else process.env.MIKROTIK_TLS_VERIFY = prevEnv.VERIFY;
    }
  });
});
