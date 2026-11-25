import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";

// Structural regression checks only: these do not execute or validate RouterOS syntax.
const script = fs.readFileSync(new URL("../mikrotik-standard-hardening.rsc", import.meta.url), "utf8");
const commands = script.split("\n").filter((line) => !line.trimStart().startsWith("#")).join("\n");

describe("Hardening script safety structure (offline)", () => {
  it("does not disable API TLS or REST TLS management services", () => {
    assert.doesNotMatch(commands, /\/ip service disable (?:api-ssl|www-ssl)/);
    assert.doesNotMatch(commands, /\/ip service set (?:api-ssl|www-ssl).*disabled=yes/);
    assert.match(commands, /www-ssl has no configured certificate; service state preserved/);
  });

  for (const [table, variable] of [["raw", "oldRaw"], ["filter", "oldFilter"], ["mangle", "oldMangle"]]) {
    it(`${table}: snapshots old IDs and removes them only after adding replacement rules`, () => {
      const snapshot = commands.indexOf(`:local ${variable} [/ip firewall ${table} find`);
      const firstAdd = commands.indexOf(`/ip firewall ${table} add`);
      const lastAdd = commands.lastIndexOf(`/ip firewall ${table} add`);
      const removal = commands.indexOf(`:foreach oldId in=$${variable} do={`);
      assert.ok(snapshot >= 0 && snapshot < firstAdd);
      assert.ok(lastAdd < removal);
      assert.equal(commands.match(new RegExp(`/ip firewall ${table} remove`, "g"))?.length, 1);
      assert.doesNotMatch(commands, new RegExp(`/ip firewall ${table} remove \\[find`));
    });
  }

  it("excludes old baseline rules from anchors so re-import recreates base protection", () => {
    for (const anchor of ["wanInDrop", "fwdAnchor"]) {
      const line = commands.split("\n").find((row) => row.includes(`:local ${anchor} `));
      assert.ok(line?.includes('!(comment~"^\\\\[STD-SEC\\\\]")'));
    }
  });

  it("stages isolated detectors before switching existing hooks, without a second active jump", () => {
    for (const [table, chain, hook] of [["raw", "scanChain", "scanHook"], ["filter", "mgmtChain", "mgmtHook"], ["filter", "httpsChain", "httpsHook"]]) {
      const lastDetector = commands.lastIndexOf(`/ip firewall ${table} add chain=$${chain}`);
      const switchHook = commands.indexOf(`/ip firewall ${table} set $${hook} jump-target=$${chain}`);
      assert.ok(lastDetector >= 0 && switchHook > lastDetector);
      assert.match(commands, new RegExp(`\\$oldId != \\$${hook}`));
    }
    assert.equal(commands.split(':if ([:len [:tostr $mgmtHook]] = 0) do={').length - 1, 2);
    assert.doesNotMatch(commands, /chain="(?:bf-mgmt-protect|bf-https-guard|portscan-detect)"/);
    assert.match(commands, /:while .*chain=\$scanChain \|\| jump-target=\$scanChain/);
    assert.match(commands, /:while .*chain=\$mgmtChain \|\| jump-target=\$mgmtChain/);
  });

  it("keeps early blocked-source drops ahead of a reused RAW detector hook", () => {
    const beforeHook = commands.split("\n").filter((line) => line.includes("action=drop place-before=$scanHook"));
    assert.equal(beforeHook.length, 2);
    assert.ok(beforeHook.some((line) => line.includes('src-address-list="Port_Scan_Drop"')));
    assert.ok(beforeHook.some((line) => line.includes('src-address-list="Bruteforce_Drop"')));
  });

  it("keeps base input accept/drop rules ahead of a reused filter Anti-BF hook on re-import", () => {
    const beforeBaseHook = commands.split("\n").filter((line) => line.includes("place-before=$baseHook"));
    assert.equal(beforeBaseHook.length, 3);
    assert.ok(beforeBaseHook[0]?.includes("connection-state=established,related,untracked"));
    assert.ok(beforeBaseHook[1]?.includes("connection-state=invalid action=drop"));
    assert.ok(beforeBaseHook[2]?.includes("in-interface-list=LAN action=accept"));
  });

  it("limits the XMAS detector to FIN/PSH/URG without SYN/RST/ACK", () => {
    const xmasRule = commands.split("\n").find((line) => line.includes('log-prefix="PORTSCAN_XMAS"'));
    assert.ok(xmasRule?.includes("tcp-flags=fin,psh,urg,!syn,!rst,!ack"));
  });
});
