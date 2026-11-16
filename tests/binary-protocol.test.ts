import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  MAX_API_WORD_BYTES,
  SentenceStreamParser,
  buildSentenceWords,
  decodeWordLength,
  encodeSentence,
  encodeWordLength,
  normalizeApiCommand,
  parseSentence,
} from "../src/clients/binary-protocol.js";

describe("RouterOS Binary API protocol codec", () => {
  it("encodes and decodes 1..5 byte variable word lengths at exact spec boundaries", () => {
    const boundaries = [
      { len: 0, expectedBytes: 1 },
      { len: 0x7f, expectedBytes: 1 },
      { len: 0x80, expectedBytes: 2 },
      { len: 0x3fff, expectedBytes: 2 },
      { len: 0x4000, expectedBytes: 3 },
      { len: 0x1fffff, expectedBytes: 3 },
      { len: 0x200000, expectedBytes: 4 },
      { len: 0x0fffffff, expectedBytes: 4 },
      { len: 0x10000000, expectedBytes: 5 },
      { len: 0x20000000, expectedBytes: 5 },
    ];

    for (const { len, expectedBytes } of boundaries) {
      const encoded = encodeWordLength(len);
      assert.equal(encoded.length, expectedBytes, `len=${len}`);
      const decoded = decodeWordLength(encoded, 0);
      assert.deepEqual(decoded, { length: len, bytesRead: expectedBytes });
    }

    assert.throws(() => encodeWordLength(-1), RangeError);
    assert.throws(() => encodeWordLength(1.5), RangeError);
  });

  it("returns null on partial word length prefixes and decodes fragmented TCP chunks including UTF-8", () => {
    const s1 = encodeSentence([
      "!re",
      "=.id=*1",
      "=comment=Привет маршрутизатор 🚀",
      "=expr=a=b=c",
      ".tag=42",
    ]);
    const s2 = encodeSentence(["!empty", ".tag=42"]);
    const s3 = encodeSentence(["!done", "=ret=*9", ".tag=42"]);
    const stream = Buffer.concat([s1, s2, s3]);

    const parser = new SentenceStreamParser();
    const collected = [];
    // Feed byte-by-byte to stress length prefix & UTF-8 payload fragmentation
    for (let i = 0; i < stream.length; i++) {
      const chunk = stream.subarray(i, i + 1);
      collected.push(...parser.push(chunk));
    }

    assert.equal(collected.length, 3);
    assert.equal(collected[0].type, "!re");
    assert.equal(collected[0].tag, "42");
    assert.equal(collected[0].attributes[".id"], "*1");
    assert.equal(collected[0].attributes["comment"], "Привет маршрутизатор 🚀");
    assert.equal(collected[0].attributes["expr"], "a=b=c");

    assert.equal(collected[1].type, "!empty");
    assert.equal(collected[1].tag, "42");

    assert.equal(collected[2].type, "!done");
    assert.equal(collected[2].attributes["ret"], "*9");
    assert.equal(collected[2].tag, "42");
  });

  it("parses !trap categories and !fatal replies cleanly", () => {
    const trap = parseSentence([
      "!trap",
      "=category=2",
      "=message=interrupted",
      ".tag=7",
    ]);
    assert.equal(trap.type, "!trap");
    assert.equal(trap.attributes.category, "2");
    assert.equal(trap.attributes.message, "interrupted");
    assert.equal(trap.tag, "7");

    const fatal = parseSentence(["!fatal", "=message=session closed"]);
    assert.equal(fatal.type, "!fatal");
  });

  it("builds normalized RouterOS API sentences with proplist, order-by, queries, and tag", () => {
    assert.equal(normalizeApiCommand("ip//address/print"), "/ip/address/print");

    const words = buildSentenceWords({
      command: "ip/firewall/filter/print",
      params: { detail: "", "=custom": "val", ignored: undefined },
      proplist: [".id", "chain", "action"],
      orderBy: "-bytes,chain",
      queries: ["chain=forward", "?disabled=false", "?#&"],
      tag: "9",
    });

    assert.deepEqual(words, [
      "/ip/firewall/filter/print",
      "=detail=",
      "=custom=val",
      "=.proplist=.id,chain,action",
      "=order-by=-bytes,chain",
      "?chain=forward",
      "?disabled=false",
      "?#&",
      ".tag=9",
    ]);
  });

  it("rejects oversized RouterOS API word prefixes above MAX_API_WORD_BYTES to prevent OOM", () => {
    const parser = new SentenceStreamParser();
    // 5-byte prefix 0xF0 + 0x7F_FF_FF_FF (~2 GiB word length)
    const maliciousHeader = Buffer.from([0xf0, 0x7f, 0xff, 0xff, 0xff]);
    assert.throws(
      () => parser.push(maliciousHeader),
      (err: unknown) =>
        err instanceof Error &&
        err.message.includes(String(MAX_API_WORD_BYTES))
    );
  });
});
