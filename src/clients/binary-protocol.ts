/**
 * Low-level MikroTik RouterOS Binary API sentence & word length codec.
 * Compliant with RouterOS 7.24+ official API specification:
 *  - Variable-length word length encoding (1..5 bytes)
 *  - Sentences terminated by zero-length word (0x00)
 *  - Reply words: !re, !done, !trap, !fatal, !empty (ROS 7.18+)
 *  - .tag multiplexing & attribute/query word encoding
 */

export type ReplyType = "!re" | "!done" | "!trap" | "!fatal" | "!empty";

export interface DecodedSentence {
  words: string[];
  type: ReplyType | "unknown";
  attributes: Record<string, string>;
  tag?: string;
}

/**
 * Encode a single byte-length prefix according to the MikroTik RouterOS API spec.
 */
export function encodeWordLength(len: number): Buffer {
  if (!Number.isInteger(len) || len < 0) {
    throw new RangeError(`Invalid RouterOS API word length: ${len}`);
  }
  if (len < 0x80) {
    return Buffer.from([len]);
  }
  if (len < 0x4000) {
    const val = len | 0x8000;
    return Buffer.from([(val >> 8) & 0xff, val & 0xff]);
  }
  if (len < 0x200000) {
    const val = len | 0xc00000;
    return Buffer.from([
      (val >> 16) & 0xff,
      (val >> 8) & 0xff,
      val & 0xff,
    ]);
  }
  if (len < 0x10000000) {
    const val = len | 0xe0000000;
    return Buffer.from([
      (val >>> 24) & 0xff,
      (val >>> 16) & 0xff,
      (val >>> 8) & 0xff,
      val & 0xff,
    ]);
  }
  // 5-byte form: 0xF0 followed by 4-byte unsigned length
  const buf = Buffer.allocUnsafe(5);
  buf[0] = 0xf0;
  buf.writeUInt32BE(len >>> 0, 1);
  return buf;
}

/**
 * Encode a list of words into a complete RouterOS API sentence terminated by 0x00.
 */
export function encodeSentence(words: string[]): Buffer {
  const chunks: Buffer[] = [];
  for (const word of words) {
    const payload = Buffer.from(word, "utf8");
    chunks.push(encodeWordLength(payload.length), payload);
  }
  // Zero-length terminator word
  chunks.push(Buffer.from([0x00]));
  return Buffer.concat(chunks);
}

/**
 * Attempt to decode a variable-length word prefix from a buffer at offset.
 * Returns null if more bytes are needed.
 */
export function decodeWordLength(
  buf: Buffer,
  offset: number
): { length: number; bytesRead: number } | null {
  if (offset >= buf.length) return null;
  const b0 = buf[offset];

  if ((b0 & 0x80) === 0x00) {
    return { length: b0, bytesRead: 1 };
  }
  if ((b0 & 0xc0) === 0x80) {
    if (offset + 2 > buf.length) return null;
    const b1 = buf[offset + 1];
    return { length: ((b0 & 0x3f) << 8) | b1, bytesRead: 2 };
  }
  if ((b0 & 0xe0) === 0xc0) {
    if (offset + 3 > buf.length) return null;
    const b1 = buf[offset + 1];
    const b2 = buf[offset + 2];
    return {
      length: ((b0 & 0x1f) << 16) | (b1 << 8) | b2,
      bytesRead: 3,
    };
  }
  if ((b0 & 0xf0) === 0xe0) {
    if (offset + 4 > buf.length) return null;
    const b1 = buf[offset + 1];
    const b2 = buf[offset + 2];
    const b3 = buf[offset + 3];
    return {
      length: ((b0 & 0x0f) << 24) | (b1 << 16) | (b2 << 8) | b3,
      bytesRead: 4,
    };
  }
  if (b0 === 0xf0) {
    if (offset + 5 > buf.length) return null;
    const length = buf.readUInt32BE(offset + 1);
    return { length, bytesRead: 5 };
  }
  throw new Error(`Invalid RouterOS API length prefix byte: 0x${b0.toString(16)}`);
}

/**
 * Streaming stateful parser for incoming RouterOS API words and sentences.
 */
export const MAX_API_WORD_BYTES = 16 * 1024 * 1024;

export class SentenceStreamParser {
  private buffer: Buffer = Buffer.alloc(0);
  private currentWords: string[] = [];
  private currentSentenceBytes = 0;

  push(chunk: Buffer): DecodedSentence[] {
    this.buffer =
      this.buffer.length === 0 ? chunk : Buffer.concat([this.buffer, chunk]);
    const sentences: DecodedSentence[] = [];
    let offset = 0;

    while (offset < this.buffer.length) {
      const header = decodeWordLength(this.buffer, offset);
      if (!header) break;

      if (header.length > MAX_API_WORD_BYTES) {
        throw new Error(
          `RouterOS API word length ${header.length} exceeds ${MAX_API_WORD_BYTES} byte safety limit`
        );
      }

      if (header.length === 0) {
        offset += header.bytesRead;
        // Empty word closes the current sentence (ignore standalone empty sentences)
        if (this.currentWords.length > 0) {
          sentences.push(parseSentence(this.currentWords));
          this.currentWords = [];
          this.currentSentenceBytes = 0;
        }
        continue;
      }

      const wordEnd = offset + header.bytesRead + header.length;
      if (wordEnd > this.buffer.length) {
        break;
      }

      this.currentSentenceBytes += header.length;
      if (this.currentSentenceBytes > MAX_API_WORD_BYTES * 2) {
        throw new Error("RouterOS API sentence exceeds 32 MiB safety limit");
      }

      const word = this.buffer
        .subarray(offset + header.bytesRead, wordEnd)
        .toString("utf8");
      this.currentWords.push(word);
      offset = wordEnd;
    }

    if (offset > 0) {
      this.buffer =
        offset >= this.buffer.length
          ? Buffer.alloc(0)
          : Buffer.from(this.buffer.subarray(offset));
    }

    return sentences;
  }

  reset(): void {
    this.buffer = Buffer.alloc(0);
    this.currentWords = [];
    this.currentSentenceBytes = 0;
  }
}

export function parseSentence(words: string[]): DecodedSentence {
  const first = words[0] ?? "";
  let type: DecodedSentence["type"] = "unknown";
  if (
    first === "!re" ||
    first === "!done" ||
    first === "!trap" ||
    first === "!fatal" ||
    first === "!empty"
  ) {
    type = first;
  }

  const attributes: Record<string, string> = {};
  let tag: string | undefined;

  for (let i = 1; i < words.length; i++) {
    const w = words[i];
    if (w.startsWith(".tag=")) {
      tag = w.slice(5);
      continue;
    }
    if (w.startsWith("=")) {
      const sep = w.indexOf("=", 1);
      if (sep !== -1) {
        const key = w.slice(1, sep);
        const val = w.slice(sep + 1);
        attributes[key] = val;
      } else {
        attributes[w.slice(1)] = "";
      }
    }
  }

  return { words, type, attributes, tag };
}

/**
 * Normalize a RouterOS command path for the Binary API (e.g. "ip/address/print" -> "/ip/address/print").
 */
export function normalizeApiCommand(command: string): string {
  const trimmed = command.trim().replace(/\/+/g, "/");
  return trimmed.startsWith("/") ? trimmed : `/${trimmed}`;
}

/**
 * Build a complete RouterOS Binary API sentence word array from command, params, queries, proplist, and tag.
 */
export interface BuildSentenceOptions {
  command: string;
  params?: Record<string, string | number | boolean | undefined>;
  queries?: string[];
  proplist?: string[] | string;
  orderBy?: string;
  tag?: string;
}

export function buildSentenceWords(opts: BuildSentenceOptions): string[] {
  const words: string[] = [normalizeApiCommand(opts.command)];

  if (opts.params) {
    for (const [k, v] of Object.entries(opts.params)) {
      if (v === undefined) continue;
      const key = k.startsWith("=") ? k.slice(1) : k;
      words.push(`=${key}=${String(v)}`);
    }
  }

  if (opts.proplist !== undefined) {
    const listStr = Array.isArray(opts.proplist)
      ? opts.proplist.join(",")
      : opts.proplist;
    if (listStr.trim().length > 0) {
      words.push(`=.proplist=${listStr}`);
    }
  }

  if (opts.orderBy !== undefined && opts.orderBy.trim().length > 0) {
    words.push(`=order-by=${opts.orderBy.trim()}`);
  }

  if (opts.queries) {
    for (const q of opts.queries) {
      const trimmed = q.trim();
      if (!trimmed) continue;
      words.push(trimmed.startsWith("?") ? trimmed : `?${trimmed}`);
    }
  }

  if (opts.tag !== undefined) {
    words.push(`.tag=${opts.tag}`);
  }

  return words;
}
