import fs from "node:fs";
import net from "node:net";
import tls from "node:tls";
import crypto from "node:crypto";
import { RouterProfile, resolveApiPort } from "../config/schema.js";
import {
  DecodedSentence,
  SentenceStreamParser,
  buildSentenceWords,
  encodeSentence,
} from "./binary-protocol.js";
import { MikroTikError, describeTrapCategory } from "./errors.js";

export interface ApiCommandOptions {
  command: string;
  params?: Record<string, string | number | boolean | undefined>;
  queries?: string[];
  proplist?: string[] | string;
  orderBy?: string;
  timeoutMs?: number;
}

export interface ApiCommandResult {
  items: Record<string, string>[];
  doneAttributes: Record<string, string>;
  empty: boolean;
}

export interface ApiStreamOptions extends ApiCommandOptions {
  durationMs: number;
  maxItems: number;
}

interface PendingTag {
  onSentence: (sentence: DecodedSentence) => void;
  onError: (err: Error) => void;
}

/**
 * Native async MikroTik RouterOS Binary API client (`api` 8728 / `api-ssl` 8729).
 * Supports ROS 7.18+ `!empty` replies, `.tag` multiplexing, `/cancel` for streaming
 * commands (`torch`, `monitor-traffic`, `listen`), and automatic reconnect.
 */
export class RouterOsBinaryClient {
  private readonly profile: RouterProfile;
  private socket: net.Socket | tls.TLSSocket | null = null;
  private readonly parser = new SentenceStreamParser();
  private readonly pendingByTag = new Map<string, PendingTag>();
  private untaggedQueue: PendingTag[] = [];
  private tagCounter = 0;
  private loggedIn = false;
  private connectPromise: Promise<void> | null = null;

  constructor(profile: RouterProfile) {
    this.profile = profile;
  }

  isConnected(): boolean {
    return (
      this.socket !== null &&
      !this.socket.destroyed &&
      this.socket.writable &&
      this.loggedIn
    );
  }

  async connect(): Promise<void> {
    if (this.isConnected()) return;
    if (this.connectPromise) return this.connectPromise;

    this.connectPromise = this._connectAndLogin().finally(() => {
      this.connectPromise = null;
    });
    return this.connectPromise;
  }

  private async _connectAndLogin(): Promise<void> {
    await this.close();
    this.parser.reset();

    const api = this.profile.api;
    const port = resolveApiPort(api);
    const timeoutMs = api.timeoutMs;

    await new Promise<void>((resolve, reject) => {
      let settled = false;
      const fail = (err: Error) => {
        if (settled) return;
        settled = true;
        socket.destroy();
        reject(
          new MikroTikError(
            `Binary API connection to ${this.profile.host}:${port} failed: ${err.message}`,
            {
              routerId: this.profile.id,
              protocol: "api",
              hint: api.tls
                ? "Verify api-ssl (port 8729) is enabled with a certificate in /ip/service, or set api.tlsVerify=false for self-signed certs."
                : "Verify api (port 8728) is enabled in /ip/service and reachable through firewall.",
              cause: err,
            }
          )
        );
      };

      const onConnect = () => {
        if (settled) return;
        settled = true;
        socket.setTimeout(0);
        resolve();
      };

      let socket: net.Socket | tls.TLSSocket;
      if (api.tls) {
        let ca: Buffer | undefined;
        if (api.caCertPath !== undefined) {
          try {
            ca = fs.readFileSync(api.caCertPath);
          } catch {
            throw new MikroTikError("Unable to read configured Binary API CA certificate.", {
              routerId: this.profile.id,
              protocol: "api",
              hint: "Check api.caCertPath points to a readable CA certificate file.",
            });
          }
        }
        socket = tls.connect(
          {
            host: this.profile.host,
            port,
            rejectUnauthorized: api.tlsVerify,
            ca,
            servername: net.isIP(this.profile.host)
              ? undefined
              : this.profile.host,
          },
          onConnect
        );
      } else {
        socket = net.createConnection({ host: this.profile.host, port }, onConnect);
      }

      socket.setTimeout(timeoutMs, () => {
        fail(new Error(`Connection timed out after ${timeoutMs}ms`));
      });
      socket.once("error", fail);

      socket.on("data", (chunk: Buffer) => {
        if (this.socket !== socket) return;
        this.handleChunk(chunk);
      });

      socket.on("close", () => {
        // Ignore delayed close events from previously replaced/closed sockets
        if (this.socket !== socket) return;
        this.handleDisconnect(
          new MikroTikError("Binary API socket closed unexpectedly", {
            routerId: this.profile.id,
            protocol: "api",
          })
        );
      });

      socket.on("error", (err: Error) => {
        if (this.socket !== socket) return;
        if (settled) {
          this.handleDisconnect(
            new MikroTikError(`Binary API socket error: ${err.message}`, {
              routerId: this.profile.id,
              protocol: "api",
              cause: err,
            })
          );
        }
      });

      this.socket = socket;
    });

    // Perform ROS 6.43+ / ROS 7.x single-step login
    const loginRes = await this._sendRawSentence([
      "/login",
      `=name=${this.profile.username}`,
      `=password=${this.profile.password}`,
    ]);

    // Legacy challenge-response fallback if router returned =ret=
    if (loginRes.doneAttributes.ret) {
      const challenge = Buffer.from(loginRes.doneAttributes.ret, "hex");
      const md5 = crypto
        .createHash("md5")
        .update(Buffer.from([0x00]))
        .update(Buffer.from(this.profile.password, "utf8"))
        .update(challenge)
        .digest("hex");

      await this._sendRawSentence([
        "/login",
        `=name=${this.profile.username}`,
        `=response=00${md5}`,
      ]);
    }

    this.loggedIn = true;
  }

  private handleChunk(chunk: Buffer): void {
    let sentences: DecodedSentence[];
    try {
      sentences = this.parser.push(chunk);
    } catch (err) {
      this.handleDisconnect(
        err instanceof Error ? err : new Error(String(err))
      );
      return;
    }

    for (const sentence of sentences) {
      if (sentence.type === "!fatal") {
        const msg =
          sentence.attributes.message ||
          sentence.words.slice(1).join(" ") ||
          "Fatal API error from router";
        const fatalErr = new MikroTikError(`Router fatal error: ${msg}`, {
          routerId: this.profile.id,
          protocol: "api",
        });
        if (sentence.tag && this.pendingByTag.has(sentence.tag)) {
          const handler = this.pendingByTag.get(sentence.tag)!;
          this.pendingByTag.delete(sentence.tag);
          handler.onError(fatalErr);
        }
        this.handleDisconnect(fatalErr);
        return;
      }

      if (sentence.tag !== undefined) {
        const handler = this.pendingByTag.get(sentence.tag);
        if (handler) {
          handler.onSentence(sentence);
        }
      } else if (this.untaggedQueue.length > 0) {
        const handler = this.untaggedQueue[0];
        handler.onSentence(sentence);
      }
    }
  }

  private handleDisconnect(err: Error): void {
    this.loggedIn = false;
    this.socket = null;
    for (const pending of this.pendingByTag.values()) {
      pending.onError(err);
    }
    this.pendingByTag.clear();
    for (const pending of this.untaggedQueue) {
      pending.onError(err);
    }
    this.untaggedQueue = [];
  }

  private nextTag(): string {
    this.tagCounter = (this.tagCounter + 1) % 1_000_000_000;
    return `t${this.tagCounter}`;
  }

  private async _sendRawSentence(
    words: string[],
    timeoutMs?: number
  ): Promise<ApiCommandResult> {
    if (!this.socket || this.socket.destroyed) {
      throw new MikroTikError("Binary API socket is not connected", {
        routerId: this.profile.id,
        protocol: "api",
      });
    }

    const socket = this.socket;
    const effectiveTimeout = timeoutMs ?? this.profile.api.timeoutMs;

    return new Promise<ApiCommandResult>((resolve, reject) => {
      const items: Record<string, string>[] = [];
      let doneAttributes: Record<string, string> = {};
      let empty = false;
      let trapMessage: string | undefined;
      let trapCategory: number | undefined;
      let finished = false;

      const timer = setTimeout(() => {
        if (finished) return;
        finished = true;
        this.untaggedQueue = this.untaggedQueue.filter((h) => h !== handler);
        reject(
          new MikroTikError(
            `Binary API command '${words[0]}' timed out after ${effectiveTimeout}ms`,
            {
              routerId: this.profile.id,
              protocol: "api",
            }
          )
        );
      }, effectiveTimeout);

      const finish = (err?: Error) => {
        if (finished) return;
        finished = true;
        clearTimeout(timer);
        this.untaggedQueue = this.untaggedQueue.filter((h) => h !== handler);
        if (err) reject(err);
        else resolve({ items, doneAttributes, empty });
      };

      const handler: PendingTag = {
        onSentence: (sentence) => {
          if (sentence.type === "!re") {
            items.push(sentence.attributes);
          } else if (sentence.type === "!empty") {
            empty = true;
          } else if (sentence.type === "!trap") {
            trapMessage = sentence.attributes.message ?? "RouterOS API trap";
            if (sentence.attributes.category !== undefined) {
              const parsed = Number.parseInt(sentence.attributes.category, 10);
              if (Number.isFinite(parsed)) trapCategory = parsed;
            }
          } else if (sentence.type === "!done") {
            doneAttributes = sentence.attributes;
            if (trapMessage !== undefined) {
              finish(
                new MikroTikError(trapMessage, {
                  routerId: this.profile.id,
                  protocol: "api",
                  category: trapCategory,
                  detail: describeTrapCategory(trapCategory),
                  hint: "Verify command path, parameters, and user group 'api' permissions.",
                })
              );
            } else {
              finish();
            }
          }
        },
        onError: (err) => finish(err),
      };

      this.untaggedQueue.push(handler);
      socket.write(encodeSentence(words), (writeErr) => {
        if (writeErr) finish(writeErr);
      });
    });
  }

  /**
   * Execute a tagged RouterOS Binary API command and await its complete response.
   */
  async execute(opts: ApiCommandOptions): Promise<ApiCommandResult> {
    await this.connect();
    const socket = this.socket;
    if (!socket || socket.destroyed) {
      throw new MikroTikError("Binary API socket lost before write", {
        routerId: this.profile.id,
        protocol: "api",
      });
    }

    const tag = this.nextTag();
    const words = buildSentenceWords({
      command: opts.command,
      params: opts.params,
      queries: opts.queries,
      proplist: opts.proplist,
      orderBy: opts.orderBy,
      tag,
    });
    const effectiveTimeout = opts.timeoutMs ?? this.profile.api.timeoutMs;

    return new Promise<ApiCommandResult>((resolve, reject) => {
      const items: Record<string, string>[] = [];
      let doneAttributes: Record<string, string> = {};
      let empty = false;
      let trapMessage: string | undefined;
      let trapCategory: number | undefined;
      let finished = false;

      const timer = setTimeout(() => {
        if (finished) return;
        finished = true;
        this.pendingByTag.delete(tag);
        // Best effort /cancel only on the command's socket, with an isolated acknowledgement tag.
        if (this.socket === socket && !socket.destroyed) {
          const cancelTag = this.nextTag();
          socket.write(encodeSentence(["/cancel", `=tag=${tag}`, `.tag=${cancelTag}`]));
        }
        reject(
          new MikroTikError(
            `Binary API command '${opts.command}' timed out after ${effectiveTimeout}ms`,
            {
              routerId: this.profile.id,
              protocol: "api",
              hint: "Increase timeoutMs or use mikrotik_monitor_traffic / mikrotik_torch for streaming commands.",
            }
          )
        );
      }, effectiveTimeout);

      const finish = (err?: Error) => {
        if (finished) return;
        finished = true;
        clearTimeout(timer);
        this.pendingByTag.delete(tag);
        if (err) reject(err);
        else resolve({ items, doneAttributes, empty });
      };

      this.pendingByTag.set(tag, {
        onSentence: (sentence) => {
          if (sentence.type === "!re") {
            items.push(sentence.attributes);
          } else if (sentence.type === "!empty") {
            empty = true;
          } else if (sentence.type === "!trap") {
            trapMessage = sentence.attributes.message ?? "RouterOS API trap";
            if (sentence.attributes.category !== undefined) {
              const parsed = Number.parseInt(sentence.attributes.category, 10);
              if (Number.isFinite(parsed)) trapCategory = parsed;
            }
          } else if (sentence.type === "!done") {
            doneAttributes = sentence.attributes;
            if (trapMessage !== undefined) {
              finish(
                new MikroTikError(trapMessage, {
                  routerId: this.profile.id,
                  protocol: "api",
                  category: trapCategory,
                  detail: describeTrapCategory(trapCategory),
                  hint: "Verify command syntax with mikrotik_console_inspect.",
                })
              );
            } else {
              finish();
            }
          }
        },
        onError: (err) => finish(err),
      });

      socket.write(encodeSentence(words), (writeErr) => {
        if (writeErr) finish(writeErr);
      });
    });
  }

  /**
   * Run a streaming command (e.g. /interface/monitor-traffic, /tool/torch, /listen)
   * for up to `durationMs` or `maxItems`, then cleanly send `/cancel` with `=tag=...`.
   */
  async stream(opts: ApiStreamOptions): Promise<{
    items: Record<string, string>[];
    cancelled: boolean;
  }> {
    await this.connect();
    const socket = this.socket;
    if (!socket || socket.destroyed) {
      throw new MikroTikError("Binary API socket lost before streaming", {
        routerId: this.profile.id,
        protocol: "api",
      });
    }

    const tag = this.nextTag();
    const words = buildSentenceWords({
      command: opts.command,
      params: opts.params,
      queries: opts.queries,
      proplist: opts.proplist,
      orderBy: opts.orderBy,
      tag,
    });

    return new Promise((resolve, reject) => {
      const items: Record<string, string>[] = [];
      let finished = false;
      let cancelSent = false;
      let trapError: MikroTikError | undefined;

      const sendCancel = () => {
        if (cancelSent || finished) return;
        cancelSent = true;
        const cancelTag = this.nextTag();
        this.pendingByTag.set(cancelTag, {
          onSentence: (s) => {
            if (s.type === "!done" || s.type === "!trap") {
              this.pendingByTag.delete(cancelTag);
            }
          },
          onError: () => {
            this.pendingByTag.delete(cancelTag);
          },
        });
        if (this.socket && !this.socket.destroyed) {
          this.socket.write(
            encodeSentence(["/cancel", `=tag=${tag}`, `.tag=${cancelTag}`])
          );
        }
        // Grace timer in case router doesn't flush !done promptly
        setTimeout(() => {
          this.pendingByTag.delete(cancelTag);
          finish();
        }, 1000).unref();
      };

      const durationTimer = setTimeout(() => {
        sendCancel();
      }, opts.durationMs);

      const finish = (err?: Error) => {
        if (finished) return;
        finished = true;
        clearTimeout(durationTimer);
        this.pendingByTag.delete(tag);
        if (err) reject(err);
        else if (trapError && items.length === 0) reject(trapError);
        else resolve({ items, cancelled: cancelSent });
      };

      this.pendingByTag.set(tag, {
        onSentence: (sentence) => {
          if (sentence.type === "!re") {
            items.push(sentence.attributes);
            if (items.length >= opts.maxItems) {
              sendCancel();
            }
          } else if (sentence.type === "!trap") {
            const msg = sentence.attributes.message ?? "";
            // Category 2 ("execution of command interrupted") is expected on /cancel
            const cat = sentence.attributes.category
              ? Number.parseInt(sentence.attributes.category, 10)
              : undefined;
            if (cat !== 2 && !msg.toLowerCase().includes("interrupted")) {
              trapError = new MikroTikError(msg || "Streaming API trap", {
                routerId: this.profile.id,
                protocol: "api",
                category: cat,
                detail: describeTrapCategory(cat),
              });
            }
          } else if (sentence.type === "!done") {
            finish();
          }
        },
        onError: (err) => finish(err),
      });

      socket.write(encodeSentence(words), (writeErr) => {
        if (writeErr) finish(writeErr);
      });
    });
  }

  async close(): Promise<void> {
    this.loggedIn = false;
    const sock = this.socket;
    this.socket = null;
    this.handleDisconnect(
      new MikroTikError("Binary API client closed", {
        routerId: this.profile.id,
        protocol: "api",
      })
    );
    if (sock && !sock.destroyed) {
      sock.removeAllListeners("data");
      sock.removeAllListeners("close");
      sock.removeAllListeners("error");
      sock.on("error", () => {});
      try {
        sock.end(encodeSentence(["/quit"]));
      } catch {
        // Ignore write error on closing socket
      }
      setTimeout(() => {
        if (!sock.destroyed) sock.destroy();
      }, 50).unref();
    }
  }
}
