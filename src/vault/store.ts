import { copyFileSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { createHash, randomUUID, timingSafeEqual } from "node:crypto";
import { decrypt, deriveKey, encrypt, newKdf, type VaultFile } from "./crypto.js";
import type { Router } from "../mikrotik/inventory.js";

export type Mode = "read-only" | "approval" | "free";

export interface Host {
  id: string;
  name: string;
  hostname: string;
  port: number;
  user: string;
  auth: "key" | "password";
  keyId?: string;
  password?: string;
  mode: Mode;
  allowlist: string[]; // extra read-only command prefixes for this host
  group?: string;
  tags?: string[];
}

export interface Key {
  id: string;
  name: string;
  privateKey: string;
  passphrase?: string;
  publicKey?: string;
}

export interface Cluster {
  id: string;
  name: string;
  kubeconfig: string; // full kubeconfig YAML, stored encrypted in the vault
  context?: string; // empty = the kubeconfig's current-context
  namespace?: string; // default namespace when a command names none
  mode: Mode;
  group?: string;
}

export interface Token {
  id: string;
  name: string;
  hash: string; // sha256 hex of the token
  created: string;
}

export interface ChecklistItem {
  hostId: string;
  addedAt: string;
  notes?: string;
  lastChecked?: string;
  lastStatus?: "ok" | "warning" | "error";
  lastSummary?: string;
}

export interface VaultData {
  sharedRefs?: string[];
  mikrotik?: Router[];
  hosts: Host[];
  keys: Key[];
  clusters: Cluster[];
  tokens: Token[];
  knownHosts: Record<string, string>; // host id -> fingerprint
  settings: { autoLockMinutes: number; maxOutputBytes: number; approvalTimeoutSec: number };
  /** OpenAI Secure MCP Tunnel (ChatGPT). `token` is the raw bearer tunnel-client adds to calls to our MCP port. */
  tunnel?: { tunnelId: string; apiKey: string; token: string; tokenId: string; autoStart: boolean };
  checklist: ChecklistItem[];
}

const empty = (): VaultData => ({
  hosts: [],
  keys: [],
  clusters: [],
  tokens: [],
  knownHosts: {},
  settings: { autoLockMinutes: 10, maxOutputBytes: 65536, approvalTimeoutSec: 120 },
  checklist: [],
});

export const sha256 = (s: string) => createHash("sha256").update(s).digest("hex");

export class Vault {
  private key: Buffer | null = null;
  private kdf: VaultFile["kdf"] | null = null;
  private data: VaultData | null = null;
  private timer: NodeJS.Timeout | null = null;
  private idleDeadline: number | null = null;
  onLock?: () => void;
  onSave?: () => void;

  constructor(private path: string) {}

  get exists() {
    return existsSync(this.path);
  }
  get unlocked() {
    // Also enforce the deadline synchronously if the event loop delayed the timer.
    if (this.data && this.idleDeadline !== null && Date.now() >= this.idleDeadline) this.lock();
    return this.data !== null;
  }

  get idleExpiresAt(): number | null { return this.unlocked ? this.idleDeadline : null; }

  private require(): VaultData {
    if (!this.unlocked) throw new Error("vault locked");
    return this.data!;
  }
  get d(): VaultData {
    return this.require();
  }

  backup() { if (this.exists && !existsSync(this.path + ".pre-identity.bak")) copyFileSync(this.path, this.path + ".pre-identity.bak", 1); }

  async create(password: string) {
    if (this.exists) throw new Error("vault already exists");
    if (password.length < 12) throw new Error("master password must be at least 12 characters");
    this.kdf = newKdf();
    this.key = await deriveKey(password, Buffer.from(this.kdf.salt, "base64"), this.kdf);
    this.data = empty();
    this.save();
    this.touch();
  }

  async unlock(password: string) {
    const f = JSON.parse(readFileSync(this.path, "utf8")) as VaultFile;
    const key = await deriveKey(password, Buffer.from(f.kdf.salt, "base64"), f.kdf);
    let plain: string;
    try {
      plain = decrypt(key, f);
    } catch {
      throw new Error("wrong password");
    }
    this.key = key;
    this.kdf = f.kdf;
    const raw = JSON.parse(plain);
    this.data = { ...empty(), ...raw, settings: { ...empty().settings, ...raw.settings }, checklist: Array.isArray(raw.checklist) ? raw.checklist : [] };
    if (this.d.tokens.length || this.d.tunnel?.token) {
      this.backup();
      this.d.tokens = [];
      if (this.d.tunnel) { this.d.tunnel.token = ""; this.d.tunnel.tokenId = ""; this.d.tunnel.autoStart = false; }
      this.save();
    }
    this.touch();
  }

  /** Check a password against the file without touching the in-memory state. */
  async verifyPassword(password: string) {
    const f = JSON.parse(readFileSync(this.path, "utf8")) as VaultFile;
    const key = await deriveKey(password, Buffer.from(f.kdf.salt, "base64"), f.kdf);
    try {
      decrypt(key, f);
    } catch {
      throw new Error("wrong password");
    } finally {
      key.fill(0);
    }
  }

  lock() {
    this.key?.fill(0);
    this.key = null;
    this.data = null;
    this.idleDeadline = null;
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
    this.onLock?.();
  }

  /** Reset the idle auto-lock timer. */
  touch() {
    if (!this.unlocked) return;
    if (this.timer) clearTimeout(this.timer);
    const min = this.data!.settings.autoLockMinutes;
    if (min > 0) {
      this.idleDeadline = Date.now() + min * 60_000;
      this.timer = setTimeout(() => this.lock(), min * 60_000);
      this.timer.unref();
    } else this.idleDeadline = null;
  }

  save() {
    if (!this.key || !this.kdf || !this.data) throw new Error("vault locked");
    const out = encrypt(this.key, this.kdf, JSON.stringify(this.data));
    mkdirSync(dirname(this.path), { recursive: true });
    const tmp = this.path + ".tmp";
    writeFileSync(tmp, JSON.stringify(out), { mode: 0o600 });
    renameSync(tmp, this.path);
    this.onSave?.();
  }

  async changePassword(oldPw: string, newPw: string) {
    const f = JSON.parse(readFileSync(this.path, "utf8")) as VaultFile;
    const k = await deriveKey(oldPw, Buffer.from(f.kdf.salt, "base64"), f.kdf);
    try {
      decrypt(k, f);
    } catch {
      throw new Error("wrong password");
    }
    if (newPw.length < 12) throw new Error("master password must be at least 12 characters");
    this.kdf = newKdf();
    this.key = await deriveKey(newPw, Buffer.from(this.kdf.salt, "base64"), this.kdf);
    this.save();
  }

  // ---- tokens ----
  verifyToken(raw: string): Token | null {
    if (!this.data) return null;
    const h = Buffer.from(sha256(raw));
    for (const t of this.data.tokens) {
      const th = Buffer.from(t.hash);
      if (th.length === h.length && timingSafeEqual(th, h)) return t;
    }
    return null;
  }

  static newId = () => randomUUID();
}
