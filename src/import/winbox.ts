import { isIP } from "node:net";
import { normalizeRouterHost, type ImportedRouter } from "../mikrotik/inventory.js";

export const MAX_WINBOX_BYTES = 2 * 1024 * 1024;
const WBX = "0f10c0be";
const CDB = "0df01dc0";
const invalidFile = () => new Error("Unsupported or damaged WinBox address book. Use an unencrypted .wbx or .cdb file.");

type Fields = Map<string, string>;
const utf8 = new TextDecoder("utf-8", { fatal: true });
const legacy = new TextDecoder("windows-1252");
function decode(data: Buffer) {
  try { return utf8.decode(data); } catch { return legacy.decode(data); }
}

function readWbx(data: Buffer, width: 1 | 2, adjustment: -1 | 0) {
  const records: Fields[] = [];
  let fields: Fields = new Map();
  for (let offset = 4; offset < data.length;) {
    if (data[offset] === 0 && data[offset + 1] === 0) {
      if (fields.size) records.push(fields);
      fields = new Map();
      offset += 2;
      continue;
    }
    if (offset + width >= data.length) throw invalidFile();
    const length = width === 2 ? data.readUInt16LE(offset) : data[offset];
    if (adjustment === -1 && data[offset + 1] !== 0) throw invalidFile();
    const end = offset + length + width + adjustment;
    const keyLength = data[offset + width];
    const begin = offset + width + 1;
    if (keyLength < 1 || keyLength > 32 || begin + keyLength > end || end > data.length) throw invalidFile();
    const key = data.subarray(begin, begin + keyLength).toString("latin1");
    if (!/^[\x20-\x7e]+$/.test(key)) throw invalidFile();
    if (key === "host" && fields.has("host")) { records.push(fields); fields = new Map(); }
    if (["host", "login", "note", "comment", "group", "name"].includes(key)) {
      fields.set(key, decode(data.subarray(begin + keyLength, end)));
    }
    offset = end;
  }
  if (fields.size) records.push(fields);
  return records;
}

function readCdb(data: Buffer) {
  const records: Fields[] = [];
  const names = new Map([[0, "name"], [1, "host"], [2, "login"], [3, "password"], [4, "note"], [8, "group"]]);
  for (let offset = 4; offset < data.length;) {
    if (offset + 4 > data.length) throw invalidFile();
    const start = offset + 4;
    const end = start + data.readUInt32LE(offset);
    if (end > data.length || end - start < 6 || data.toString("ascii", start, start + 2) !== "M2") throw invalidFile();
    offset = end;
    const kind = data.readUInt32LE(start + 2);
    // Managed-router records and nested saved connection records.
    if (kind !== 5 && kind !== 0x01000007) continue;
    const fields: Fields = new Map();
    for (let at = start + 6; at + 5 <= end;) {
      const field = data.readUIntLE(at, 3);
      if (data[at + 3] !== 0x21 || (field > 255 && field !== 0xfe0009)) { at++; continue; }
      const value = at + 5;
      at = value + data[at + 4];
      if (at > end) throw invalidFile();
      const label = names.get(field === 0xfe0009 ? 0 : field);
      if (!label || fields.has(label)) continue;
      const bytes = data.subarray(value, at);
      if (label === "password") {
        // Only the ordinary text field is supported. Never interpret binary credential data.
        try {
          const password = utf8.decode(bytes);
          if (password && !/[\p{Cc}\p{Cf}]/u.test(password)) fields.set(label, password);
        } catch { /* The vault can still import the connection metadata. */ }
      } else fields.set(label, decode(bytes));
    }
    if (fields.has("host")) records.push(fields);
  }
  return records;
}

function toRouter(fields: Fields): ImportedRouter | undefined {
  const address = fields.get("host")?.trim() ?? "";
  if (/^(?:[\da-f]{2}:){5}[\da-f]{2}$/i.test(address)) return;
  const hasPort = /^\[([^\]]+)\]:(\d+)$/.exec(address) ??
    (isIP(address) !== 6 ? /^([^:]+):(\d+)$/.exec(address) : null);
  const hostname = normalizeRouterHost(hasPort?.[1] ?? address);
  const winboxPort = hasPort ? Number(hasPort[2]) : undefined;
  if (!hostname || (winboxPort !== undefined && (winboxPort < 1 || winboxPort > 65535))) return;
  const user = fields.get("login")?.trim() || "admin";
  if (user.length > 255 || /[:\x00-\x1f\x7f]/.test(user)) return;
  const note = (fields.get("note") || fields.get("comment"))?.trim().slice(0, 4096) || undefined;
  const group = fields.get("group")?.trim().slice(0, 255) || undefined;
  return { hostname, user, name: (fields.get("name")?.trim() || note || hostname).slice(0, 255), group, note, winboxPort, password: fields.get("password") };
}

export function parseWinbox(data: Buffer) {
  if (data.length < 4 || data.length > MAX_WINBOX_BYTES) throw invalidFile();
  const signature = data.toString("hex", 0, 4);
  let records: Fields[] = [];
  if (signature === CDB) records = readCdb(data);
  else if (signature === WBX) {
    for (const [width, count] of [[2, 0], [2, -1], [1, 0]] as const) {
      try {
        const candidate = readWbx(data, width, count);
        if (candidate.some(fields => fields.has("host"))) { records = candidate; break; }
      } catch { /* Try the other WinBox 3 record framings. */ }
    }
  } else throw invalidFile();
  if (!records.length) throw invalidFile();
  const entries = records.map(toRouter).filter((entry): entry is ImportedRouter => entry !== undefined);
  return { entries, skipped: records.length - entries.length };
}
