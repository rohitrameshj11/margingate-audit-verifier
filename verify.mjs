// MarginGate audit chain verifier.
// https://margingate.dev/verify
//
// Checks a key's audit chain, as downloaded from the MarginGate dashboard
// (Statement page, "Download this period (JSON)"), without trusting
// MarginGate: every hash is recomputed here, from the file alone.
//
//   hash = sha256(prev_hash + "|" + source + "|" + payload), lowercase hex
//   the first entry's prev_hash (seq 1) is 64 zeros
//
// Usage (Node 18 or later, no dependencies):
//   node verify.mjs [--head <hash>]... [--json] <export.json> [more.json ...]
//
//   --head <hash>  a head hash you saved earlier (from "Verify now" or an
//                  older export). It must still be in the chain: if MarginGate
//                  had changed or rebuilt anything before it, it would not be.
//   --json         print the result as JSON.
//
// Several files (for example one per month) are checked as one chain.
// Exit code: 0 the chain is intact, 1 it is not (or entries are missing),
// 2 the files or arguments could not be read.
//
// The same file runs in a browser (margingate.dev/verify imports it): the
// export never leaves your computer.
//
// MIT License
//
// Copyright (c) 2026 MarginGate
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in
// all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

export const VERSION = "1.0.0";
export const GENESIS = "0".repeat(64);
const HEX64 = /^[0-9a-f]{64}$/;
const SOURCES = new Set(["accounting", "spend"]);

export async function sha256Hex(text) {
  const subtle = globalThis.crypto?.subtle;
  if (subtle) {
    const digest = await subtle.digest("SHA-256", new TextEncoder().encode(text));
    return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
  }
  const { createHash } = await import("node:crypto");
  return createHash("sha256").update(text, "utf8").digest("hex");
}

export function entryHash(prevHash, source, payload) {
  return sha256Hex(`${prevHash}|${source}|${payload}`);
}

// Amounts in payloads have 8 decimals; add them as whole units of 1e-8 USD.
function units(text) {
  const m = /^(-?)(\d+)\.(\d{8})$/.exec(text ?? "");
  if (!m) return null;
  const v = BigInt(m[2]) * 100000000n + BigInt(m[3]);
  return m[1] ? -v : v;
}

export function formatUsd(u) {
  const neg = u < 0n;
  const a = neg ? -u : u;
  return `${neg ? "-" : ""}${a / 100000000n}.${String(a % 100000000n).padStart(8, "0")}`;
}

// Payload fields (see the format in the export): id | request or
// authorization id | budget period | event type | reserved | settled | hold
// or actor | time. Only used for the summary; the hashes cover the text as is.
function describe(entry) {
  const f = entry.payload.split("|");
  if (f.length !== 8) return null;
  return { type: f[3], settled: units(f[5]), at: f[7] };
}

/**
 * Check one key's chain from one or more parsed export files.
 * @param {object[]} files parsed JSON exports
 * @param {{ heads?: string[] }} [options] head hashes saved earlier
 */
export async function verifyChain(files, options = {}) {
  const problems = [];
  const add = (code, message, seq = null) => problems.push({ code, seq, message });
  const keys = new Set();
  const bySeq = new Map();

  files.forEach((file, i) => {
    const name = `File ${i + 1}`;
    if (!file || typeof file !== "object" || !Array.isArray(file.entries)) {
      add("NOT_AN_EXPORT", `${name} is not a MarginGate audit export (no "entries" list).`);
      return;
    }
    if (file.key_id) keys.add(file.key_id);
    for (const e of file.entries) {
      const ok = e && Number.isSafeInteger(e.seq) && e.seq >= 1 && SOURCES.has(e.source) && typeof e.payload === "string"
        && HEX64.test(e.prev_hash ?? "") && HEX64.test(e.hash ?? "");
      if (!ok) {
        add("BAD_ENTRY", `${name} has an entry that is not in the export format${e?.seq ? ` (seq ${e.seq})` : ""}.`, e?.seq ?? null);
        continue;
      }
      const seen = bySeq.get(e.seq);
      if (seen && (seen.hash !== e.hash || seen.prev_hash !== e.prev_hash || seen.payload !== e.payload || seen.source !== e.source)) {
        add("CONFLICT", `Entry ${e.seq} differs between files.`, e.seq);
      } else if (!seen) {
        bySeq.set(e.seq, e);
      }
    }
  });
  if (keys.size > 1) add("MIXED_KEYS", `The files are from ${keys.size} different keys; check one key at a time.`);

  const entries = [...bySeq.values()].sort((a, b) => a.seq - b.seq);
  const counts = {};
  const settled = { accounting: 0n, spend: 0n };
  let prev = null;
  for (const e of entries) {
    if (prev === null) {
      if (e.seq === 1 && e.prev_hash !== GENESIS) add("BAD_START", "Entry 1 does not start from 64 zeros.", 1);
    } else if (e.seq !== prev.seq + 1) {
      add("MISSING_ENTRIES", `Entries ${prev.seq + 1} to ${e.seq - 1} are not in these files. Download the missing period too.`, prev.seq + 1);
    } else if (e.prev_hash !== prev.hash) {
      add("CHAIN_LINK_BROKEN", `Entry ${e.seq} does not point to entry ${prev.seq}.`, e.seq);
    }
    if ((await entryHash(e.prev_hash, e.source, e.payload)) !== e.hash) {
      add("EVENT_CHANGED", `Entry ${e.seq}'s hash does not match its event: the event or its hash was changed.`, e.seq);
    }
    const d = describe(e);
    const label = `${e.source}:${d?.type ?? "other"}`;
    counts[label] = (counts[label] ?? 0) + 1;
    if (d?.settled != null) settled[e.source] += d.settled;
    prev = e;
  }
  if (files.length && !entries.length && !problems.length) add("EMPTY", "The files have no entries.");

  const heads = (options.heads ?? []).map((raw) => {
    const hash = String(raw).trim().toLowerCase();
    if (!HEX64.test(hash)) {
      add("BAD_HEAD", `"${raw}" is not a 64-character hash.`);
      return { hash, seq: null };
    }
    const at = entries.find((e) => e.hash === hash);
    const before = entries.find((e) => e.prev_hash === hash);
    const seq = at ? at.seq : before ? before.seq - 1 : null;
    if (seq === null) {
      add("HEAD_NOT_FOUND", `The saved head hash ${hash.slice(0, 12)}… is not in this chain. It may be from another key or from a period not in these files; if neither, the chain was changed.`);
    }
    return { hash, seq };
  });

  const first = entries[0] ?? null;
  const last = entries.at(-1) ?? null;
  return {
    valid: problems.length === 0,
    version: VERSION,
    key_id: keys.size === 1 ? [...keys][0] : null,
    entries: entries.length,
    first_seq: first?.seq ?? null,
    last_seq: last?.seq ?? null,
    starts_at_genesis: first?.seq === 1,
    first_prev_hash: first?.prev_hash ?? null,
    head_hash: last?.hash ?? null,
    first_event_at: first ? (describe(first)?.at ?? null) : null,
    last_event_at: last ? (describe(last)?.at ?? null) : null,
    counts,
    settled_usd: { accounting: formatUsd(settled.accounting), spend: formatUsd(settled.spend) },
    heads,
    problems,
  };
}

export function summary(r) {
  const lines = [];
  lines.push(r.valid ? "INTACT: every hash in these files recomputes and each entry points to the one before it." : "NOT INTACT:");
  for (const p of r.problems.slice(0, 20)) lines.push(`  - ${p.message}`);
  if (r.problems.length > 20) lines.push(`  - and ${r.problems.length - 20} more.`);
  if (r.key_id) lines.push(`Key: ${r.key_id}`);
  if (r.entries) {
    lines.push(`Entries: ${r.entries} (seq ${r.first_seq} to ${r.last_seq})${r.first_event_at ? `, events ${r.first_event_at} to ${r.last_event_at}` : ""}`);
    lines.push(r.starts_at_genesis
      ? "Starts at the beginning of the key's chain (entry 1)."
      : `Starts at entry ${r.first_seq}, after hash ${r.first_prev_hash}. Add the earlier files, or check a head hash you saved, to tie it to what came before.`);
    lines.push(`Head hash: ${r.head_hash}  (save it: a later download must still contain it)`);
    lines.push(`Settled: $${r.settled_usd.accounting} on model calls, $${r.settled_usd.spend} on agent spend.`);
    lines.push(`Events: ${Object.entries(r.counts).map(([k, v]) => `${k} ${v}`).join(", ")}`);
  }
  for (const h of r.heads) if (h.seq !== null) lines.push(`Saved head ${h.hash.slice(0, 12)}… found at entry ${h.seq}: nothing up to it was changed.`);
  return lines.join("\n");
}

const USAGE = "Usage: node verify.mjs [--head <hash>]... [--json] <export.json> [more.json ...]";

async function main(argv) {
  const heads = [];
  const paths = [];
  let asJson = false;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--head") heads.push(argv[++i] ?? "");
    else if (a === "--json") asJson = true;
    else if (a === "--help" || a === "-h") {
      console.log(USAGE);
      return 0;
    } else if (a === "--version") {
      console.log(VERSION);
      return 0;
    } else paths.push(a);
  }
  if (!paths.length) {
    console.error(USAGE);
    return 2;
  }
  const { readFile } = await import("node:fs/promises");
  const files = [];
  for (const p of paths) {
    try {
      files.push(JSON.parse(await readFile(p, "utf8")));
    } catch (e) {
      console.error(`Could not read ${p}: ${e.message}`);
      return 2;
    }
  }
  const result = await verifyChain(files, { heads });
  console.log(asJson ? JSON.stringify(result, null, 2) : summary(result));
  return result.valid ? 0 : 1;
}

if (typeof process !== "undefined" && process.argv?.[1]) {
  const { pathToFileURL } = await import("node:url");
  const { realpathSync } = await import("node:fs");
  let self;
  try {
    self = pathToFileURL(realpathSync(process.argv[1])).href;
  } catch {
    self = null;
  }
  if (self === import.meta.url) process.exitCode = await main(process.argv.slice(2));
}
