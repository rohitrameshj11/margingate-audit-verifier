// Writes made-up example exports to examples/ (no real customer data).
// node scripts/make-examples.mjs
import { createHash } from "node:crypto";
import { writeFileSync } from "node:fs";

const sha = (s) => createHash("sha256").update(s).digest("hex");
const KEY = "00000000-0000-4000-8000-00000000c0de";
const PERIOD = "11111111-2222-4333-8444-555566667777";
const id = (n) => `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;

function build(count) {
  let prev = "0".repeat(64);
  const entries = [];
  for (let seq = 1; seq <= count; seq++) {
    const call = Math.ceil(seq / 2);
    const reserve = seq % 2 === 1;
    const t = `2026-12-01T10:${String(call).padStart(2, "0")}:0${reserve ? 0 : 2}.000000Z`;
    const payload = [id(seq), id(1000 + call), PERIOD, reserve ? "RESERVATION_CREATED" : "SETTLED_EXACT",
      reserve ? "0.00100000" : "-0.00100000", reserve ? "0.00000000" : "0.00042000", "0.00000000", t].join("|");
    const hash = sha(`${prev}|accounting|${payload}`);
    entries.push({ seq, hash, source: "accounting", payload, prev_hash: prev, source_id: id(seq), chained_at: t });
    prev = hash;
  }
  return entries;
}

const file = (entries) => ({
  key_id: KEY, from: "2026-12-01T00:00:00.000Z", to: "2027-01-01T00:00:00.000Z", ok: true,
  format: 'hash = sha256(prev_hash + "|" + source + "|" + payload), hex; first prev_hash = 64 zeros', entries,
});
const write = (name, data) => writeFileSync(new URL(`../examples/${name}`, import.meta.url), JSON.stringify(data, null, 2) + "\n");

const entries = build(6);
write("intact.json", file(entries));
const tampered = structuredClone(entries);
tampered[3].payload = tampered[3].payload.replace("0.00042000", "0.00000001");
write("tampered.json", file(tampered));
console.log(`head hash of intact.json: ${entries.at(-1).hash}`);
