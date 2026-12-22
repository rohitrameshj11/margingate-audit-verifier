// node --test
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { execFileSync, spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { verifyChain } from "../verify.mjs";

const read = (n) => JSON.parse(readFileSync(new URL(`../examples/${n}`, import.meta.url), "utf8"));
const SCRIPT = fileURLToPath(new URL("../verify.mjs", import.meta.url));
const HEAD = "6f88affe15e5ebc6f202ccaad128de63ccc53c7bde5a1941a7309a488a9f5c40";

test("intact example passes and the saved head is found", async () => {
  const r = await verifyChain([read("intact.json")], { heads: [HEAD] });
  assert.equal(r.problems.length, 0);
});

test("a changed amount is caught", async () => {
  const r = await verifyChain([read("tampered.json")]);
  assert.ok(r.problems.some((p) => p.code === "EVENT_CHANGED"));
});

test("a removed entry is caught", async () => {
  const f = read("intact.json");
  f.entries.splice(2, 1);
  const r = await verifyChain([f]);
  assert.ok(r.problems.length > 0);
});

test("a rebuilt chain is caught by the saved head", async () => {
  const f = read("intact.json");
  f.entries = f.entries.slice(0, 4);
  const r = await verifyChain([f], { heads: [HEAD] });
  assert.ok(r.problems.some((p) => p.code === "HEAD_NOT_FOUND"));
});

test("CLI exit codes: 0 intact, 1 tampered, 2 unreadable", () => {
  execFileSync(process.execPath, [SCRIPT, "--head", HEAD, fileURLToPath(new URL("../examples/intact.json", import.meta.url))]);
  assert.equal(spawnSync(process.execPath, [SCRIPT, fileURLToPath(new URL("../examples/tampered.json", import.meta.url))]).status, 1);
  assert.equal(spawnSync(process.execPath, [SCRIPT, "no-such-file.json"]).status, 2);
});
