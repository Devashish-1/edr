import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtemp, writeFile, unlink, rmdir } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";

const agent = path.resolve(process.argv[2] ?? "apps/endpoint-agent/target/release/esp-agent.exe");
const work = await mkdtemp(path.join(tmpdir(), "esp-scan-"));
const known = path.join(work, "known.txt");
const other = path.join(work, "other.txt");
const manifest = path.join(work, "signatures.json");
const fixture = Buffer.from("ESP benign signature test fixture\n");
const expected = createHash("sha256").update(fixture).digest("hex");
const scan = (file) => spawnSync(agent, ["--scan-file", manifest, file], { encoding: "utf8", timeout: 5000 });

try {
  await writeFile(known, fixture);
  await writeFile(other, "ESP independent benign fixture\n");
  await writeFile(manifest, JSON.stringify([{ sha256: expected, name: "Benign smoke fixture" }]));

  const hit = scan(known);
  assert.equal(hit.status, 0, hit.stderr);
  assert.deepEqual(JSON.parse(hit.stdout), {
    sha256: expected, bytes_read: fixture.length, outcome: "signature_match", signature: "Benign smoke fixture",
  });

  const miss = scan(other);
  assert.equal(miss.status, 0, miss.stderr);
  const report = JSON.parse(miss.stdout);
  assert.equal(report.outcome, "no_signature_match");
  assert.equal(report.signature, null);

  const directory = scan(work);
  assert.equal(directory.status, 1);
  assert.equal(directory.stdout, "");

  await writeFile(manifest, "[]");
  const empty = scan(known);
  assert.equal(empty.status, 1);
  assert.equal(empty.stdout, "");
  console.log("PASS: independent SHA-256 match, unrelated file no-match, directory and empty manifest rejected");
} finally {
  for (const file of [known, other, manifest]) {
    await unlink(file).catch((error) => { if (error.code !== "ENOENT") throw error; });
  }
  await rmdir(work);
}
