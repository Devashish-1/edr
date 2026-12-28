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
const enhanced = path.join(work, "document.pdf.cmd");
const custom = path.join(work, "custom.yar");
const scanConfig = path.join(work, "scan-config.json");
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

  await writeFile(enhanced, "powershell -EncodedCommand example -WindowStyle Hidden\nESP custom fixture\n");
  await writeFile(custom, 'rule ESP_Test { strings: $fixture = "ESP custom fixture" condition: $fixture }');
  const detected = spawnSync(agent, ["--detect-file", enhanced, work], { encoding: "utf8", timeout: 15000 });
  assert.equal(detected.status, 0, detected.stderr);
  const detection = JSON.parse(detected.stdout);
  assert.equal(detection.yara_sources_loaded, 2);
  assert.equal(detection.yara_sources_with_errors, 0);
  assert(detection.detection.yara_matches.includes("esp:ESP_PowerShell_Encoded_Hidden_Invocation"));
  assert(detection.detection.yara_matches.some((match) => match.endsWith(":ESP_Test")));
  assert.deepEqual(detection.detection.heuristic_signals, ["document_double_extension"]);
  await writeFile(scanConfig, JSON.stringify({ interval_minutes: 5, targets: [enhanced, path.join(work, "missing.txt")], yara_directory: work }));
  const batch = spawnSync(agent, ["--scan-config-now", scanConfig], { encoding: "utf8", timeout: 15000 });
  assert.equal(batch.status, 0, batch.stderr);
  const summary = JSON.parse(batch.stdout);
  assert(summary.completed_at > 0);
  assert.equal(summary.targets, 2);
  assert.equal(summary.scanned, 1);
  assert.equal(summary.failed, 1);
  assert.equal(summary.yara_hits, 1);
  assert.equal(summary.heuristic_hits, 1);
  assert.equal(summary.results.length, 2);
  const scanned = summary.results.find((entry) => entry.status === "scanned");
  assert.equal(scanned.path, enhanced);
  assert(scanned.detection.yara_matches.some((match) => match.endsWith(":ESP_Test")));
  assert.equal(summary.results.find((entry) => entry.status === "failed").detection, null);
  await writeFile(scanConfig, JSON.stringify({ interval_minutes: 5, targets: [] }));
  const invalid = spawnSync(agent, ["--scan-config-now", scanConfig], { encoding: "utf8", timeout: 15000 });
  assert.equal(invalid.status, 1);
  assert.equal(invalid.stdout, "");
  console.log("PASS: independent SHA-256 match, unrelated file no-match, directory and empty manifest rejected");
  console.log("PASS: built-in and external YARA matches and static filename signal");
  console.log("PASS: on-demand configured scan reports partial coverage and rejects an empty selection");
} finally {
  for (const file of [known, other, manifest, enhanced, custom, scanConfig]) {
    await unlink(file).catch((error) => { if (error.code !== "ENOENT") throw error; });
  }
  await rmdir(work);
}
