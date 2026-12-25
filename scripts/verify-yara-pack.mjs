import { createHash } from "node:crypto";
import { lstat, readFile, readdir } from "node:fs/promises";
import { join, resolve } from "node:path";

if (process.argv.length !== 3) {
  console.error("Usage: node scripts/verify-yara-pack.mjs <pack-directory>");
  process.exit(2);
}

const root = resolve(process.argv[2]);
const manifest = JSON.parse(await readFile(join(root, "sources.json"), "utf8"));
const failures = [];
const expected = new Set();
let active = 0;
let review = 0;

for (const source of manifest) {
  if (source.error || !source.files?.length) {
    failures.push(`${source.repository}: missing or incomplete source`);
    continue;
  }
  for (const entry of source.files) {
    const file = entry.file;
    if (typeof file !== "string" || !/^(?:review\/)?[A-Za-z0-9_-]+\.yar$/.test(file) ||
        !/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(entry.sha) || expected.has(file) ||
        file.startsWith("review/") !== Boolean(entry.inactive_reason)) {
      failures.push(`${source.repository}: invalid or duplicate manifest entry`);
      continue;
    }
    expected.add(file);
    try {
      const path = join(root, file);
      const metadata = await lstat(path);
      if (!metadata.isFile()) throw new Error("not a regular file");
      const bytes = await readFile(path);
      const digest = createHash(entry.sha.length === 40 ? "sha1" : "sha256")
        .update(`blob ${bytes.length}\0`).update(bytes).digest("hex");
      if (digest !== entry.sha) throw new Error("content does not match upstream Git blob");
      if (entry.inactive_reason) review++;
      else active++;
    } catch (error) {
      failures.push(`${file}: ${error.message}`);
    }
  }
}

for (const subdir of ["", "review/"]) {
  for (const name of await readdir(join(root, subdir))) {
    if (/\.yara?$/i.test(name) && !expected.has(subdir + name)) {
      failures.push(`${subdir}${name}: unlisted YARA file`);
    }
  }
}

console.log(JSON.stringify({ feeds: manifest.length, active, review, errors: failures.length }));
for (const failure of failures) console.error(failure);
if (failures.length) process.exitCode = 1;
