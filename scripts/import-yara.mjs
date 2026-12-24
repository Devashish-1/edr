import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { createWriteStream } from "node:fs";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pipeline } from "node:stream/promises";

const feeds = [
  ["codewatchorg/Burp-Yara-Rules"],
  ["kevoreilly/CAPEv2", "data/yara/", "master"],
  ["CyberDefenses/CDI_yara"],
  ["anyrun/YARA"],
  ["citizenlab/malware-signatures"],
  ["deadbits/yara-rules"],
  ["ditekshen/detection"],
  ["eset/malware-ioc"],
  ["elastic/protections-artifacts", "yara/", "main"],
  ["Neo23x0/signature-base", "yara/", "master"],
  ["HydraDragonAntivirus/HydraDragonAntivirus"],
];

const maxBytes = 64 * 1024 * 1024;
const maxFiles = 8192;

function git(args, input = "") {
  return new Promise((resolve, reject) => {
    const child = spawn("git", ["-c", "gc.auto=0", ...args], { windowsHide: true });
    const chunks = [];
    let length = 0;
    let stderr = "";
    const timer = setTimeout(() => {
      child.kill();
      reject(new Error("Git operation timed out"));
    }, 180_000);
    child.stdout.on("data", (chunk) => {
      length += chunk.length;
      if (length > maxBytes + 1024 * 1024) {
        child.kill();
        reject(new Error("Git output exceeds the YARA pack limit"));
      } else {
        chunks.push(chunk);
      }
    });
    child.stderr.on("data", (chunk) => { if (stderr.length < 8000) stderr += chunk; });
    child.on("error", reject);
    child.stdin.on("error", reject);
    child.on("close", (code) => {
      clearTimeout(timer);
      if (code !== 0) reject(new Error(stderr.trim() || "Git operation failed"));
      else resolve(Buffer.concat(chunks, length));
    });
    child.stdin.end(input);
  });
}

async function listFeed([repository, scope = "", branch], index, temporary) {
  const gitDirectory = join(temporary, String(index));
  const remote = "https://github.com/" + repository + ".git";
  const branchArgs = branch ? ["--branch", branch] : [];
  await git(["clone", "--bare", "--depth=1", "--no-tags", "--filter=blob:none", ...branchArgs, remote, gitDirectory]);
  const local = (...args) => ["--git-dir=" + gitDirectory, ...args];
  const commit = (await git(local("rev-parse", "HEAD"))).toString().trim();
  const tree = (await git(local("ls-tree", "-r", "-z", commit))).toString().split("\0");
  const entries = tree.filter(Boolean).map((line) => {
    const tab = line.indexOf("\t");
    const [mode, type, sha] = line.slice(0, tab).split(" ");
    return { mode, type, sha, upstream: line.slice(tab + 1) };
  }).filter((entry) => entry.upstream.startsWith(scope));
  const submodules = entries.filter((entry) => entry.type === "commit")
    .map(({ upstream, sha }) => ({ upstream, sha }));
  const rules = entries.filter((entry) => /^100(?:644|755)$/.test(entry.mode) && /\.yara?$/i.test(entry.upstream));
  return { repository, scope, commit, submodules, rules, local, index };
}

async function importFeed(source, directory, limits) {
  const { local, repository, commit, scope, submodules, rules } = source;
  const report = { repository, commit, scope, submodules, files: [] };
  if (!rules.length) return report;
  const ids = [...new Set(rules.map(({ sha }) => sha))].join("\n") + "\n";
  // Request just the selected blobs, using the same fetch options as Git's lazy promisor fetch.
  await git(local("-c", "fetch.negotiationAlgorithm=noop", "fetch", "origin", "--no-tags",
    "--no-write-fetch-head", "--recurse-submodules=no", "--filter=blob:none", "--stdin"), ids);
  const metadata = (await git(local("cat-file", "--batch-check"), ids)).toString().trim().split("\n");
  const sizes = new Map(metadata.map((line) => {
    const [sha, type, sizeText] = line.split(" ");
    const size = Number(sizeText);
    if (type !== "blob" || !Number.isSafeInteger(size) || size < 0) throw new Error("Invalid Git blob metadata");
    return [sha, size];
  }));
  const eligible = [];
  for (const entry of rules) {
    const size = sizes.get(entry.sha);
    const contextual = repository.startsWith("HydraDragonAntivirus/") &&
      /(?:\/excludedinfo\/|\/removed[^/]*|\/clean_rules\.yar$|\/docs\/)/i.test("/" + entry.upstream);
    if (contextual || size > 2 * 1024 * 1024 || limits.bytes + size > maxBytes) {
      const file = sourceName(source, entry.upstream);
      const child = spawn("git", local("cat-file", "blob", entry.sha), { windowsHide: true });
      const closed = new Promise((resolve, reject) => {
        child.on("error", reject);
        child.on("close", (status) => status === 0 ? resolve() : reject(new Error("Could not read " + entry.upstream)));
      });
      child.stderr.resume();
      await Promise.all([closed, pipeline(child.stdout, createWriteStream(join(directory, "review", file), { flags: "wx" }))]);
      report.files.push({ upstream: entry.upstream, sha: entry.sha, bytes: size, file: "review/" + file,
        inactive_reason: contextual ? "Excluded, removed, clean, or documentation rules upstream" : "Endpoint size limit" });
    } else {
      limits.bytes += size;
      eligible.push(entry);
    }
  }
  if (!eligible.length) return report;
  const selected = [...new Set(eligible.map(({ sha }) => sha))];
  const bytes = await git(local("cat-file", "--batch"), selected.join("\n") + "\n");
  let offset = 0;
  const blobs = new Map();
  for (const sha of selected) {
    const newline = bytes.indexOf(10, offset);
    const [id, type, sizeText] = bytes.toString("ascii", offset, newline).split(" ");
    const size = Number(sizeText);
    const end = newline + 1 + size;
    if (newline < 0 || id !== sha || type !== "blob" || !Number.isSafeInteger(size) || size < 0 || bytes[end] !== 10) {
      throw new Error("Invalid Git blob response");
    }
    blobs.set(id, bytes.subarray(newline + 1, end));
    offset = end + 1;
  }
  for (const { upstream, sha } of eligible) {
    const data = blobs.get(sha);
    const file = sourceName(source, upstream);
    await writeFile(join(directory, file), data, { flag: "wx" });
    report.files.push({ upstream, sha, file });
  }
  return report;
}

function sourceName({ index, repository }, upstream) {
  const key = createHash("sha256").update(upstream).digest("hex").slice(0, 20);
  return String(index).padStart(2, "0") + "-" + repository.replaceAll("/", "-") + "-" + key + ".yar";
}

const [output] = process.argv.slice(2);
if (!output || process.argv.length !== 3) {
  console.error("Usage: node scripts/import-yara.mjs <new-output-directory>");
  process.exit(2);
}
const directory = resolve(output);
await mkdir(directory);
await mkdir(join(directory, "review"));
const temporary = await mkdtemp(join(tmpdir(), "esp-yara-"));
try {
  const sources = await Promise.all(feeds.map(async (feed, index) => {
    try {
      return await listFeed(feed, index, temporary);
    } catch (error) {
      return { repository: feed[0], error: error.message, files: [] };
    }
  }));
  if (sources.reduce((total, source) => total + (source.rules?.length ?? 0), 0) > maxFiles) {
    throw new Error("The upstream corpus exceeds the endpoint source-count limit.");
  }
  const limits = { bytes: 0 };
  const manifest = await Promise.all(sources.map(async (source) => {
    if (source.error) return source;
    try {
      return await importFeed(source, directory, limits);
    } catch (error) {
      return { repository: source.repository, commit: source.commit, scope: source.scope,
        submodules: source.submodules, error: error.message, files: [] };
    }
  }));
  await writeFile(join(directory, "sources.json"), JSON.stringify(manifest, null, 2) + "\n");
  for (const source of manifest) {
    const imported = source.files.filter((file) => file.file).length;
    const inactive = source.files.filter((file) => file.inactive_reason).length;
    console.log(source.repository + ": " + (source.error ?? imported + "/" + source.files.length +
      " YARA sources imported (" + inactive + " for review only)"));
    if (source.error || imported !== source.files.length || !imported) process.exitCode = 1;
  }
} finally {
  await rm(temporary, { recursive: true, force: true, maxRetries: 5 });
}
