#!/usr/bin/env node
"use strict";

const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const { URL } = require("url");
const { judgeWitness, normalizeLog } = require("../witness/response");

const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const INTEGRITY_RE =
  /^<!INTEGRITY\s+(sha256-[A-Za-z0-9+/=]+)\s+(\d+)\s+([A-Za-z0-9+/=]+)>$/;

const KEY_B64_LEN = 44;

function parseBirthdayLine(line) {
  const parts = String(line).trim().split(/\s+/);
  if (parts.length === 2 && /^\d+$/.test(parts[0]) && parts[1] === "B") {
    return parseInt(parts[0], 10);
  }
  return null;
}

function listedKeysBefore(records, sameCheckpoint) {
  const keys = [];
  for (const rec of records) {
    if (sameCheckpoint && !rec.inCheckpoint) {
      continue;
    }
    if ((rec.type === "A" || rec.type === "K") && rec.material && !keys.includes(rec.material)) {
      keys.push(rec.material);
    }
  }
  return keys;
}

function expandKey(material, type, previous) {
  if ((type !== "A" && type !== "K") || !material) {
    return material;
  }
  if (material.length >= KEY_B64_LEN || previous.includes(material)) {
    return material;
  }
  const matches = previous.filter((key) => key.startsWith(material));
  if (matches.length !== 1) {
    throw new Error(`ambiguous or unknown key prefix ${material}`);
  }
  return matches[0];
}

function parseRecordLine(line) {
  const parts = line.split(/\s+/);
  if (parts.length === 2 && (parts[1] === "{" || parts[1] === "}")) {
    return {
      timestamp: parseInt(parts[0], 10),
      type: parts[1],
      ttl: 0,
      path: "",
      material: "",
      signature: "",
    };
  }
  if (parts.length < 5) {
    return null;
  }
  const timestamp = parseInt(parts[0], 10);
  const type = parts[1];
  const ttl = parseInt(parts[2], 10);
  if (type === "I" && parts.length === 5) {
    return {
      timestamp,
      type,
      ttl,
      path: parts[3],
      material: "",
      signature: parts[4],
    };
  }
  if (type === "K" && parts.length === 5) {
    return {
      timestamp,
      type,
      ttl,
      path: "",
      material: parts[3],
      signature: parts[4],
    };
  }
  if ((type === "A" || type === "P") && parts.length === 6) {
    return {
      timestamp,
      type,
      ttl,
      path: parts[3],
      material: parts[4],
      signature: parts[5],
    };
  }
  return null;
}

function fail(reason) {
  process.stdout.write(`FAIL ${reason}\n`);
  process.exit(1);
}

function ok(kind) {
  process.stdout.write(`${kind}\n`);
  process.exit(0);
}

function b64d(text) {
  return Buffer.from(text, "base64");
}

function sha256Label(buf) {
  return "sha256-" + crypto.createHash("sha256").update(buf).digest("base64");
}

function verifyEd25519(pubB64, message, sigB64) {
  const pub = b64d(pubB64);
  if (pub.length !== 32) {
    return false;
  }
  const key = crypto.createPublicKey({
    key: Buffer.concat([ED25519_SPKI_PREFIX, pub]),
    format: "der",
    type: "spki",
  });
  return crypto.verify(null, message, key, b64d(sigB64));
}

function recordPayload(timestamp, typ, ttl, material, recPath) {
  if (typ === "I") {
    return Buffer.from(`RECORD:${timestamp}:${typ}:${ttl}:${recPath}`, "utf8");
  }
  return Buffer.from(`RECORD:${timestamp}:${typ}:${ttl}:${recPath}:${material}`, "utf8");
}

function pagePayload(checksum, ttl, recPath) {
  return Buffer.from(`PAGE:${checksum}:${ttl}:${recPath}`, "utf8");
}

function covers(prefix, filePath) {
  if (prefix === filePath) {
    return true;
  }
  if (prefix.endsWith("/")) {
    return filePath.startsWith(prefix);
  }
  return false;
}

function parseArgs(argv) {
  const out = { now: Math.floor(Date.now() / 1000) };
  for (let i = 2; i < argv.length; i += 1) {
    const arg = argv[i];
    const next = argv[i + 1];
    if (arg === "--root") {
      out.root = next;
      i += 1;
    } else if (arg === "--url") {
      out.url = next;
      i += 1;
    } else if (arg === "--now") {
      out.now = parseInt(next, 10);
      i += 1;
    } else if (arg === "--cert-key-file") {
      out.certKeyFile = next;
      i += 1;
    } else if (arg === "--witness") {
      out.witness = next;
      i += 1;
    } else {
      fail(`unknown argument ${arg}`);
    }
  }
  if (!out.root || !out.url || !out.witness) {
    fail("usage: verify.js --root DIR --url URL --witness FILE [--now TS] [--cert-key-file FILE]");
  }
  return out;
}

function parseLog(text) {
  const lines = normalizeLog(text).split(/\n/).filter(Boolean);
  const birthday = lines.length ? parseBirthdayLine(lines[0]) : null;
  if (birthday == null) {
    throw new Error("integrity.log must start with a birthday line");
  }
  const records = [];
  let expectBirthday = false;
  let inCheckpoint = false;
  for (let i = 1; i < lines.length; i += 1) {
    const line = lines[i];
    if (!line.trim()) {
      continue;
    }
    if (expectBirthday) {
      if (parseBirthdayLine(line) !== birthday) {
        throw new Error(`checkpoint must restate birthday ${birthday} B`);
      }
      expectBirthday = false;
      continue;
    }
    const rec = parseRecordLine(line);
    if (!rec) {
      throw new Error(`unreadable log line ${i + 1}`);
    }
    if (rec.type === "{") {
      expectBirthday = true;
      inCheckpoint = true;
      records.push(rec);
      continue;
    }
    if (rec.type === "}") {
      inCheckpoint = false;
      records.push(rec);
      continue;
    }
    rec.inCheckpoint = inCheckpoint;
    rec.material = expandKey(rec.material, rec.type, listedKeysBefore(records, inCheckpoint));
    records.push(rec);
  }
  if (expectBirthday) {
    throw new Error("integrity.log has an unclosed checkpoint");
  }
  return { birthday, records };
}

function live(record, now) {
  return now < record.timestamp + record.ttl;
}

function authorizedFor(rights, pub, filePath, now) {
  const entries = rights.get(pub) || [];
  return entries.some((right) => now < right.until && covers(right.prefix, filePath));
}

function addRight(rights, pub, prefix, until) {
  if (!rights.has(pub)) {
    rights.set(pub, []);
  }
  rights.get(pub).push({ prefix, until });
}

function tryAuthorizedSigners(rights, filePath, now, payload, signature) {
  for (const [pub, entries] of rights) {
    if (!entries.some((right) => now < right.until && covers(right.prefix, filePath))) {
      continue;
    }
    if (verifyEd25519(pub, payload, signature)) {
      return pub;
    }
  }
  return null;
}

function tryAnyLiveSigner(rights, now, payload, signature) {
  for (const [pub, entries] of rights) {
    if (!entries.some((right) => now < right.until)) {
      continue;
    }
    if (verifyEd25519(pub, payload, signature)) {
      return pub;
    }
  }
  return null;
}

function firstAssignmentWins(assignments, prefix) {
  return assignments.some((item) => item.prefix === prefix);
}

function existingPinCovers(pins, filePath) {
  return pins.some((pin) => covers(pin.path, filePath));
}

function evaluateLog(records, certPub, now) {
  const rights = new Map();
  addRight(rights, certPub, "/", Number.MAX_SAFE_INTEGER);

  const assignments = [];
  const checks = [];
  const pins = [];

  for (const rec of records) {
    if (rec.type === "{" || rec.type === "}") {
      continue;
    }
    const payload = recordPayload(rec.timestamp, rec.type, rec.ttl, rec.material, rec.path);
    if (rec.type === "K") {
      if (!live(rec, now)) {
        continue;
      }
      const signer = tryAnyLiveSigner(rights, now, payload, rec.signature);
      if (!signer) {
        continue;
      }
      const inherited = (rights.get(signer) || []).filter((right) => now < right.until);
      const until = rec.timestamp + rec.ttl;
      for (const right of inherited) {
        addRight(rights, rec.material, right.prefix, Math.min(right.until, until));
      }
      continue;
    }

    if (rec.type === "A") {
      if (!live(rec, now)) {
        continue;
      }
      if (firstAssignmentWins(assignments, rec.path)) {
        continue;
      }
      const signer = tryAuthorizedSigners(rights, rec.path, now, payload, rec.signature);
      if (!signer) {
        continue;
      }
      assignments.push({ prefix: rec.path, until: rec.timestamp + rec.ttl });
      addRight(rights, rec.material, rec.path, rec.timestamp + rec.ttl);
      continue;
    }

    if (rec.type === "I") {
      if (!live(rec, now)) {
        continue;
      }
      const signer = tryAuthorizedSigners(rights, rec.path, now, payload, rec.signature);
      if (!signer) {
        continue;
      }
      if (!checks.some((item) => item.path === rec.path)) {
        checks.push({ path: rec.path, until: rec.timestamp + rec.ttl });
      }
      continue;
    }

    if (rec.type === "P") {
      if (!live(rec, now)) {
        continue;
      }
      const signer = tryAuthorizedSigners(rights, rec.path, now, payload, rec.signature);
      if (!signer) {
        continue;
      }
      if (existingPinCovers(pins, rec.path) || pins.some((pin) => covers(rec.path, pin.path))) {
        // later pin would replace or shrink an active commitment
        continue;
      }
      pins.push({
        path: rec.path,
        checksum: rec.material,
        until: rec.timestamp + rec.ttl,
      });
    }
  }

  return {
    rights,
    checks: checks.filter((item) => now < item.until),
    pins: pins.filter((item) => now < item.until),
  };
}

function requiresCheck(checks, filePath) {
  return checks.some((item) => covers(item.path, filePath));
}

function pinFor(pins, filePath) {
  return pins.find((pin) => covers(pin.path, filePath)) || null;
}

function fixturePath(root, urlPath) {
  const rel = urlPath.replace(/^\/+/, "");
  const resolved = path.normalize(path.join(root, rel));
  const rootAbs = path.resolve(root);
  if (resolved !== rootAbs && !resolved.startsWith(rootAbs + path.sep)) {
    throw new Error("path escapes fixture root");
  }
  return resolved;
}

function readHtmlAssertion(buf) {
  const text = buf.toString("utf8");
  const nl = text.lastIndexOf("\n");
  let body;
  let last;
  if (nl === -1) {
    body = Buffer.alloc(0);
    last = text;
  } else if (nl === text.length - 1) {
    const prev = text.lastIndexOf("\n", nl - 1);
    last = text.slice(prev + 1, nl);
    body = Buffer.from(text.slice(0, prev + 1), "utf8");
  } else {
    last = text.slice(nl + 1);
    body = Buffer.from(text.slice(0, nl + 1), "utf8");
  }
  const m = last.trim().match(INTEGRITY_RE);
  if (!m) {
    return null;
  }
  return { body, checksum: m[1], ttl: parseInt(m[2], 10), signature: m[3] };
}

function parseManifest(text) {
  const files = new Map();
  for (const line of text.split(/\n/)) {
    const trimmed = line.trim();
    if (!trimmed) {
      continue;
    }
    const m = trimmed.match(/^(\S+)\s+(sha256-[A-Za-z0-9+/=]+)$/);
    if (!m) {
      throw new Error("unreadable manifest line");
    }
    files.set(m[1], m[2]);
  }
  return files;
}

function verifyPinnedFile(root, urlPath, pin) {
  const file = fixturePath(root, urlPath);
  if (!fs.existsSync(file) || !fs.statSync(file).isFile()) {
    fail("missing pinned file");
  }
  if (pin.path.endsWith("/")) {
    const manifestPath = fixturePath(root, pin.path + "manifest.json");
    if (!fs.existsSync(manifestPath)) {
      fail("missing manifest.json");
    }
    const manifestBuf = fs.readFileSync(manifestPath);
    if (sha256Label(manifestBuf) !== pin.checksum) {
      fail("manifest checksum mismatch");
    }
    const rel = urlPath.slice(pin.path.length);
    const listed = parseManifest(manifestBuf.toString("utf8"));
    if (!listed.has(rel)) {
      fail("file not in pinned manifest");
    }
    const actual = sha256Label(fs.readFileSync(file));
    if (actual !== listed.get(rel)) {
      fail("pinned file checksum mismatch");
    }
    return;
  }
  if (sha256Label(fs.readFileSync(file)) !== pin.checksum) {
    fail("pinned file checksum mismatch");
  }
}

function verifyDynamic(root, urlPath, rights, now) {
  const file = fixturePath(root, urlPath);
  if (!fs.existsSync(file) || !fs.statSync(file).isFile()) {
    fail("missing file");
  }
  const raw = fs.readFileSync(file);
  const html = readHtmlAssertion(raw);
  if (html) {
    if (sha256Label(html.body) !== html.checksum) {
      fail("html checksum mismatch");
    }
    const payload = pagePayload(html.checksum, html.ttl, urlPath);
    if (!tryAuthorizedSigners(rights, urlPath, now, payload, html.signature)) {
      fail("html signature rejected");
    }
    return;
  }
  const sidecar = file + ".sidecar";
  if (fs.existsSync(sidecar)) {
    const text = fs.readFileSync(sidecar, "utf8").trim();
    const m = text.match(/^(sha256-[A-Za-z0-9+/=]+)\s+(\d+)\s+([A-Za-z0-9+/=]+)$/);
    if (!m) {
      fail("unreadable sidecar");
    }
    if (sha256Label(raw) !== m[1]) {
      fail("sidecar checksum mismatch");
    }
    const payload = pagePayload(m[1], parseInt(m[2], 10), urlPath);
    if (!tryAuthorizedSigners(rights, urlPath, now, payload, m[3])) {
      fail("sidecar signature rejected");
    }
    return;
  }
  fail("missing integrity assertion");
}

function main() {
  const args = parseArgs(process.argv);
  const root = path.resolve(args.root);
  let urlPath;
  try {
    urlPath = new URL(args.url).pathname;
  } catch {
    fail("invalid url");
  }
  if (!urlPath.startsWith("/")) {
    urlPath = `/${urlPath}`;
  }

  const logFile = path.join(root, "integrity.log");
  if (!fs.existsSync(logFile)) {
    fail("missing integrity.log");
  }

  const certKeyFile = args.certKeyFile || path.join(root, "keys", "cert.pk");
  if (!fs.existsSync(certKeyFile)) {
    fail("missing TLS certificate public key");
  }
  const certPub = fs.readFileSync(certKeyFile, "utf8").trim();

  const logBuf = fs.readFileSync(logFile);
  let parsed;
  try {
    parsed = parseLog(logBuf.toString("utf8"));
  } catch (err) {
    fail(err.message);
  }

  if (!fs.existsSync(args.witness)) {
    fail("missing witness response");
  }
  let witness;
  try {
    witness = JSON.parse(fs.readFileSync(args.witness, "utf8"));
  } catch {
    fail("unreadable witness response");
  }
  const verdict = judgeWitness(witness, logBuf.toString("utf8"), args.now);
  if (verdict.status === "reject") {
    fail(verdict.reason);
  }

  const state = evaluateLog(parsed.records, certPub, args.now);
  if (!requiresCheck(state.checks, urlPath)) {
    ok("ORDINARY");
  }

  const pin = pinFor(state.pins, urlPath);
  if (pin) {
    verifyPinnedFile(root, urlPath, pin);
    ok("OK");
  }
  verifyDynamic(root, urlPath, state.rights, args.now);
  ok("OK");
}

main();
