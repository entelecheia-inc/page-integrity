#!/usr/bin/env node
"use strict";

const fs = require("fs");
const { hashBytes, normalizeLog, describeSublog, sublogBefore, snapshotLog, recordToResponse, pruneRecord } = require("./response");

function arg(name, fallback) {
  const i = process.argv.indexOf(name);
  if (i === -1) {
    return fallback;
  }
  return process.argv[i + 1];
}

function has(name) {
  return process.argv.includes(name);
}

if (has("--hash")) {
  const file = arg("--hash");
  process.stdout.write(hashBytes(Buffer.from(normalizeLog(fs.readFileSync(file, "utf8")))) + "\n");
  process.exit(0);
}

if (has("--snapshot")) {
  const file = arg("--snapshot");
  process.stdout.write(JSON.stringify(snapshotLog(fs.readFileSync(file, "utf8"))) + "\n");
  process.exit(0);
}

if (has("--sublog")) {
  const file = arg("--sublog");
  const count = parseInt(arg("--count"), 10);
  const desc = describeSublog(fs.readFileSync(file, "utf8"), count);
  if (!desc) {
    process.stderr.write("sublog out of range\n");
    process.exit(2);
  }
  process.stdout.write(JSON.stringify(desc) + "\n");
  process.exit(0);
}

if (has("--before")) {
  const file = arg("--before");
  const capturedAt = parseInt(arg("--at"), 10);
  const desc = sublogBefore(fs.readFileSync(file, "utf8"), capturedAt);
  if (!desc) {
    process.stderr.write("no line before that time\n");
    process.exit(2);
  }
  process.stdout.write(JSON.stringify(desc) + "\n");
  process.exit(0);
}

const recordPath = arg("--record");
if (!recordPath) {
  process.stderr.write("usage: format.js --record FILE [--now TS] [--prune]\n");
  process.stderr.write("       format.js --hash FILE\n");
  process.stderr.write("       format.js --snapshot FILE\n");
  process.stderr.write("       format.js --sublog FILE --count N\n");
  process.stderr.write("       format.js --before FILE --at T\n");
  process.exit(2);
}

let record = JSON.parse(fs.readFileSync(recordPath, "utf8"));
if (has("--prune")) {
  const now = parseInt(arg("--now", String(Math.floor(Date.now() / 1000))), 10);
  record = pruneRecord(record, now);
}

process.stdout.write(JSON.stringify(recordToResponse(record), null, 2) + "\n");
