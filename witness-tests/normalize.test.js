"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const { normalizeLog, snapshotLog } = require("../witness/response");

describe("log normalization", () => {
  it("drops comments, blank lines, tabs, extra spaces, and CR", () => {
    const clean = "1700000000 B\n1700000001 A 10 /alice/ key sig\n";
    const dirty = [
      "# note",
      "",
      "  ",
      "1700000000 B\r",
      "1700000001\tA\t\t10   /alice/    key    sig",
      "# trailing",
      "",
    ].join("\r\n");
    assert.equal(normalizeLog(dirty), clean);
  });

  it("hashes the normalized file, not the raw bytes", () => {
    const clean = "1700000000 B\n1700000001 A 10 /alice/ key sig\n";
    const dirty = `# comment\r\n\r\n${clean.replace(/ /g, "  ")}`;
    assert.equal(snapshotLog(dirty).hash, snapshotLog(clean).hash);
  });
});
