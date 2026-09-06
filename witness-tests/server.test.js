"use strict";

const { describe, it, beforeEach } = require("node:test");
const assert = require("node:assert/strict");
const request = require("supertest");
const { createApp, createMemoryCollection, cleanup } = require("../witness/server");
const { MAX_AGE_SECONDS } = require("../witness/response");

const NOW = 1700000000;

function appAt(col, now) {
  return createApp(col, { now: () => now });
}

describe("witness server", () => {
  let col;

  beforeEach(() => {
    col = createMemoryCollection();
  });

  it("returns an empty history for an unknown domain", async () => {
    const res = await request(appAt(col, NOW)).get("/v1/domains/example.com").expect(200);
    assert.deepEqual(res.body, {
      domain: null,
      birthdays: [],
      versions: [],
      checkpoints: [],
    });
  });

  it("records a first observation", async () => {
    const res = await request(appAt(col, NOW))
      .post("/v1/domains/example.com")
      .send({
        birthday: NOW,
        hash: "sha256-abc",
      })
      .expect(200);

    assert.equal(res.body.domain, "example.com");
    assert.deepEqual(res.body.birthdays, [NOW]);
    assert.equal(res.body.versions.length, 1);
    assert.equal(res.body.versions[0].hash, "sha256-abc");
    assert.equal(res.body.versions[0].captured_at, NOW);

    const got = await request(appAt(col, NOW)).get("/v1/domains/example.com").expect(200);
    assert.deepEqual(got.body, res.body);
  });

  it("appends a later sublog of the same log", async () => {
    const agent = request(appAt(col, NOW));
    await agent
      .post("/v1/domains/example.com")
      .send({ birthday: NOW, hash: "sha256-one" })
      .expect(200);
    const res = await request(appAt(col, NOW + 4))
      .post("/v1/domains/example.com")
      .send({ birthday: NOW, hash: "sha256-two" })
      .expect(200);

    assert.equal(res.body.versions.length, 2);
    assert.equal(res.body.versions[0].hash, "sha256-one");
    assert.equal(res.body.versions[1].hash, "sha256-two");
    assert.deepEqual(res.body.birthdays, [NOW]);
  });

  it("treats a later birthday as a reset", async () => {
    await request(appAt(col, NOW))
      .post("/v1/domains/example.com")
      .send({ birthday: NOW, hash: "sha256-old" })
      .expect(200);

    const later = NOW + 1000;
    const res = await request(appAt(col, later))
      .post("/v1/domains/example.com")
      .send({ birthday: later, hash: "sha256-new" })
      .expect(200);

    assert.deepEqual(res.body.birthdays, [NOW, later]);
    assert.equal(res.body.versions[0].hash, "sha256-new");
  });

  it("records a checkpoint on the same sublog", async () => {
    const res = await request(appAt(col, NOW))
      .post("/v1/domains/example.com")
      .send({
        birthday: NOW,
        hash: "sha256-cp",
        checkpoint: true,
      })
      .expect(200);

    assert.equal(res.body.checkpoints.length, 1);
    assert.equal(res.body.checkpoints[0].hash, "sha256-cp");
    assert.equal(res.body.versions[0].hash, "sha256-cp");
  });

  it("rejects a POST that omits hash", async () => {
    const res = await request(appAt(col, NOW))
      .post("/v1/domains/example.com")
      .send({ birthday: NOW })
      .expect(400);
    assert.match(res.body.error, /hash/);
  });

  it("omits aged versions from GET without a live Mongo", async () => {
    await request(appAt(col, NOW))
      .post("/v1/domains/example.com")
      .send({ birthday: NOW, hash: "sha256-old" })
      .expect(200);

    const future = NOW + MAX_AGE_SECONDS + 1;
    const res = await request(appAt(col, future)).get("/v1/domains/example.com").expect(200);
    assert.deepEqual(res.body.versions, []);
    assert.equal(res.body.domain, null);
  });

  it("cleanup deletes a domain whose history has all aged out", async () => {
    await request(appAt(col, NOW))
      .post("/v1/domains/example.com")
      .send({ birthday: NOW, hash: "sha256-old" })
      .expect(200);

    await cleanup(col, NOW + MAX_AGE_SECONDS + 1);
    const stored = await col.findOne({ domain: "example.com" });
    assert.equal(stored, null);
  });
});
