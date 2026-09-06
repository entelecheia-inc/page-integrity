#!/usr/bin/env node
"use strict";

const express = require("express");
const { MongoClient } = require("mongodb");
const { recordToResponse, pruneRecord, applyObservation } = require("./response");

const PORT = parseInt(process.env.PORT || "8787", 10);
const MONGODB_URI = process.env.MONGODB_URI || "mongodb://127.0.0.1:27017";
const MONGODB_DB = process.env.MONGODB_DB || "page_trust_witness";
const CLEANUP_MS = parseInt(process.env.CLEANUP_MS || String(60 * 60 * 1000), 10);

function nowSeconds() {
  return Math.floor(Date.now() / 1000);
}

function toRecord(doc) {
  if (!doc) {
    return null;
  }
  const { _id, updatedAt, ...rest } = doc;
  return rest;
}

async function cleanup(col, now) {
  const docs = await col.find({}).toArray();
  for (const doc of docs) {
    const pruned = pruneRecord(toRecord(doc), now);
    if (!pruned) {
      await col.deleteOne({ domain: doc.domain });
      continue;
    }
    await col.replaceOne(
      { domain: doc.domain },
      { ...pruned, updatedAt: new Date() },
    );
  }
}

function createApp(col, opts = {}) {
  const nowFn = opts.now || nowSeconds;
  const app = express();
  app.use(express.json({ limit: "32kb" }));

  app.get("/v1/domains/:domain", async (req, res) => {
    const doc = await col.findOne({ domain: req.params.domain });
    const pruned = pruneRecord(toRecord(doc), nowFn());
    res.json(recordToResponse(pruned));
  });

  app.post("/v1/domains/:domain", async (req, res) => {
    const domain = req.params.domain;
    const birthday = req.body.birthday;
    const hash = req.body.hash;
    if (!Number.isInteger(birthday) || typeof hash !== "string") {
      res.status(400).json({ error: "birthday and hash are required" });
      return;
    }
    const now = nowFn();
    const doc = await col.findOne({ domain });
    const next = pruneRecord(
      applyObservation(toRecord(doc), {
        domain,
        birthday,
        hash,
        now,
        checkpoint: Boolean(req.body.checkpoint),
      }),
      now,
    );
    await col.replaceOne(
      { domain },
      { ...next, updatedAt: new Date() },
      { upsert: true },
    );
    res.json(recordToResponse(next));
  });

  return app;
}

function createMemoryCollection() {
  const docs = new Map();
  return {
    async createIndex() {},
    find() {
      return {
        toArray: async () => [...docs.values()].map((doc) => ({ ...doc })),
      };
    },
    async findOne(query) {
      const doc = docs.get(query.domain);
      return doc ? { ...doc } : null;
    },
    async deleteOne(query) {
      docs.delete(query.domain);
    },
    async replaceOne(query, doc) {
      docs.set(query.domain, { ...doc, domain: query.domain });
    },
  };
}

async function main() {
  const mongo = new MongoClient(MONGODB_URI);
  await mongo.connect();
  const col = mongo.db(MONGODB_DB).collection("domains");
  await col.createIndex({ domain: 1 }, { unique: true });
  await col.createIndex({ updatedAt: 1 });

  await cleanup(col, nowSeconds());
  setInterval(() => {
    cleanup(col, nowSeconds()).catch((err) => {
      process.stderr.write(`cleanup failed: ${err.message}\n`);
    });
  }, CLEANUP_MS);

  const app = createApp(col);
  app.listen(PORT, () => {
    process.stderr.write(`witness listening on ${PORT}\n`);
  });
}

module.exports = {
  createApp,
  createMemoryCollection,
  cleanup,
  toRecord,
};

if (require.main === module) {
  main().catch((err) => {
    process.stderr.write(`${err.stack}\n`);
    process.exit(1);
  });
}
