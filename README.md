# page-integrity

A small implementation of the page-integrity scheme: a Python writer for `integrity.log`, a Node client that checks a URL, an Express + MongoDB witness server, and tests that generate the log on the fly.

This repository is public at [github.com/entelecheia-inc/page-integrity](https://github.com/entelecheia-inc/page-integrity).

The original article is the source of truth for the design:

```text
../entelecheia-website/content/engineering/page-integrity.md
```

This demo will lag while the format is still changing.

## Tests

From this directory:

```bash
./run.sh
```

That creates `.venv` if needed, installs Python and Node packages, then runs both suites.

```bash
./run.sh integrity-tests
./run.sh witness-tests
```

`integrity-tests` are the bash scripts in `tests/`. They generate an `integrity.log` and call the Node client against fixture files. They do not start MongoDB or Express; each writes a simulated witness record and turns it into JSON with `witness/format.js`.

`witness-tests` are Node unit tests in `witness-tests/`. They drive the Express witness with `supertest` and an in-memory store. They do not start MongoDB.

The witness server itself is `witness/server.js`. It stores birthdays, sublog hashes, and checkpoints in MongoDB (`page_trust_witness` by default). Tests never start it; to run it against a local MongoDB:

```bash
node witness/server.js
```

It listens on port 8787 unless `PORT` is set. `MONGODB_URI` and `MONGODB_DB` override the database connection.

To run one integrity test, pass its name or path:

```bash
./run.sh 02-alice-signed
./run.sh tests/11-witness-replay.sh
```

A single test prints the generated `integrity.log` afterward, and any HTML file that received an integrity line, in its final form. The full suite stays quiet unless a test fails; a failure dumps the log.

Each test script builds a fresh work directory under `tests/work/`, generates keys and `integrity.log` with the Python tool, then calls the Node client against fixture files. That directory is deleted the next time the same test runs.

## Layout

- `server/integrity.py` — generate keys, append `A`/`I`/`K`/`P` records, write checkpoints, sign pages
- `client/verify.js` — fixture-root client (stand-in for a headless browser); it always consumes a witness JSON response
- `witness/response.js` — turn a stored domain record into a normalized witness body; prune old versions
- `witness/format.js` — CLI for tests: record JSON in, HTTP JSON out
- `witness/server.js` — Express + MongoDB witness
- `tests/` — bash integrity tests
- `witness-tests/` — Node unit tests for the witness HTTP API

A witness stores birthdays as a FIFO list, `captured_at`, and a hash of the sublog: every line before that time. A reset pushes a later birthday. The last line of the sublog is the last line before `captured_at`. The browser hashes that sublog of the received file. Tests never start Mongo: they pass a simulated record through `format.js`.
