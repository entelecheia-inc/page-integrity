"use strict";

const crypto = require("crypto");

const MAX_VERSIONS = 32;
const MAX_AGE_SECONDS = 30 * 24 * 60 * 60;
const RECOVERY_SECONDS = 24 * 60 * 60;
const CLOCK_SKEW_SECONDS = 300;

function hashBytes(buf) {
  return "sha256-" + crypto.createHash("sha256").update(buf).digest("base64");
}

function normalizeLog(text) {
  const lines = [];
  for (const raw of String(text).replace(/\r\n/g, "\n").replace(/\r/g, "\n").split("\n")) {
    const line = raw.replace(/\t/g, " ").replace(/  +/g, " ").trim();
    if (!line || line.startsWith("#")) {
      continue;
    }
    lines.push(line);
  }
  if (!lines.length) {
    return "";
  }
  return `${lines.join("\n")}\n`;
}

function splitLines(text) {
  const normalized = normalizeLog(text);
  if (normalized === "") {
    return [];
  }
  const lines = normalized.split("\n");
  if (lines.length && lines[lines.length - 1] === "") {
    lines.pop();
  }
  return lines;
}

function lineTimestamp(line) {
  return parseInt(line.trim().split(/\s+/)[0], 10);
}

function sublogBefore(text, capturedAt) {
  const lines = splitLines(text);
  let end = -1;
  for (let i = 0; i < lines.length; i += 1) {
    const ts = lineTimestamp(lines[i]);
    if (ts >= capturedAt) {
      break;
    }
    end = i;
  }
  if (end === -1) {
    return null;
  }
  const buf = Buffer.from(`${lines.slice(0, end + 1).join("\n")}\n`, "utf8");
  return {
    captured_at: capturedAt,
    hash: hashBytes(buf),
  };
}

function describeSublog(text, count) {
  const lines = splitLines(text);
  if (count < 1 || count > lines.length) {
    return null;
  }
  return sublogBefore(text, lineTimestamp(lines[count - 1]) + 1);
}

function snapshotLog(text) {
  const lines = splitLines(text);
  if (!lines.length) {
    throw new Error("empty log");
  }
  const last = lineTimestamp(lines[lines.length - 1]);
  const earlier = sublogBefore(text, last + 1);
  return {
    birthday: parseInt(lines[0].trim().split(/\s+/)[0], 10),
    captured_at: last + 1,
    hash: earlier.hash,
  };
}

function sortEntries(entries) {
  return (entries || [])
    .map((item) => ({
      hash: item.hash,
      captured_at: item.captured_at,
    }))
    .sort((a, b) => a.captured_at - b.captured_at || a.hash.localeCompare(b.hash));
}

function birthdayList(value) {
  if (Array.isArray(value)) {
    return value.filter((item) => Number.isInteger(item));
  }
  if (Number.isInteger(value)) {
    return [value];
  }
  return [];
}

function currentBirthday(birthdays) {
  if (!birthdays.length) {
    return null;
  }
  return birthdays[birthdays.length - 1];
}

function pruneBirthdays(birthdays, now) {
  const list = birthdayList(birthdays);
  if (list.length <= 1) {
    return list;
  }
  const newest = list[list.length - 1];
  if (now >= newest + RECOVERY_SECONDS) {
    return [newest];
  }
  return list;
}

function recordToResponse(record) {
  if (!record) {
    return {
      domain: null,
      birthdays: [],
      versions: [],
      checkpoints: [],
    };
  }
  return {
    domain: record.domain ?? null,
    birthdays: birthdayList(record.birthdays),
    versions: sortEntries(record.versions),
    checkpoints: sortEntries(record.checkpoints),
  };
}

function pruneRecord(record, now, opts = {}) {
  if (!record) {
    return null;
  }
  const maxAge = opts.maxAge ?? MAX_AGE_SECONDS;
  const maxVersions = opts.maxVersions ?? MAX_VERSIONS;
  const cutoff = now - maxAge;
  const keep = (entries) => {
    const fresh = sortEntries(entries).filter((item) => item.captured_at >= cutoff);
    if (fresh.length > maxVersions) {
      return fresh.slice(-maxVersions);
    }
    return fresh;
  };
  const versions = keep(record.versions);
  const checkpoints = keep(record.checkpoints);
  if (versions.length === 0 && checkpoints.length === 0) {
    return null;
  }
  return {
    domain: record.domain,
    birthdays: pruneBirthdays(record.birthdays, now),
    versions,
    checkpoints,
  };
}

function applyObservation(record, obs) {
  const { domain, birthday, hash, now, checkpoint } = obs;
  const point = {
    hash,
    captured_at: now,
  };
  const birthdays = birthdayList(record && record.birthdays);
  const current = currentBirthday(birthdays);
  if (!record || !(record.versions || []).length) {
    return {
      domain,
      birthdays: [birthday],
      versions: [point],
      checkpoints: checkpoint ? [point] : [],
    };
  }
  if (birthday > current) {
    return {
      domain: record.domain || domain,
      birthdays: birthdays.concat([birthday]),
      versions: [point],
      checkpoints: checkpoint ? [point] : [],
    };
  }
  const versions = sortEntries(record.versions);
  if (!versions.some((item) => item.hash === hash && item.captured_at === point.captured_at)) {
    versions.push(point);
  }
  const checkpoints = sortEntries(record.checkpoints);
  if (checkpoint && !checkpoints.some((item) => item.hash === hash && item.captured_at === point.captured_at)) {
    checkpoints.push(point);
  }
  return {
    domain: record.domain || domain,
    birthdays,
    versions,
    checkpoints,
  };
}

function judgeWitness(response, logText, now) {
  const snap = snapshotLog(logText);
  const birthday = snap.birthday;
  const versions = (response && response.versions) || [];
  const birthdays = birthdayList(response && response.birthdays);
  const current = currentBirthday(birthdays);
  if (!versions.length || current == null) {
    return { status: "new" };
  }
  if (birthday < current) {
    return { status: "reject", reason: "replay of an older log generation" };
  }
  if (birthday > current) {
    return { status: "reject", reason: "reset during recovery period" };
  }
  if (birthday > now + CLOCK_SKEW_SECONDS) {
    return { status: "reject", reason: "birthday after now" };
  }
  if (birthdays.length > 1 && now < current + RECOVERY_SECONDS) {
    return { status: "reject", reason: "reset during recovery period" };
  }

  const observations = sortEntries(versions.concat(response.checkpoints || []));
  let newest = birthday;
  for (const item of observations) {
    const got = sublogBefore(logText, item.captured_at);
    if (!got) {
      return { status: "reject", reason: "replay" };
    }
    if (got.hash !== item.hash) {
      return { status: "reject", reason: "history altered" };
    }
    if (item.captured_at > newest) {
      newest = item.captured_at;
    }
  }
  if (snap.captured_at > newest) {
    return { status: "extend" };
  }
  return { status: "current" };
}

module.exports = {
  MAX_VERSIONS,
  MAX_AGE_SECONDS,
  RECOVERY_SECONDS,
  CLOCK_SKEW_SECONDS,
  hashBytes,
  normalizeLog,
  describeSublog,
  sublogBefore,
  snapshotLog,
  recordToResponse,
  pruneRecord,
  applyObservation,
  judgeWitness,
};
