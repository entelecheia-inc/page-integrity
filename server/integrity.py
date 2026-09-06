#!/usr/bin/env python3
"""Append-only integrity.log writer and page signer."""

from __future__ import annotations

import argparse
import base64
import hashlib
import sys
from pathlib import Path

from nacl.signing import SigningKey

INTEGRITY_PREFIX = "<!INTEGRITY"
SHA_PREFIX = "sha256-"
TTL_WIDTH = 8  # seconds in 365 days is 8 digits (31536000)
KEY_B64_LEN = 44  # Ed25519 public key in standard Base64
KEY_PREFIX_MIN = 6  # shortest written prefix; enough to stay readable


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


def sha256_label(data: bytes) -> str:
    return SHA_PREFIX + b64(hashlib.sha256(data).digest())


def load_signing_key(keys_dir: Path, name: str) -> SigningKey:
    raw = b64d((keys_dir / f"{name}.sk").read_text().strip())
    return SigningKey(raw)


def load_verify_key(keys_dir: Path, name: str) -> VerifyKey:
    raw = b64d((keys_dir / f"{name}.pk").read_text().strip())
    return VerifyKey(raw)


def pubkey_b64(keys_dir: Path, name: str) -> str:
    return (keys_dir / f"{name}.pk").read_text().strip()


def record_payload(timestamp: int, typ: str, ttl: int, material: str, path: str) -> bytes:
    if typ == "I":
        return f"RECORD:{timestamp}:{typ}:{ttl}:{path}".encode("utf-8")
    return f"RECORD:{timestamp}:{typ}:{ttl}:{path}:{material}".encode("utf-8")


def page_payload(checksum: str, ttl: int, path: str) -> bytes:
    return f"PAGE:{checksum}:{ttl}:{path}".encode("utf-8")


def format_record(
    timestamp: int,
    typ: str,
    ttl: int,
    material: str,
    signature: str,
    path: str,
    path_width: int,
) -> str:
    line = f"{timestamp} {typ} {ttl:0{TTL_WIDTH}d} {path:<{path_width}}"
    if typ != "I":
        line += f" {material}"
    line += f" {signature}"
    return line


def listed_keys_before(records: list[dict], index: int, *, same_checkpoint: bool = False) -> list[str]:
    keys: list[str] = []
    for rec in records[:index]:
        if same_checkpoint and not rec.get("in_checkpoint"):
            continue
        if rec["type"] in ("A", "K") and rec["material"] and rec["material"] not in keys:
            keys.append(rec["material"])
    return keys


def abbreviate_key(key: str, previous: list[str]) -> str:
    if key not in previous:
        return key
    others = [item for item in previous if item != key]
    start = min(KEY_PREFIX_MIN, len(key))
    for length in range(start, len(key) + 1):
        prefix = key[:length]
        if not any(item.startswith(prefix) for item in others):
            return prefix
    return key


def expand_key(material: str, typ: str, previous: list[str]) -> str:
    if typ not in ("A", "K") or not material:
        return material
    if len(material) >= KEY_B64_LEN or material in previous:
        return material
    matches = [item for item in previous if item.startswith(material)]
    if len(matches) != 1:
        raise SystemExit(f"ambiguous or unknown key prefix {material}")
    return matches[0]


def display_material(typ: str, material: str, previous: list[str]) -> str:
    if typ not in ("A", "K") or not material:
        return material
    return abbreviate_key(material, previous)


def copy_record(rec: dict) -> dict:
    return {
        "timestamp": rec["timestamp"],
        "type": rec["type"],
        "ttl": rec["ttl"],
        "path": rec["path"],
        "material": rec["material"],
        "signature": rec["signature"],
        "in_checkpoint": rec.get("in_checkpoint", False),
    }


def brace_record(timestamp: int, typ: str) -> dict:
    return {
        "timestamp": timestamp,
        "type": typ,
        "ttl": 0,
        "path": "",
        "material": "",
        "signature": "",
        "in_checkpoint": False,
    }


def parse_birthday_line(line: str) -> int | None:
    parts = line.split()
    if len(parts) == 2 and parts[0].isdigit() and parts[1] == "B":
        return int(parts[0])
    return None


def parse_record_line(line: str) -> dict | None:
    parts = line.split()
    if len(parts) == 2 and parts[1] in ("{", "}"):
        return brace_record(int(parts[0]), parts[1])
    if len(parts) < 5:
        return None
    timestamp = int(parts[0])
    typ = parts[1]
    ttl = int(parts[2])
    if typ == "I" and len(parts) == 5:
        return {
            "timestamp": timestamp,
            "type": typ,
            "ttl": ttl,
            "path": parts[3],
            "material": "",
            "signature": parts[4],
        }
    if typ == "K" and len(parts) == 5:
        return {
            "timestamp": timestamp,
            "type": typ,
            "ttl": ttl,
            "path": "",
            "material": parts[3],
            "signature": parts[4],
        }
    if typ in ("A", "P") and len(parts) == 6:
        return {
            "timestamp": timestamp,
            "type": typ,
            "ttl": ttl,
            "path": parts[3],
            "material": parts[4],
            "signature": parts[5],
        }
    return None


def read_log(log: Path) -> tuple[int | None, list[dict]]:
    if not log.is_file():
        return None, []
    lines = normalize_log(log.read_text()).splitlines()
    if not lines:
        return None, []
    birthday = parse_birthday_line(lines[0])
    if birthday is None:
        raise SystemExit("integrity.log must start with a birthday line")
    records: list[dict] = []
    in_checkpoint = False
    expect_birthday = False
    for index, line in enumerate(lines[1:], start=2):
        if expect_birthday:
            restated = parse_birthday_line(line)
            if restated != birthday:
                raise SystemExit(f"checkpoint must restate birthday {birthday} B at line {index}")
            expect_birthday = False
            continue
        rec = parse_record_line(line)
        if rec is None:
            raise SystemExit(f"unreadable log line {index}")
        if rec["type"] == "{":
            if in_checkpoint:
                raise SystemExit(f"nested checkpoint at line {index}")
            in_checkpoint = True
            expect_birthday = True
            records.append(rec)
            continue
        if rec["type"] == "}":
            if not in_checkpoint:
                raise SystemExit(f"checkpoint close without open at line {index}")
            in_checkpoint = False
            records.append(rec)
            continue
        rec["in_checkpoint"] = in_checkpoint
        rec["material"] = expand_key(
            rec["material"],
            rec["type"],
            listed_keys_before(records, len(records), same_checkpoint=in_checkpoint),
        )
        records.append(rec)
    if expect_birthday or in_checkpoint:
        raise SystemExit("integrity.log has an unclosed checkpoint")
    return birthday, records


def path_width(records: list[dict]) -> int:
    return max((len(rec["path"]) for rec in records), default=0)


def write_log(log: Path, birthday: int, records: list[dict], *, abbreviate_keys: bool = True) -> None:
    width = path_width(records)
    lines = [f"{birthday} B"]
    for index, rec in enumerate(records):
        if rec["type"] == "{":
            lines.append(f"{rec['timestamp']} {{")
            lines.append(f"{birthday} B")
            continue
        if rec["type"] == "}":
            lines.append(f"{rec['timestamp']} }}")
            continue
        material = rec["material"]
        if abbreviate_keys:
            material = display_material(
                rec["type"],
                rec["material"],
                listed_keys_before(records, index, same_checkpoint=bool(rec.get("in_checkpoint"))),
            )
        lines.append(
            format_record(
                rec["timestamp"],
                rec["type"],
                rec["ttl"],
                material,
                rec["signature"],
                rec["path"],
                width,
            )
        )
    log.write_text("\n".join(lines) + "\n")


def records_to_restate(records: list[dict], now: int) -> list[dict]:
    last_open = last_close = None
    for index, rec in enumerate(records):
        if rec["type"] == "{":
            last_open = index
        elif rec["type"] == "}":
            last_close = index
    if last_open is None:
        source = [rec for rec in records if rec["type"] not in ("{", "}")]
    else:
        before = [
            rec
            for index, rec in enumerate(records)
            if index < last_open and rec["type"] not in ("{", "}") and not rec.get("in_checkpoint")
        ]
        after = [
            rec
            for index, rec in enumerate(records)
            if last_close is not None and index > last_close and rec["type"] not in ("{", "}")
        ]
        if before:
            source = before + after
        else:
            inner = [
                rec
                for index, rec in enumerate(records)
                if last_open < index < (last_close if last_close is not None else len(records))
                and rec["type"] not in ("{", "}")
            ]
            source = inner + after
    live: list[dict] = []
    for rec in source:
        if rec["type"] not in ("A", "I", "K", "P"):
            continue
        if now < rec["timestamp"] + rec["ttl"]:
            copied = copy_record(rec)
            copied["in_checkpoint"] = True
            live.append(copied)
    return live


def cmd_keygen(args: argparse.Namespace) -> int:
    keys_dir = Path(args.keys_dir)
    keys_dir.mkdir(parents=True, exist_ok=True)
    sk = SigningKey.generate()
    name = args.name
    (keys_dir / f"{name}.sk").write_text(b64(bytes(sk)) + "\n")
    (keys_dir / f"{name}.pk").write_text(b64(bytes(sk.verify_key)) + "\n")
    print(b64(bytes(sk.verify_key)))
    return 0


def cmd_init(args: argparse.Namespace) -> int:
    path = Path(args.log)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"{args.time} B\n")
    return 0


def normalize_log(text: str) -> str:
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    lines: list[str] = []
    for raw in text.split("\n"):
        line = " ".join(raw.replace("\t", " ").split())
        if not line or line.startswith("#"):
            continue
        lines.append(line)
    if not lines:
        return ""
    return "\n".join(lines) + "\n"


def cmd_add(args: argparse.Namespace) -> int:
    keys_dir = Path(args.keys_dir)
    typ = args.type
    path = args.path or ""
    log = Path(args.log)
    birthday, records = read_log(log)
    if birthday is None:
        raise SystemExit("integrity.log must be initialized")
    previous = records[-1]["timestamp"] if records else birthday
    timestamp = max(args.time, previous + 1)
    if typ == "P":
        material = args.checksum
        if not material:
            raise SystemExit("P records require --checksum")
    elif typ == "I":
        if args.key:
            raise SystemExit("I records do not take --key")
        material = ""
    else:
        if not args.key:
            raise SystemExit(f"{typ} records require --key")
        material = pubkey_b64(keys_dir, args.key)
    if typ != "K" and not path:
        raise SystemExit(f"{typ} records require --path")
    signer = load_signing_key(keys_dir, args.signer)
    payload = record_payload(timestamp, typ, args.ttl, material, path)
    signature = b64(signer.sign(payload).signature)
    records.append(
        {
            "timestamp": timestamp,
            "type": typ,
            "ttl": args.ttl,
            "path": path,
            "material": material,
            "signature": signature,
        }
    )
    write_log(log, birthday, records)
    shown = display_material(typ, material, listed_keys_before(records, len(records) - 1))
    print(format_record(timestamp, typ, args.ttl, shown, signature, path, path_width(records)))
    return 0


def cmd_checkpoint(args: argparse.Namespace) -> int:
    log = Path(args.log)
    birthday, records = read_log(log)
    if birthday is None:
        raise SystemExit("integrity.log must be initialized")
    previous = records[-1]["timestamp"] if records else birthday
    timestamp = max(args.time, previous + 1)
    restated = records_to_restate(records, timestamp)
    records.append(brace_record(timestamp, "{"))
    records.extend(restated)
    records.append(brace_record(timestamp, "}"))
    write_log(log, birthday, records)
    print(f"{timestamp} {{")
    return 0


def strip_integrity_line(data: bytes) -> bytes:
    if not data:
        return data
    text = data.decode("utf-8")
    if "\n" not in text:
        if text.startswith(INTEGRITY_PREFIX):
            return b""
        return data
    head, last = text.rsplit("\n", 1)
    if last.startswith(INTEGRITY_PREFIX) or last.startswith(INTEGRITY_PREFIX + " "):
        return (head + "\n").encode("utf-8")
    # last line may lack trailing newline after INTEGRITY
    if last.startswith(INTEGRITY_PREFIX):
        return (head + "\n").encode("utf-8")
    return data


def cmd_sign_html(args: argparse.Namespace) -> int:
    page = Path(args.file)
    body = strip_integrity_line(page.read_bytes())
    checksum = sha256_label(body)
    signer = load_signing_key(Path(args.keys_dir), args.key)
    signature = b64(signer.sign(page_payload(checksum, args.ttl, args.path)).signature)
    line = f"{INTEGRITY_PREFIX} {checksum} {args.ttl} {signature}>"
    if body.endswith(b"\n"):
        page.write_bytes(body + line.encode("utf-8") + b"\n")
    else:
        page.write_bytes(body + b"\n" + line.encode("utf-8") + b"\n")
    print(line)
    return 0


def cmd_sign_file(args: argparse.Namespace) -> int:
    target = Path(args.file)
    data = target.read_bytes()
    checksum = sha256_label(data)
    signer = load_signing_key(Path(args.keys_dir), args.key)
    signature = b64(signer.sign(page_payload(checksum, args.ttl, args.path)).signature)
    sidecar = target.with_name(target.name + ".sidecar")
    line = f"{checksum} {args.ttl} {signature}"
    sidecar.write_text(line + "\n")
    print(line)
    return 0


def cmd_checksum(args: argparse.Namespace) -> int:
    print(sha256_label(Path(args.file).read_bytes()))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Write integrity.log records and sign pages")
    sub = parser.add_subparsers(dest="cmd", required=True)

    keygen = sub.add_parser("keygen", help="Create an Ed25519 key pair")
    keygen.add_argument("name")
    keygen.add_argument("--keys-dir", required=True)
    keygen.set_defaults(func=cmd_keygen)

    init = sub.add_parser("init", help="Create a new integrity.log with a birthday line")
    init.add_argument("--log", required=True)
    init.add_argument("--time", type=int, required=True)
    init.set_defaults(func=cmd_init)

    add = sub.add_parser("add", help="Append a signed record")
    add.add_argument("--log", required=True)
    add.add_argument("--keys-dir", required=True)
    add.add_argument("--type", required=True, choices=("A", "I", "K", "P"))
    add.add_argument("--ttl", type=int, required=True)
    add.add_argument("--time", type=int, required=True)
    add.add_argument("--key", help="Subject public key name (A, K)")
    add.add_argument("--signer", required=True, help="Signing key name")
    add.add_argument("--path", default="")
    add.add_argument("--checksum", default="", help="sha256-... value for P records")
    add.set_defaults(func=cmd_add)

    checkpoint = sub.add_parser("checkpoint", help="Append a checkpoint of unexpired records")
    checkpoint.add_argument("--log", required=True)
    checkpoint.add_argument("--time", type=int, required=True)
    checkpoint.set_defaults(func=cmd_checkpoint)

    sign_html = sub.add_parser("sign-html", help="Append an HTML integrity line")
    sign_html.add_argument("file")
    sign_html.add_argument("--keys-dir", required=True)
    sign_html.add_argument("--key", required=True)
    sign_html.add_argument("--ttl", type=int, required=True)
    sign_html.add_argument("--path", required=True)
    sign_html.set_defaults(func=cmd_sign_html)

    sign_file = sub.add_parser("sign-file", help="Write an X-Integrity sidecar")
    sign_file.add_argument("file")
    sign_file.add_argument("--keys-dir", required=True)
    sign_file.add_argument("--key", required=True)
    sign_file.add_argument("--ttl", type=int, required=True)
    sign_file.add_argument("--path", required=True)
    sign_file.set_defaults(func=cmd_sign_file)

    checksum = sub.add_parser("checksum", help="Print a sha256- label for a file")
    checksum.add_argument("file")
    checksum.set_defaults(func=cmd_checksum)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
