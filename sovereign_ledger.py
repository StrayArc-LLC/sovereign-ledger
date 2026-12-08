#!/usr/bin/env python3
"""
Sovereign Ledger -- your own offline, hash-chained file ledger.

One Python file, standard library only. No network, no account, no server,
no fees. It runs anywhere Python 3 runs.

What it does
------------
You keep a ledger file on your own machine. When you "stamp" a file, the
tool computes the file's SHA-256 fingerprint on your machine and appends a
block to your ledger recording the fingerprint, the file's name, and a UTC
timestamp. Every block also carries the hash of the block before it, and
each block's own hash is computed over all of its fields. That chain of
hashes is the whole mechanism: change any earlier entry -- a fingerprint,
a name, a timestamp -- and every hash after it stops matching, so
verification fails loudly. That is what "blockchain" means here, honestly:
a hash-chained, append-only log on your own disk. There is no network,
no consensus, no mining, and nobody else's computer involved.

What it proves, and what it does not
------------------------------------
A verified stamp proves: these exact bytes were presented to this ledger
and recorded at the timestamp written in the block, and the ledger has
not been altered since (any alteration breaks the chain). The timestamp
is your own machine's clock, kept by you. This tool does NOT prove to a
stranger that a file existed on a date -- that takes an outside witness,
and this tool deliberately does not rent one. A hash also proves nothing
about who created a file or whether its contents are true. See README.md.

Usage
-----
    python3 sovereign_ledger.py init
    python3 sovereign_ledger.py stamp path/to/file
    python3 sovereign_ledger.py verify path/to/file
    python3 sovereign_ledger.py verify-chain
    python3 sovereign_ledger.py list
    python3 sovereign_ledger.py prove path/to/file [--out proof.txt]

Options (put them before the command):
    --ledger PATH   ledger file (default: ledger.jsonl beside this script)
    --key PATH      optional signing key file (see: keygen)
"""

import argparse
import hashlib
import hmac
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

TOOL_NAME = "Sovereign Ledger"
VERSION = "1.0.0"
GENESIS_PREV_HASH = "0" * 64
GENESIS_FILENAME = "(genesis)"
KEY_ID_MESSAGE = b"sovereign-ledger/key-id/v1"


class LedgerError(Exception):
    """A problem with the ledger or the request, reported plainly."""


# --------------------------------------------------------------------------
# Small primitives
# --------------------------------------------------------------------------

def utc_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def hash_file(path):
    """SHA-256 of a file's bytes, read in chunks so big files are fine."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def block_payload(block):
    """Exactly the fields a block's hash commits to -- nothing more."""
    payload = {
        "index": block["index"],
        "timestamp": block["timestamp"],
        "filename": block["filename"],
        "file_sha256": block["file_sha256"],
        "prev_hash": block["prev_hash"],
    }
    if block.get("key_id") is not None:
        payload["key_id"] = block["key_id"]
    return payload


def compute_block_hash(block):
    canonical = json.dumps(
        block_payload(block), sort_keys=True, separators=(",", ":")
    )
    return sha256_hex(canonical.encode("utf-8"))


# --------------------------------------------------------------------------
# Optional signing key (HMAC-SHA256 with a key file only you hold)
# --------------------------------------------------------------------------

def load_key(key_path):
    raw = Path(key_path).read_bytes().strip()
    try:
        key = bytes.fromhex(raw.decode("ascii"))
    except (ValueError, UnicodeDecodeError):
        raise LedgerError(
            "key file %s is not valid hex; create one with: keygen" % key_path
        )
    if len(key) < 16:
        raise LedgerError("key file %s is too short to be a real key" % key_path)
    return key


def key_id_for(key):
    return hmac.new(key, KEY_ID_MESSAGE, hashlib.sha256).hexdigest()


def sign_block(key, block_hash):
    return hmac.new(key, block_hash.encode("ascii"), hashlib.sha256).hexdigest()


# --------------------------------------------------------------------------
# Ledger reading and chain verification
# --------------------------------------------------------------------------

def read_ledger(ledger_path):
    if not Path(ledger_path).exists():
        raise LedgerError(
            "no ledger at %s -- create one first with: init" % ledger_path
        )
    blocks = []
    with open(ledger_path, "r", encoding="utf-8") as handle:
        for lineno, line in enumerate(handle, 1):
            line = line.strip()
            if not line:
                continue
            try:
                blocks.append(json.loads(line))
            except json.JSONDecodeError:
                raise LedgerError(
                    "ledger line %d is not valid JSON -- the file is damaged "
                    "or was edited by hand" % lineno
                )
    if not blocks:
        raise LedgerError("ledger at %s is empty" % ledger_path)
    return blocks


def check_chain(blocks, key=None):
    """
    Verify every link. Returns (ok, message).
    Checks: block order, each block's hash over its own fields, each
    block's pointer to the previous block's hash, and -- for a keyed
    ledger -- every block's signature under the key.
    """
    genesis = blocks[0]
    if genesis.get("index") != 0 or genesis.get("prev_hash") != GENESIS_PREV_HASH:
        raise LedgerError("first block is not a genesis block -- wrong file?")

    keyed = genesis.get("key_id") is not None
    if keyed:
        if key is None:
            return False, (
                "this ledger was created with a signing key; "
                "re-run with --key to verify it"
            )
        if key_id_for(key) != genesis["key_id"]:
            return False, "the supplied key does not match this ledger's key"
    elif key is not None:
        print(
            "note: this ledger was created without a key; key ignored.",
            file=sys.stderr,
        )

    prev_hash = GENESIS_PREV_HASH
    for position, block in enumerate(blocks):
        if block.get("index") != position:
            return False, "block %d is out of order or missing" % position
        if block.get("prev_hash") != prev_hash:
            return False, (
                "block %d does not point at the block before it -- "
                "the chain is broken" % position
            )
        if compute_block_hash(block) != block.get("block_hash"):
            return False, (
                "block %d's contents do not match its recorded hash -- "
                "this entry was altered after it was written" % position
            )
        if keyed:
            expected = sign_block(key, block["block_hash"])
            if not hmac.compare_digest(expected, block.get("signature", "")):
                return False, (
                    "block %d's signature does not check out under the key"
                    % position
                )
        prev_hash = block["block_hash"]
    return True, "chain verified: %d block(s), every link intact" % len(blocks)


def append_block(ledger_path, block):
    line = json.dumps(block, sort_keys=True)
    with open(ledger_path, "a", encoding="utf-8") as handle:
        handle.write(line + "\n")
        handle.flush()
        os.fsync(handle.fileno())


def make_block(index, filename, file_sha256, prev_hash, key=None, key_id=None):
    block = {
        "index": index,
        "timestamp": utc_now(),
        "filename": filename,
        "file_sha256": file_sha256,
        "prev_hash": prev_hash,
    }
    if key_id is not None:
        block["key_id"] = key_id
    block["block_hash"] = compute_block_hash(block)
    if key is not None:
        block["signature"] = sign_block(key, block["block_hash"])
    return block


# --------------------------------------------------------------------------
# Commands
# --------------------------------------------------------------------------

def cmd_keygen(args):
    key_path = Path(args.key_file)
    if key_path.exists():
        raise LedgerError("refusing to overwrite existing key file %s" % key_path)
    key = os.urandom(32)
    key_path.write_text(key.hex() + "\n", encoding="ascii")
    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass
    print("Wrote a new signing key to %s" % key_path)
    print("Keep it private and back it up. A stamped ledger signed with this")
    print("key can only be fully verified with this exact key file.")
    return 0


def cmd_init(args, ledger_path, key):
    if Path(ledger_path).exists():
        raise LedgerError(
            "a ledger already exists at %s -- refusing to overwrite it" % ledger_path
        )
    parent = Path(ledger_path).parent
    if str(parent):
        parent.mkdir(parents=True, exist_ok=True)
    key_id = key_id_for(key) if key is not None else None
    genesis = make_block(
        0, GENESIS_FILENAME, None, GENESIS_PREV_HASH, key=key, key_id=key_id
    )
    append_block(ledger_path, genesis)
    print("Created a new ledger at %s" % ledger_path)
    print("Genesis block hash: %s" % genesis["block_hash"])
    if key is not None:
        print("This ledger is signed with your key (key id %s...)." % key_id[:16])
    print("It lives on this machine only. Nothing was sent anywhere.")
    return 0


def cmd_stamp(args, ledger_path, key):
    target = Path(args.file)
    if not target.is_file():
        raise LedgerError("no such file: %s" % target)
    blocks = read_ledger(ledger_path)
    ok, message = check_chain(blocks, key)
    if not ok:
        raise LedgerError("refusing to stamp into a broken ledger: %s" % message)
    genesis = blocks[0]
    key_id = genesis.get("key_id")
    if key_id is not None and key is None:
        raise LedgerError(
            "this ledger was created with a signing key; re-run with --key"
        )
    fingerprint = hash_file(target)
    block = make_block(
        len(blocks), str(target), fingerprint, blocks[-1]["block_hash"],
        key=key, key_id=key_id,
    )
    append_block(ledger_path, block)
    print("Stamped %s" % target)
    print("  SHA-256:  %s" % fingerprint)
    print("  Block:    #%d at %s (UTC)" % (block["index"], block["timestamp"]))
    print("  Block ID: %s" % block["block_hash"])
    return 0


def cmd_verify_chain(args, ledger_path, key):
    blocks = read_ledger(ledger_path)
    ok, message = check_chain(blocks, key)
    print(("OK   " if ok else "FAIL ") + message)
    return 0 if ok else 1


def cmd_verify(args, ledger_path, key):
    target = Path(args.file)
    if not target.is_file():
        raise LedgerError("no such file: %s" % target)
    blocks = read_ledger(ledger_path)
    ok, message = check_chain(blocks, key)
    if not ok:
        print("FAIL the ledger itself does not verify: %s" % message)
        return 1
    current = hash_file(target)
    matches = [b for b in blocks if b.get("file_sha256") == current]
    if matches:
        first = matches[0]
        print("OK   %s matches block #%d" % (target, first["index"]))
        print("     SHA-256:  %s" % current)
        print("     Stamped:  %s (UTC), as %s" % (first["timestamp"], first["filename"]))
        print("     Ledger:   %s" % message)
        if len(matches) > 1:
            print("     (this file was stamped %d times)" % len(matches))
        return 0
    same_name = [
        b for b in blocks
        if b.get("filename") == str(target)
        or Path(str(b.get("filename", ""))).name == target.name
    ]
    if same_name:
        print("FAIL %s was stamped as block #%d, but its fingerprint has changed."
              % (target, same_name[0]["index"]))
        print("     Stamped SHA-256: %s" % same_name[0]["file_sha256"])
        print("     Current SHA-256: %s" % current)
        print("     The file was altered after it was stamped.")
        return 1
    print("FAIL no entry in this ledger matches %s" % target)
    print("     Current SHA-256: %s" % current)
    return 1


def cmd_list(args, ledger_path, key):
    blocks = read_ledger(ledger_path)
    for block in blocks:
        fingerprint = block.get("file_sha256")
        shown = (fingerprint[:16] + "...") if fingerprint else "--"
        print("#%-4d %s  %-40s %s" % (
            block["index"], block["timestamp"], block["filename"], shown))
    print("%d block(s) in %s" % (len(blocks), ledger_path))
    return 0


def cmd_prove(args, ledger_path, key):
    blocks = read_ledger(ledger_path)
    ok, chain_message = check_chain(blocks, key)
    if args.index is not None:
        if args.index < 0 or args.index >= len(blocks):
            raise LedgerError("no block #%d in this ledger" % args.index)
        block = blocks[args.index]
    else:
        target = Path(args.file)
        if not target.is_file():
            raise LedgerError("no such file: %s" % target)
        current = hash_file(target)
        matches = [b for b in blocks if b.get("file_sha256") == current]
        if not matches:
            print("FAIL no entry in this ledger matches %s" % target)
            return 1
        block = matches[0]
    lines = [
        "=" * 70,
        "%s -- PROOF OF STAMP" % TOOL_NAME.upper(),
        "=" * 70,
        "File name:      %s" % block["filename"],
        "File SHA-256:   %s" % block["file_sha256"],
        "Stamped (UTC):  %s" % block["timestamp"],
        "Ledger block:   #%d" % block["index"],
        "Block hash:     %s" % block["block_hash"],
        "Previous block: %s" % block["prev_hash"],
    ]
    if block.get("signature"):
        lines.append("Signature:      %s (HMAC-SHA256, keeper's key)" % block["signature"])
    lines += [
        "Ledger file:    %s" % ledger_path,
        "Chain check:    %s" % ("PASSED -- %s" % chain_message if ok
                                else "FAILED -- %s" % chain_message),
        "",
        "What this proves: the file whose fingerprint is printed above was",
        "presented to this ledger and recorded at the time shown, and the",
        "ledger's hash chain has not been altered since (any alteration",
        "breaks the chain and fails the check above).",
        "",
        "What this does NOT prove: the timestamp is the ledger keeper's own",
        "machine clock. This record alone does not prove a date to a",
        "stranger -- that would take an outside witness, which this tool",
        "deliberately does not use. A fingerprint also proves nothing",
        "about who created the file or whether its contents are true.",
        "=" * 70,
    ]
    text = "\n".join(lines) + "\n"
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
        print("Wrote proof record to %s" % args.out)
    else:
        sys.stdout.write(text)
    return 0 if ok else 1


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------

def default_ledger_path():
    return str(Path(__file__).resolve().parent / "ledger.jsonl")


def build_parser():
    parser = argparse.ArgumentParser(
        prog="sovereign_ledger.py",
        description="Your own offline, hash-chained file ledger. "
                    "Standard library only; never touches the network.",
    )
    parser.add_argument("--ledger", default=default_ledger_path(),
                        help="ledger file (default: ledger.jsonl beside the script)")
    parser.add_argument("--key", default=None,
                        help="optional signing key file (see keygen)")
    parser.add_argument("--version", action="version",
                        version="%s %s" % (TOOL_NAME, VERSION))
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("keygen", help="create a new signing key file").add_argument(
        "key_file", help="where to write the new key")
    sub.add_parser("init", help="create a new ledger")
    stamp = sub.add_parser("stamp", help="stamp a file into the ledger")
    stamp.add_argument("file")
    verify = sub.add_parser("verify", help="verify a file against the ledger")
    verify.add_argument("file")
    sub.add_parser("verify-chain", help="verify the whole ledger chain")
    sub.add_parser("list", help="list the ledger's blocks")
    prove = sub.add_parser("prove", help="export a human-readable proof record")
    prove.add_argument("file", nargs="?", help="file to prove (by its current bytes)")
    prove.add_argument("--index", type=int, default=None,
                       help="prove this block number instead")
    prove.add_argument("--out", default=None, help="write the record to this file")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        key = load_key(args.key) if args.key else None
        if args.command == "keygen":
            return cmd_keygen(args)
        if args.command == "init":
            return cmd_init(args, args.ledger, key)
        if args.command == "stamp":
            return cmd_stamp(args, args.ledger, key)
        if args.command == "verify":
            return cmd_verify(args, args.ledger, key)
        if args.command == "verify-chain":
            return cmd_verify_chain(args, args.ledger, key)
        if args.command == "list":
            return cmd_list(args, args.ledger, key)
        if args.command == "prove":
            if args.file is None and args.index is None:
                raise LedgerError("prove needs a file or --index N")
            return cmd_prove(args, args.ledger, key)
    except LedgerError as error:
        print("error: %s" % error, file=sys.stderr)
        return 2
    except OSError as error:
        print("error: %s" % error, file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    sys.exit(main())
