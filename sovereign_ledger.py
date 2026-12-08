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
and recorded at the timestamp written in the block, and no entry has been
edited, reordered, or removed from the middle since (any such change
breaks the chain). The timestamp
is your own machine's clock, kept by you. This tool does NOT prove to a
stranger that a file existed on a date -- that takes an outside witness,
and this tool deliberately does not rent one. A hash also proves nothing
about who created a file or whether its contents are true. See README.md.

Two limits to know about (README.md explains both):
  * The chain proves the ledger is consistent with itself. It cannot, by
    itself, prove this file is YOUR ledger, or that entries were not
    deleted from the end. Anchor the output of the `head` command
    somewhere the ledger file cannot reach -- that is what detects a
    swapped or truncated ledger.
  * A proof record is plain text. Anyone can type one. Trust it exactly
    as far as you trust whoever handed it to you; the check that matters
    is re-running `verify` yourself against the ledger.

Usage
-----
    python3 sovereign_ledger.py init
    python3 sovereign_ledger.py stamp path/to/file
    python3 sovereign_ledger.py verify path/to/file
    python3 sovereign_ledger.py verify-chain [--expect-head HASH]
    python3 sovereign_ledger.py list
    python3 sovereign_ledger.py head
    python3 sovereign_ledger.py prove path/to/file [--out proof.txt]

Options (put them before the command):
    --ledger PATH   ledger file (default: ledger.jsonl beside this script)
    --key PATH      optional signing key file (see: keygen)
"""

import argparse
import contextlib
import hashlib
import hmac
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

try:
    import fcntl
except ImportError:  # Windows
    fcntl = None
try:
    import msvcrt
except ImportError:  # not Windows
    msvcrt = None

TOOL_NAME = "Sovereign Ledger"
VERSION = "1.1.0"
GENESIS_PREV_HASH = "0" * 64
GENESIS_FILENAME = "(genesis)"
KEY_ID_MESSAGE = b"sovereign-ledger/key-id/v1"

# A block line is a few hundred bytes plus the filename. One megabyte is
# generous headroom; a longer line is damage or an attack, not a block.
MAX_LINE_CHARS = 1024 * 1024

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_TIMESTAMP_SHAPE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_BLOCK_FIELDS = {
    "index", "timestamp", "filename", "file_sha256",
    "prev_hash", "block_hash", "key_id", "signature",
}
_REQUIRED_FIELDS = {
    "index", "timestamp", "filename", "file_sha256", "prev_hash", "block_hash",
}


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
    """
    SHA-256 of a file's bytes, read in chunks so big files are fine.
    The file's size and modification time are checked before and after
    the read: if the file changed while it was being hashed, the digest
    would describe bytes that never existed as one version of the file,
    so that is an error, not a fingerprint.
    """
    before = os.stat(path)
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    after = os.stat(path)
    if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
        raise LedgerError(
            "%s changed while it was being read -- a fingerprint taken "
            "mid-write would not describe any single version of the file. "
            "Try again when nothing is writing to it." % path
        )
    return digest.hexdigest()


def display_name(name):
    """
    A filename safe to print inside a record: control characters (a
    newline in a filename could otherwise forge lines in a proof record)
    are shown as escapes instead of being printed raw.
    """
    out = []
    for ch in str(name):
        if ch.isprintable():
            out.append(ch)
        elif ord(ch) < 256:
            out.append("\\x%02x" % ord(ch))
        else:
            out.append("\\u%04x" % ord(ch))
    return "".join(out)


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
    if os.name == "posix":
        try:
            mode = os.stat(key_path).st_mode & 0o777
        except OSError:
            mode = 0
        if mode & 0o077:
            print(
                "warning: key file %s can be read by other users "
                "(permissions %03o). Anyone who can read it can sign as "
                "you. Consider: chmod 600 %s" % (key_path, mode, key_path),
                file=sys.stderr,
            )
    return key


def key_id_for(key):
    return hmac.new(key, KEY_ID_MESSAGE, hashlib.sha256).hexdigest()


def sign_block(key, block_hash):
    return hmac.new(key, block_hash.encode("ascii"), hashlib.sha256).hexdigest()


# --------------------------------------------------------------------------
# Ledger locking (so two stamps at once cannot interleave and corrupt it)
# --------------------------------------------------------------------------

@contextlib.contextmanager
def ledger_lock(ledger_path):
    """
    Hold an exclusive lock on <ledger>.lock for the duration of a
    read-check-append cycle. Uses fcntl where it exists, msvcrt on
    Windows, and proceeds unlocked on the rare platform with neither.
    """
    lock_path = str(ledger_path) + ".lock"
    try:
        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o644)
    except FileNotFoundError:
        raise LedgerError(
            "cannot create a lock file beside the ledger at %s -- "
            "the directory does not exist" % ledger_path
        )
    try:
        if fcntl is not None:
            fcntl.flock(fd, fcntl.LOCK_EX)
        elif msvcrt is not None:
            if os.fstat(fd).st_size == 0:
                os.write(fd, b"\0")
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
        yield
    finally:
        try:
            if fcntl is not None:
                fcntl.flock(fd, fcntl.LOCK_UN)
            elif msvcrt is not None:
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        except OSError:
            pass
        os.close(fd)


# --------------------------------------------------------------------------
# Ledger reading, validation, and chain verification
# --------------------------------------------------------------------------

def _object_without_duplicates(pairs):
    obj = {}
    for name, value in pairs:
        if name in obj:
            raise ValueError("duplicate key %r in one ledger line" % name)
        obj[name] = value
    return obj


def _validate_block(block, lineno):
    """
    A block is a JSON object with exactly the known fields, of the right
    types and shapes. Anything else is damage or tampering, reported as
    a plain error -- never a crash, never a guess.
    """
    where = "ledger line %d" % lineno
    if not isinstance(block, dict):
        raise LedgerError("%s is not a block (expected a JSON object)" % where)
    unknown = set(block) - _BLOCK_FIELDS
    if unknown:
        raise LedgerError(
            "%s has field(s) this tool does not write: %s"
            % (where, ", ".join(sorted(unknown)))
        )
    missing = _REQUIRED_FIELDS - set(block)
    if missing:
        raise LedgerError(
            "%s is missing field(s): %s" % (where, ", ".join(sorted(missing)))
        )
    if type(block["index"]) is not int or block["index"] < 0:
        raise LedgerError("%s has an index that is not a whole number" % where)
    if not isinstance(block["timestamp"], str) or not _TIMESTAMP_SHAPE.match(
        block["timestamp"]
    ):
        raise LedgerError("%s has a timestamp in an unexpected shape" % where)
    if not isinstance(block["filename"], str):
        raise LedgerError("%s has a filename that is not text" % where)
    fingerprint = block["file_sha256"]
    if fingerprint is None:
        if block["index"] != 0:
            raise LedgerError(
                "%s is not the genesis block but has no file fingerprint" % where
            )
    elif not isinstance(fingerprint, str) or not _HEX64.match(fingerprint):
        raise LedgerError("%s has a file fingerprint that is not a SHA-256" % where)
    for field in ("prev_hash", "block_hash"):
        if not isinstance(block[field], str) or not _HEX64.match(block[field]):
            raise LedgerError("%s has a %s that is not a SHA-256" % (where, field))
    for field in ("key_id", "signature"):
        value = block.get(field)
        if value is not None and (
            not isinstance(value, str) or not _HEX64.match(value)
        ):
            raise LedgerError("%s has a %s that is not a SHA-256" % (where, field))


def _file_ends_with_newline(path):
    with open(path, "rb") as handle:
        handle.seek(0, os.SEEK_END)
        if handle.tell() == 0:
            return True
        handle.seek(-1, os.SEEK_END)
        return handle.read(1) == b"\n"


def read_ledger(ledger_path):
    if not Path(ledger_path).exists():
        raise LedgerError(
            "no ledger at %s -- create one first with: init" % ledger_path
        )
    raw_lines = []
    try:
        with open(ledger_path, "r", encoding="utf-8") as handle:
            for lineno, line in enumerate(handle, 1):
                if len(line) > MAX_LINE_CHARS:
                    raise LedgerError(
                        "ledger line %d is over %d characters -- no real "
                        "block is that long; the file is damaged"
                        % (lineno, MAX_LINE_CHARS)
                    )
                raw_lines.append((lineno, line))
    except UnicodeDecodeError:
        raise LedgerError(
            "ledger at %s is not valid UTF-8 text -- the file is damaged "
            "or is not a ledger" % ledger_path
        )
    entries = [(n, line.strip()) for n, line in raw_lines if line.strip()]
    if not entries:
        raise LedgerError("ledger at %s is empty" % ledger_path)
    ends_with_newline = _file_ends_with_newline(ledger_path)
    blocks = []
    for position, (lineno, line) in enumerate(entries):
        try:
            block = json.loads(line, object_pairs_hook=_object_without_duplicates)
        except ValueError as error:
            if position == len(entries) - 1 and not ends_with_newline:
                raise LedgerError(
                    "the ledger's last line (line %d) is cut off mid-write "
                    "-- a crash or power loss during an append can do this. "
                    "Everything before it is untouched. To recover: delete "
                    "that partial last line (keep a copy of the file first), "
                    "then run verify-chain." % lineno
                )
            raise LedgerError(
                "ledger line %d is not valid JSON (%s) -- the file is "
                "damaged or was edited by hand" % (lineno, error)
            )
        _validate_block(block, lineno)
        blocks.append(block)
    return blocks


def check_chain(blocks, key=None):
    """
    Verify every link. Returns (ok, message).
    Checks: block order, each block's hash over its own fields, each
    block's pointer to the previous block's hash, and -- for a keyed
    ledger -- every block's signature under the key. Also notes (without
    failing) any block whose timestamp is earlier than the block before
    it: the chain seals whatever the keeper's clock said, and a clock
    that ran backwards is worth knowing about.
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
    prev_timestamp = None
    clock_note = ""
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
        if prev_timestamp is not None and block["timestamp"] < prev_timestamp:
            clock_note = (
                "; note: block %d's timestamp is earlier than block %d's -- "
                "the keeper's clock moved backwards between those stamps"
                % (position, position - 1)
            )
        prev_timestamp = block["timestamp"]
        prev_hash = block["block_hash"]
    return True, (
        "chain verified: %d block(s), every link intact" % len(blocks)
    ) + clock_note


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
    # Created with owner-only permissions in the same step that creates
    # the file (O_EXCL also closes the check-then-write race): the key
    # is never briefly world-readable, and never overwrites anything.
    try:
        fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        raise LedgerError("refusing to overwrite existing key file %s" % key_path)
    with os.fdopen(fd, "w", encoding="ascii") as handle:
        handle.write(key.hex() + "\n")
    print("Wrote a new signing key to %s" % key_path)
    print("Keep it private and back it up. A stamped ledger signed with this")
    print("key can only be fully verified with this exact key file.")
    return 0


def cmd_init(args, ledger_path, key):
    parent = Path(ledger_path).parent
    if str(parent):
        parent.mkdir(parents=True, exist_ok=True)
    with ledger_lock(ledger_path):
        if Path(ledger_path).exists():
            raise LedgerError(
                "a ledger already exists at %s -- refusing to overwrite it"
                % ledger_path
            )
        key_id = key_id_for(key) if key is not None else None
        genesis = make_block(
            0, GENESIS_FILENAME, None, GENESIS_PREV_HASH, key=key, key_id=key_id
        )
        append_block(ledger_path, genesis)
        try:
            os.chmod(ledger_path, 0o600)
        except OSError:
            pass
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
    with ledger_lock(ledger_path):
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
    print("Stamped %s" % display_name(target))
    print("  SHA-256:  %s" % fingerprint)
    print("  Block:    #%d at %s (UTC)" % (block["index"], block["timestamp"]))
    print("  Block ID: %s" % block["block_hash"])
    return 0


def cmd_verify_chain(args, ledger_path, key):
    blocks = read_ledger(ledger_path)
    ok, message = check_chain(blocks, key)
    if ok and args.expect_head is not None:
        head_hash = blocks[-1]["block_hash"]
        if head_hash != args.expect_head:
            print(
                "FAIL the chain is internally intact, but its head is %s, "
                "not the anchored head %s -- entries have been added or "
                "removed since the anchor was taken"
                % (head_hash, args.expect_head)
            )
            return 1
    print(("OK   " if ok else "FAIL ") + message)
    return 0 if ok else 1


def _hash_for_verify(target):
    """hash_file, translating a mid-read change into a verify verdict."""
    try:
        return hash_file(target), None
    except LedgerError as error:
        return None, str(error)


def cmd_verify(args, ledger_path, key):
    target = Path(args.file)
    if not target.is_file():
        raise LedgerError("no such file: %s" % target)
    blocks = read_ledger(ledger_path)
    ok, message = check_chain(blocks, key)
    if not ok:
        print("FAIL the ledger itself does not verify: %s" % message)
        return 1
    current, error = _hash_for_verify(target)
    if error is not None:
        print("FAIL %s" % error)
        return 1
    matches = [b for b in blocks if b.get("file_sha256") == current]
    if matches:
        first = matches[0]
        print("OK   %s matches block #%d" % (display_name(target), first["index"]))
        print("     SHA-256:  %s" % current)
        print("     Stamped:  %s (UTC), as %s"
              % (first["timestamp"], display_name(first["filename"])))
        print("     Ledger:   %s" % message)
        if len(matches) > 1:
            print("     (this file was stamped %d times)" % len(matches))
        return 0
    exact = [b for b in blocks if b.get("filename") == str(target)]
    same_name = exact or [
        b for b in blocks
        if Path(str(b.get("filename", ""))).name == target.name
    ]
    if same_name:
        print("FAIL %s was stamped as block #%d, but its fingerprint has changed."
              % (display_name(target), same_name[0]["index"]))
        print("     Stamped SHA-256: %s" % same_name[0]["file_sha256"])
        print("     Current SHA-256: %s" % current)
        print("     The file was altered after it was stamped.")
        return 1
    print("FAIL no entry in this ledger matches %s" % display_name(target))
    print("     Current SHA-256: %s" % current)
    return 1


def cmd_list(args, ledger_path, key):
    blocks = read_ledger(ledger_path)
    for block in blocks:
        fingerprint = block.get("file_sha256")
        shown = (fingerprint[:16] + "...") if fingerprint else "--"
        print("#%-4d %s  %-40s %s" % (
            block["index"], block["timestamp"],
            display_name(block["filename"]), shown))
    print("%d block(s) in %s" % (len(blocks), ledger_path))
    return 0


def cmd_head(args, ledger_path, key):
    """
    Print the ledger's identity and current head: the values a keeper
    anchors somewhere else (another machine, paper, an email to
    themselves) so that a swapped or truncated ledger -- which still
    verifies against itself -- is caught the moment `head` no longer
    matches the anchor.
    """
    blocks = read_ledger(ledger_path)
    ok, message = check_chain(blocks, key)
    genesis = blocks[0]
    head_block = blocks[-1]
    print("Entries:        %d block(s), #0..#%d" % (len(blocks), head_block["index"]))
    print("Genesis hash:   %s" % genesis["block_hash"])
    print("Key id:         %s" % (genesis.get("key_id") or "(no signing key)"))
    print("Head block:     #%d" % head_block["index"])
    print("Head hash:      %s" % head_block["block_hash"])
    print("Head timestamp: %s (UTC, keeper's clock)" % head_block["timestamp"])
    print("Chain check:    %s" % ("PASSED -- %s" % message if ok
                                  else "FAILED -- %s" % message))
    return 0 if ok else 1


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
        current, error = _hash_for_verify(target)
        if error is not None:
            print("FAIL %s" % error)
            return 1
        matches = [b for b in blocks if b.get("file_sha256") == current]
        if not matches:
            print("FAIL no entry in this ledger matches %s" % display_name(target))
            return 1
        block = matches[0]
    genesis = blocks[0]
    head_block = blocks[-1]
    fingerprint = block["file_sha256"]
    lines = [
        "=" * 70,
        "%s -- PROOF OF STAMP" % TOOL_NAME.upper(),
        "=" * 70,
        "File name:      %s" % display_name(block["filename"]),
        "File SHA-256:   %s" % (fingerprint if fingerprint else "(none -- genesis block)"),
        "Stamped (UTC):  %s" % block["timestamp"],
        "Ledger block:   #%d" % block["index"],
        "Block hash:     %s" % block["block_hash"],
        "Previous block: %s" % block["prev_hash"],
    ]
    if block.get("signature"):
        lines.append("Signature:      %s (HMAC-SHA256, keeper's key)" % block["signature"])
    lines += [
        "Ledger file:    %s" % ledger_path,
        "Ledger state at export:",
        "  Entries:      %d block(s)" % len(blocks),
        "  Genesis hash: %s" % genesis["block_hash"],
        "  Head block:   #%d" % head_block["index"],
        "  Head hash:    %s" % head_block["block_hash"],
        "Chain check:    %s" % ("PASSED -- %s" % chain_message if ok
                                else "FAILED -- %s" % chain_message),
        "",
        "What this proves: the file whose fingerprint is printed above was",
        "presented to this ledger and recorded at the time shown, and no",
        "entry in the ledger has been edited, reordered, or removed from",
        "the middle since (any such change breaks the chain and fails the",
        "check above). The ledger state",
        "printed above pins this record to one exact state of that ledger:",
        "if entries are later added or removed, the head values will no",
        "longer match a fresh export.",
        "",
        "What this does NOT prove: the timestamp is the ledger keeper's own",
        "machine clock. This record alone does not prove a date to a",
        "stranger -- that would take an outside witness, which this tool",
        "deliberately does not use. A fingerprint also proves nothing",
        "about who created the file or whether its contents are true.",
        "",
        "And a limit of the record itself: this is plain text. Anyone can",
        "type a page that looks like this. Trust it exactly as far as you",
        "trust whoever handed it to you -- the check that matters is",
        "re-running `verify` yourself against the keeper's ledger.",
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
    verify_chain = sub.add_parser("verify-chain", help="verify the whole ledger chain")
    verify_chain.add_argument(
        "--expect-head", default=None,
        help="also fail unless the ledger's head block hash equals this "
             "anchored value (see: head)")
    sub.add_parser("list", help="list the ledger's blocks")
    sub.add_parser("head", help="print the ledger's identity and current head, "
                                "for anchoring outside the ledger")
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
        if args.command == "head":
            return cmd_head(args, args.ledger, key)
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
