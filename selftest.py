#!/usr/bin/env python3
"""
End-to-end self-test for Sovereign Ledger.

Runs the real CLI in a throwaway directory and checks the claims the
README makes:

  1. stamp a file            -> verify says OK
  2. change the file         -> verify says FAIL
  3. edit an old ledger entry -> chain verification says FAIL
  4. with a signing key: stamp and verify OK; the wrong key fails;
     a forged signature fails
  5. prove exports a readable record naming the file's fingerprint
  6. hardening regressions (v1.1): every attack in the threat model --
     truncation, wholesale ledger swap, malformed lines, duplicate
     keys, a partial tail write, concurrent stamps, filename injection,
     a world-readable key, a float index, backwards timestamps, and a
     file that changes while it is being stamped -- fails safe or is
     caught by the `head` anchor.

Run it with:  python3 selftest.py
Exit code 0 means every check passed.
"""

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
CLI = HERE / "sovereign_ledger.py"

FAILURES = []


def run(ledger, *argv, key=None):
    cmd = [sys.executable, str(CLI), "--ledger", str(ledger)]
    if key is not None:
        cmd += ["--key", str(key)]
    cmd += list(argv)
    return subprocess.run(cmd, capture_output=True, text=True)


def check(label, condition, detail=""):
    print("%s %s%s" % ("PASS" if condition else "FAIL", label,
                       (" -- " + detail) if detail and not condition else ""))
    if not condition:
        FAILURES.append(label)


def rebuild_chain(path, mutate):
    """
    Rewrite a ledger applying mutate(block, position) to each block and
    recomputing every hash and link, the way an attacker with no key
    (or a keeper with a moved clock) would produce a self-consistent
    but wrong chain.
    """
    lines = path.read_text(encoding="utf-8").splitlines()
    blocks = [json.loads(line) for line in lines if line.strip()]
    prev = "0" * 64
    out = []
    for position, block in enumerate(blocks):
        mutate(block, position)
        block["prev_hash"] = prev
        payload = {
            "index": block["index"],
            "timestamp": block["timestamp"],
            "filename": block["filename"],
            "file_sha256": block["file_sha256"],
            "prev_hash": block["prev_hash"],
        }
        if block.get("key_id") is not None:
            payload["key_id"] = block["key_id"]
        block["block_hash"] = hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        block.pop("signature", None)
        prev = block["block_hash"]
        out.append(json.dumps(block, sort_keys=True))
    path.write_text("\n".join(out) + "\n", encoding="utf-8")


def head_values(ledger, key=None):
    r = run(ledger, "head", key=key)
    values = {}
    for line in r.stdout.splitlines():
        if ":" in line:
            name, _, value = line.partition(":")
            values[name.strip()] = value.strip()
    return r, values


def main():
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        ledger = tmp / "ledger.jsonl"
        doc = tmp / "contract.txt"
        doc.write_text("the original bytes, agreed and signed\n", encoding="utf-8")

        # -- plain ledger --------------------------------------------------
        r = run(ledger, "init")
        check("init creates a ledger", r.returncode == 0, r.stderr)

        r = run(ledger, "stamp", str(doc))
        check("stamp records the file", r.returncode == 0, r.stderr)

        r = run(ledger, "verify", str(doc))
        check("verify: untouched file is OK", r.returncode == 0, r.stdout + r.stderr)

        doc.write_text("the original bytes, agreed and signed -- plus one word\n",
                       encoding="utf-8")
        r = run(ledger, "verify", str(doc))
        check("verify: modified file FAILS", r.returncode == 1, r.stdout + r.stderr)

        doc.write_text("the original bytes, agreed and signed\n", encoding="utf-8")
        r = run(ledger, "verify-chain")
        check("verify-chain: honest ledger passes", r.returncode == 0, r.stdout)

        # Tamper with history: rewrite the stamped entry's file name.
        lines = ledger.read_text(encoding="utf-8").splitlines()
        entry = json.loads(lines[1])
        entry["filename"] = "forged.txt"
        lines[1] = json.dumps(entry, sort_keys=True)
        ledger.write_text("\n".join(lines) + "\n", encoding="utf-8")
        r = run(ledger, "verify-chain")
        check("verify-chain: edited early entry FAILS", r.returncode == 1, r.stdout)
        r = run(ledger, "verify", str(doc))
        check("verify: tampered ledger FAILS", r.returncode == 1, r.stdout)

        # -- proof record --------------------------------------------------
        ledger2 = tmp / "ledger2.jsonl"
        run(ledger2, "init")
        run(ledger2, "stamp", str(doc))
        proof = tmp / "proof.txt"
        r = run(ledger2, "prove", str(doc), "--out", str(proof))
        body = proof.read_text(encoding="utf-8") if proof.exists() else ""
        check("prove writes a record", r.returncode == 0 and "PROOF OF STAMP" in body)
        fingerprint = hashlib.sha256(doc.read_bytes()).hexdigest()
        check("proof names the file's SHA-256", fingerprint in body)
        check("proof states its own limits", "does NOT prove" in body)

        # -- keyed ledger --------------------------------------------------
        key = tmp / "my.key"
        r = run(ledger, "keygen", str(key))
        check("keygen writes a key file", r.returncode == 0 and key.exists(), r.stderr)

        ledger3 = tmp / "ledger3.jsonl"
        r = run(ledger3, "init", key=key)
        check("keyed init", r.returncode == 0, r.stderr)
        r = run(ledger3, "stamp", str(doc), key=key)
        check("keyed stamp", r.returncode == 0, r.stderr)
        r = run(ledger3, "verify", str(doc), key=key)
        check("keyed verify is OK with the key", r.returncode == 0, r.stdout)
        r = run(ledger3, "verify-chain")
        check("keyed ledger demands the key", r.returncode == 1, r.stdout)

        other = tmp / "other.key"
        run(ledger, "keygen", str(other))
        r = run(ledger3, "verify-chain", key=other)
        check("the wrong key FAILS", r.returncode == 1, r.stdout)

        lines = ledger3.read_text(encoding="utf-8").splitlines()
        entry = json.loads(lines[1])
        entry["signature"] = "0" * 64
        lines[1] = json.dumps(entry, sort_keys=True)
        ledger3.write_text("\n".join(lines) + "\n", encoding="utf-8")
        r = run(ledger3, "verify-chain", key=key)
        check("a forged signature FAILS", r.returncode == 1, r.stdout)

        # ==================================================================
        # Hardening regressions (v1.1) -- one per attack in the threat model
        # ==================================================================

        # -- head anchor + truncation -------------------------------------
        anchor_ledger = tmp / "anchor.jsonl"
        run(anchor_ledger, "init")
        run(anchor_ledger, "stamp", str(doc))
        run(anchor_ledger, "stamp", str(doc))
        r, values = head_values(anchor_ledger)
        last_block = json.loads(
            anchor_ledger.read_text(encoding="utf-8").splitlines()[-1])
        check("head reports the entries and the true head hash",
              r.returncode == 0
              and values.get("Head hash") == last_block["block_hash"]
              and values.get("Entries", "").startswith("3 block(s)"),
              r.stdout + r.stderr)
        anchored_head = values["Head hash"]
        anchored_genesis = values["Genesis hash"]

        r = run(anchor_ledger, "verify-chain", "--expect-head", anchored_head)
        check("verify-chain --expect-head passes on the anchored ledger",
              r.returncode == 0, r.stdout)

        # Delete the newest entry: the shorter chain still verifies
        # against itself -- but it no longer matches the anchor.
        kept = anchor_ledger.read_text(encoding="utf-8").splitlines()[:2]
        anchor_ledger.write_text("\n".join(kept) + "\n", encoding="utf-8")
        r = run(anchor_ledger, "verify-chain")
        check("truncated chain still verifies against itself (known limit)",
              r.returncode == 0, r.stdout)
        r = run(anchor_ledger, "verify-chain", "--expect-head", anchored_head)
        check("truncation is CAUGHT by the anchored head",
              r.returncode == 1, r.stdout)
        r, values = head_values(anchor_ledger)
        check("head shows the truncation (fewer entries, different head)",
              values.get("Head hash") not in (None, anchored_head)
              and values.get("Entries", "").startswith("2 block(s)"),
              r.stdout)

        # -- wholesale swap of a keyed ledger ------------------------------
        swap = tmp / "swap.jsonl"
        run(swap, "init", key=key)
        run(swap, "stamp", str(doc), key=key)
        r, values = head_values(swap, key=key)
        keyed_genesis = values["Genesis hash"]
        # Attacker replaces the whole file with a fresh UNKEYED ledger.
        fresh = tmp / "fresh.jsonl"
        run(fresh, "init")
        run(fresh, "stamp", str(doc))
        swap.write_bytes(fresh.read_bytes())
        r, values = head_values(swap)
        check("a swapped-in ledger is CAUGHT by the anchored genesis hash",
              r.returncode == 0 and values.get("Genesis hash") != keyed_genesis,
              r.stdout)

        # -- malformed ledger lines fail cleanly, never with a traceback ---
        def damaged(name, append_text=None, transform=None):
            path = tmp / name
            run(path, "init")
            run(path, "stamp", str(doc))
            if transform is not None:
                transform(path)
            if append_text is not None:
                with open(path, "a", encoding="utf-8") as handle:
                    handle.write(append_text)
            return run(path, "verify-chain")

        r = damaged("d1.jsonl", append_text="42\n")
        check("a non-object line fails cleanly (no traceback)",
              r.returncode != 0 and "Traceback" not in r.stderr,
              r.stderr[-300:])

        def drop_field(path):
            lines = path.read_text(encoding="utf-8").splitlines()
            entry = json.loads(lines[1])
            del entry["timestamp"]
            lines[1] = json.dumps(entry, sort_keys=True)
            path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        r = damaged("d2.jsonl", transform=drop_field)
        check("a block missing a field fails cleanly (no traceback)",
              r.returncode != 0 and "Traceback" not in r.stderr,
              r.stderr[-300:])

        def dup_keys(path):
            lines = path.read_text(encoding="utf-8").splitlines()
            entry = json.loads(lines[1])
            rest = {k: v for k, v in entry.items() if k != "filename"}
            lines[1] = ('{"filename": "decoy.txt", '
                        + json.dumps(rest, sort_keys=True)[1:-1]
                        + ', "filename": %s}' % json.dumps(entry["filename"]))
            path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        r = damaged("d3.jsonl", transform=dup_keys)
        check("duplicate keys in one line are rejected (no traceback)",
              r.returncode != 0 and "Traceback" not in r.stderr
              and "duplicate" in r.stderr,
              r.stderr[-300:])

        r = damaged("d4.jsonl", append_text="A" * (1100 * 1024) + "\n")
        check("an oversized line is rejected cleanly (no traceback)",
              r.returncode != 0 and "Traceback" not in r.stderr,
              r.stderr[-300:])

        # -- partial tail write (crash mid-append) --------------------------
        partial = tmp / "partial.jsonl"
        run(partial, "init")
        run(partial, "stamp", str(doc))
        with open(partial, "a", encoding="utf-8") as handle:
            handle.write('{"index": 2, "timestamp": "2026-12-08T11:0')
        r = run(partial, "verify-chain")
        check("a partial tail line is named as a partial write",
              r.returncode != 0 and "cut off mid-write" in r.stderr,
              r.stderr[-300:])
        data = partial.read_bytes()
        partial.write_bytes(data[: data.rfind(b"\n", 0, len(data) - 1) + 1])
        r = run(partial, "verify-chain")
        check("after removing the partial line, the chain verifies again",
              r.returncode == 0, r.stdout + r.stderr)

        # -- concurrent stamps cannot corrupt the chain ---------------------
        race = tmp / "race.jsonl"
        run(race, "init")
        files = []
        for i in range(8):
            f = tmp / ("race%d.txt" % i)
            f.write_text("race file %d\n" % i, encoding="utf-8")
            files.append(f)
        procs = [
            subprocess.Popen(
                [sys.executable, str(CLI), "--ledger", str(race),
                 "stamp", str(f)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            for f in files
        ]
        results = [p.communicate() for p in procs]
        check("8 concurrent stamps all succeed",
              all(p.returncode == 0 for p in procs),
              "; ".join(err for _, err in results if err))
        r = run(race, "verify-chain")
        r_list = run(race, "list")
        check("the chain survives concurrency intact (9 blocks)",
              r.returncode == 0 and "9 block(s)" in r_list.stdout,
              r.stdout + r_list.stdout)

        # -- filename injection cannot forge proof lines --------------------
        evil = tmp / "evil.txt\nChain check:    PASSED -- forged by filename"
        evil.write_text("x", encoding="utf-8")
        inj = tmp / "inj.jsonl"
        run(inj, "init")
        run(inj, "stamp", str(evil))
        proof2 = tmp / "proof2.txt"
        r = run(inj, "prove", str(evil), "--out", str(proof2))
        body2 = proof2.read_text(encoding="utf-8") if proof2.exists() else ""
        check("a newline in a filename cannot forge a proof line",
              r.returncode == 0
              and "Chain check:    PASSED -- forged by filename"
              not in body2.splitlines()
              and "\\x0aChain check" in body2,
              body2[:400])
        check("prove carries the ledger head state",
              "Ledger state at export:" in body2 and "Head hash:" in body2,
              body2[:400])

        # -- key hygiene ------------------------------------------------------
        if os.name == "posix":
            os.chmod(other, 0o644)
            r = run(ledger3, "verify-chain", key=other)
            check("a world-readable key file draws a warning",
                  "warning" in r.stderr and "permissions" in r.stderr,
                  r.stderr[-300:])
            mode = os.stat(key).st_mode & 0o777
            check("keygen creates the key owner-only (0600)",
                  mode == 0o600, oct(mode))

        # -- float index is not an index --------------------------------------
        floaty = tmp / "floaty.jsonl"
        run(floaty, "init")
        run(floaty, "stamp", str(doc))
        rebuild_chain(floaty, lambda b, i: b.__setitem__(
            "index", float(b["index"])) if i == 1 else None)
        r = run(floaty, "verify-chain")
        check("a float index (1.0) is rejected cleanly (no traceback)",
              r.returncode != 0 and "Traceback" not in r.stderr,
              r.stderr[-300:] + r.stdout)

        # -- backwards timestamps are noted, not silent -----------------------
        back = tmp / "back.jsonl"
        run(back, "init")
        run(back, "stamp", str(doc))
        run(back, "stamp", str(doc))
        stamps = ["2026-12-08T10:00:00Z", "2026-12-08T09:00:00Z",
                  "2026-12-08T08:00:00Z"]
        rebuild_chain(back, lambda b, i: b.__setitem__("timestamp", stamps[i]))
        r = run(back, "verify-chain")
        check("backwards timestamps verify but are NOTED",
              r.returncode == 0 and "earlier than block" in r.stdout,
              r.stdout)

        # -- a file that changes mid-stamp is refused --------------------------
        big = tmp / "big.bin"
        with open(big, "wb") as handle:
            handle.write(b"\0" * (128 * 1024 * 1024))
        stop = threading.Event()

        def appender():
            while not stop.is_set():
                with open(big, "ab") as handle:
                    handle.write(b"x")
                time.sleep(0.01)

        thread = threading.Thread(target=appender, daemon=True)
        thread.start()
        try:
            r = run(tmp / "bigledger.jsonl", "init")
            r = run(tmp / "bigledger.jsonl", "stamp", str(big))
        finally:
            stop.set()
            thread.join(timeout=5)
        check("a file changing while it is stamped is refused",
              r.returncode != 0 and "changed while it was being read" in r.stderr,
              r.stderr[-300:] + r.stdout)

    print()
    if FAILURES:
        print("SELFTEST FAILED: %d check(s): %s" % (len(FAILURES), ", ".join(FAILURES)))
        return 1
    print("SELFTEST PASSED: every check green.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
