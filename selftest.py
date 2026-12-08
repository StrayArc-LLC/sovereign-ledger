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

Run it with:  python3 selftest.py
Exit code 0 means every check passed.
"""

import json
import subprocess
import sys
import tempfile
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
        import hashlib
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

    print()
    if FAILURES:
        print("SELFTEST FAILED: %d check(s): %s" % (len(FAILURES), ", ".join(FAILURES)))
        return 1
    print("SELFTEST PASSED: every check green.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
