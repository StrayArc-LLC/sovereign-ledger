# Sovereign Ledger

**Your own offline ledger. Your machine, your files, your chain.**

Sovereign Ledger is a single Python file that lets you keep a private,
tamper-evident record of your files' fingerprints — a ledger that lives
on your own computer, works completely offline, and answers to nobody.
No server. No account. No per-file fee. Nothing you stamp ever leaves
your machine.

Commercial services will charge you over a hundred dollars to stamp one
file on somebody else's chain. This is the same core operation — a
SHA-256 fingerprint, written into a hash-chained ledger — as free
software you can read in one sitting and run on anything.

## Requirements

- Python 3.8 or newer. That is the whole list.
- No packages to install (standard library only), no network, ever.

## Quick start

```sh
# 1. Create your ledger (creates ledger.jsonl beside the script)
python3 sovereign_ledger.py init

# 2. Stamp a file — its fingerprint goes into your ledger as a new block
python3 sovereign_ledger.py stamp contract.pdf

# 3. Later, prove the file is unchanged since the day you stamped it
python3 sovereign_ledger.py verify contract.pdf
#    OK   contract.pdf matches block #1 ...

# 4. Check that nobody has rewritten your ledger's history
python3 sovereign_ledger.py verify-chain

# 5. See everything you have stamped
python3 sovereign_ledger.py list

# 6. Print a human-readable proof record for one stamp
python3 sovereign_ledger.py prove contract.pdf --out proof.txt
```

Keep the ledger somewhere else with `--ledger` (put it before the command):

```sh
python3 sovereign_ledger.py --ledger ~/my-ledger.jsonl stamp photo.jpg
```

Run the built-in proof that it all works, including the tamper tests:

```sh
python3 selftest.py
```

## How it works

The ledger is a plain text file (`ledger.jsonl`), one JSON record per
line, in order. Each record is a **block**:

| field        | meaning                                                        |
|--------------|----------------------------------------------------------------|
| `index`      | the block's position: 0, 1, 2, ...                             |
| `timestamp`  | when the block was written (UTC, your machine's clock)         |
| `filename`   | the file as you named it                                       |
| `file_sha256`| the file's SHA-256 fingerprint, computed on your machine       |
| `prev_hash`  | the hash of the block before this one                          |
| `block_hash` | this block's own hash, computed over all the fields above      |
| `signature`  | optional — present only if you use a signing key (below)       |

Block 0 is the genesis block, written by `init`.

That chain of hashes is what the word "blockchain" means here, stated
honestly: **a hash-chained, append-only log.** Each block's hash covers
its own contents *and* points at the previous block's hash, so editing
any earlier entry — a fingerprint, a name, a date — makes that entry's
hash stop matching, and every verification after it fails. You do not
have to trust this README about that; `selftest.py` edits an early entry
and shows the chain breaking.

There is no network, no consensus, no mining, and no one else's
computer. It is not that kind of blockchain. It is a ledger you keep
yourself, sealed with arithmetic.

## Optional: sign your ledger with a key only you hold

```sh
python3 sovereign_ledger.py keygen ~/sovereign.key     # once
python3 sovereign_ledger.py --key ~/sovereign.key --ledger ~/signed.jsonl init
python3 sovereign_ledger.py --key ~/sovereign.key --ledger ~/signed.jsonl stamp file.pdf
python3 sovereign_ledger.py --key ~/sovereign.key --ledger ~/signed.jsonl verify-chain
```

With a key, every block also carries an HMAC-SHA256 signature. The chain
alone proves the ledger wasn't edited *arithmetically*; the signature
proves the entries were written by whoever holds your key. Lose the key
and a keyed ledger can no longer be fully verified — back it up like
anything else you cannot replace.

## What a stamp proves — and what it does not

Read this section before you rely on a stamp. It is the section the
paid services leave out.

**A verified stamp proves:**

- These exact bytes were presented to this ledger and recorded, with
  the timestamp written in the block.
- The ledger has not been altered since: any change to any earlier
  entry breaks the hash chain, and verification says so.

**A stamp does NOT prove:**

- **A date, to anyone but you.** The timestamp is your own machine's
  clock, kept by you. If you ever need to prove a date to a stranger or
  a court, you need an outside witness — a notary, a court filing, a
  public anchor. This tool deliberately does not rent one. What it gives
  you is a record *you* can trust and check, any time, for free, forever,
  without asking anyone's permission or anyone's server being up.
- **Authorship or ownership.** A fingerprint proves a file's bytes
  existed in your ledger. It says nothing about who created the file.
- **Truth.** A stamped lie is still a lie — just a well-preserved one.
  The ledger vouches for bytes, not for claims.

## The contrast, in one paragraph

The paid version of this idea uploads your fingerprint to a chain
someone else runs, charges you per file, and verifies your proof on a
website that works only as long as that company does. Sovereign Ledger
is the same arithmetic with the middleman removed: the ledger is a file
on your disk, the chain is hashes you can recompute yourself, the
software is one readable Python file, and the cost is zero — because the
operation was always cheap. What you give up is the outside witness
(see above). What you keep is everything else.

## Keeping your ledger safe

- **Back up the ledger file** (and your key file, if you use one) the
  way you back up the files it stamps. The ledger is the proof; lose it
  and the stamps are gone.
- The ledger is append-only by design and by verification: the tool
  never rewrites it, and if anything else does, verification fails.
- Your `ledger.jsonl` and `*.key` files are listed in `.gitignore` — if
  you put this tool in a git repository, your ledger and key stay out
  of it by default. They are yours; keep them that way.

## Files

- `sovereign_ledger.py` — the whole tool
- `selftest.py` — end-to-end tests, including the tamper tests
- `README.md` — this blueprint
- `LICENSE` — MIT

## License

MIT. Take it, run it, change it, give it away. That is the point.
