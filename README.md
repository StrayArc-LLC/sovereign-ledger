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

# 7. See the ledger's identity and current head (for anchoring, below)
python3 sovereign_ledger.py head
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

Stamps take a lock on the ledger while they work, so running two
stamps at once — or scripting a folder full of them — cannot interleave
appends and corrupt the chain. (A small `ledger.jsonl.lock` file sits
beside the ledger; it is just the lock, and it is harmless.)

## The two attacks a chain cannot stop by itself — and the anchor

Be precise about what the chain does. It proves the ledger is
*consistent with itself*: no entry was edited, reordered, or removed
from the middle. Two attacks survive that, and you should know both:

1. **Truncation.** Deleting entries from the *end* leaves a shorter
   chain that still verifies perfectly.
2. **Wholesale swap.** Replacing the whole file with a different,
   freshly made ledger also verifies perfectly — including a swap of a
   *keyed* ledger for an unkeyed one, because "this ledger uses a key"
   is itself recorded inside the replaceable file.

The defence is an **anchor**: a few values copied somewhere the ledger
file cannot reach. Run:

```sh
python3 sovereign_ledger.py head
```

and write down (or email to yourself, or keep on another machine) the
three values it prints: the **genesis hash**, the **entry count**, and
the **head hash**. Later, compare: `head` prints the same three values
for the ledger as it stands now, and

```sh
python3 sovereign_ledger.py verify-chain --expect-head <head hash>
```

fails unless the ledger's head is exactly the anchored one. A
truncated or swapped ledger is caught the moment its head or genesis
no longer matches your anchor. Proof records also print the ledger's
genesis and head at export time, so a proof pins the exact state of
the ledger it was exported from.

An anchor only helps if it lives somewhere else — a note inside the
same folder as the ledger is not an anchor. Take a new anchor whenever
the head changes and you care about the state at that moment; stamps
you make afterwards move the head, legitimately, and that is what the
new anchor records.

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

Know the key's limit, too: it stops someone *without* the key from
editing entries inside your ledger. It does not stop someone from
replacing the whole file with a different ledger — that is what the
anchor above is for. Key files are created readable only by you, and
the tool warns you if it is handed a key file other users can read.

## What a stamp proves — and what it does not

Read this section before you rely on a stamp. It is the section the
paid services leave out.

**A verified stamp proves:**

- These exact bytes were presented to this ledger and recorded, with
  the timestamp written in the block.
- No entry in the ledger was edited, reordered, or removed from the
  middle: any such change breaks the hash chain, and verification says
  so. (Entries removed from the *end*, or the whole file swapped, are
  the two exceptions — the anchor described above is what catches
  those, and it only works if you took one.)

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
- **Anchor the head** (see above) somewhere the ledger file cannot
  reach. The backup proves you *have* a ledger; the anchor proves it
  is *the* ledger, complete.
- The ledger is append-only by design and by verification: the tool
  never rewrites it, and if anything else does, verification fails.
  The tool sets the ledger file to owner-only permissions when it
  creates it, where the operating system allows.
- **If a crash or power loss cuts an append short**, the tool will
  tell you the last line is a partial write and refuse to proceed.
  Nothing before that line is harmed: keep a copy of the file, delete
  the partial last line, and `verify-chain` will pass again.
- Your `ledger.jsonl` and `*.key` files are listed in `.gitignore` — if
  you put this tool in a git repository, your ledger and key stay out
  of it by default. They are yours; keep them that way.

## Version note

Version 1.1 reads ledgers written by 1.0 exactly as they are — the
on-disk format did not change, and no migration is needed. What 1.1
adds is stricter reading (damaged or malformed lines are plain errors,
never crashes), locking against concurrent stamps, the `head` command
and `--expect-head` anchor checks, and proof records that carry the
ledger's state.

## Files

- `sovereign_ledger.py` — the whole tool
- `selftest.py` — end-to-end tests, including the tamper tests
- `README.md` — this blueprint
- `LICENSE` — AGPLv3

## License

AGPLv3. Take it, run it, change it, give it away — and if you build on it, your build stays open on the same terms. That is the point.
