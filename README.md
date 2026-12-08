# UTXO Blockchain: Validator, Wallet & Taint Tracking

A small, local UTXO-based cryptocurrency in Python: ECDSA-signed transactions,
a validator that maintains the chain and its unspent-output set, and a wallet
with encrypted key storage, incremental chain scanning, and anti-money-laundering
(AML) taint tracking.

The design focuses on two things: being **secure against an adversary** who can
craft arbitrary transactions, and staying **efficient** as the chain grows and
the same queries are repeated.

## Components

| File | Role |
|---|---|
| `address.py` | Wallet identity: addresses are secp256k1 public keys, authkeys are the matching private keys |
| `transaction.py` | Transactions plus a signature-based authorization scheme |
| `validator.py` | The chain authority: validates transactions and appends blocks |
| `wallet.py` | Key storage, coin discovery, taint classification, and payment construction |

## Design highlights

### Authorization: per-input ECDSA signatures
Each input owner signs a canonical encoding of the transaction's inputs and
outputs (JSON with sorted keys, no whitespace). Because the outputs are signed,
nobody can redirect funds or change amounts after signing. Because the inputs
are signed, a signature can't be replayed onto another transaction. I chose
signatures over MACs because a MAC would require the validator to hold every
user's secret key, while a signature can be verified using only the public
address.

### Validator: an O(1) UTXO set and defensive validation
- The UTXO set is a hash map keyed by `(txid, out_idx)`, so lookup, spend and
  insert are all O(1) on average. Spent outputs are deleted rather than flagged,
  so memory tracks only the live UTXO set.
- Input owners and values always come from the validator's own UTXO set, never
  from the submitted transaction.
- Rejects duplicate inputs, double spends, value imbalance, payments to
  blocklisted addresses, and negative or non-integer outputs. The last check
  closes a coin-minting trick where `10 in -> [110, -100] out` passes a naive
  sum check.
- Snapshots each transaction before validating it, so the submitter can't
  mutate the object after it has been checked.
- All checks run before any state changes, so a failed append leaves the chain
  untouched. The tip hash is cached, so appending a block costs only the size
  of the new transaction.

### Wallet: incremental scanning and memoized taint tracking
- **Encrypted storage:** keys are sealed with scrypt + AES-256-GCM, using a fresh
  nonce on every save. A wrong passphrase or a tampered file is detected on load.
- **Incremental scanning:** `scan_for_coins` processes only new blocks. It
  detects a chain that isn't an extension of the one it saw before in O(1), by
  re-hashing the block at the old tip position; hash-linking guarantees that
  everything before it is unchanged too.
- **Taint classification:** an iterative DFS walks each coin's ancestry (no
  recursion-depth limit). Results are memoized: tainted coins stay tainted
  because the blocklist only grows, clean results are reused until the
  blocklist changes, and repeat calls with no changes hit a cache.

## Running the tests

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
pytest
```
