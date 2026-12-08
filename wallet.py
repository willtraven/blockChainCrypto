from __future__ import annotations

import json

from crypto_utils import SymEncScheme, SymCiphertext
from chain_utils import compute_txid, compute_block_hash
from models import Blockchain, TxInput, TxOutput, TxID, OutIndex, Value
from address import address, authkey, generate_addr_and_key
from transaction import Transaction


WALLET_FILE_VERSION = 1


class Wallet:
    """
    An in-memory wallet that manages a keypair and interacts with the blockchain.

    Attributes:
        auth_key (authkey): The secret key used to authorize transactions.
        addr     (address): The address identifying this wallet on-chain.

    The wallet keeps incremental state between calls, so rescanning a
    growing chain only processes the new blocks, and repeated taint checks
    reuse earlier results.
    """

    def __init__(self, auth_key: authkey, addr: address) -> None:
        self.auth_key = auth_key
        self.addr = addr

        # --- scan state ---
        # Owned UTXOs keyed by (txid, out_idx): O(1) add / spend / lookup.
        self.UTXO_set: dict[tuple[str, int], dict] = {}
        self.UTXO_balance: int = 0
        self.chain_length: int = 0                 # number of blocks processed so far
        self.last_block_hash: str | None = None    # hash of block[chain_length - 1]
        # Every transaction on the chain, keyed by txid, so taint checks can
        # walk ancestry backwards in O(1) per hop.
        self.tx_index: dict[str, Transaction] = {}

        # Bumped whenever UTXO_set gains or loses a coin, so classify can tell
        # in O(1) whether its cached result still describes the same coins.
        self._utxo_version: int = 0

        # --- taint state (carried across calls) ---
        self._tainted: set[tuple[str, int]] = set()   # permanent: blocklist only grows
        self._clean: set[tuple[str, int]] = set()     # valid only for the blocklist size below
        # The blocklist only grows, so an unchanged length means unchanged
        # contents: change detection is O(1) with no copy of the blocklist.
        self._seen_bl_len: int = -1
        # (utxo_version, blocklist_len, result) from the last classify call.
        self._cached: tuple[int, int, dict] | None = None

    # -----------------------------------------------------------------------
    # Accessors
    # -----------------------------------------------------------------------

    def get_authkey(self) -> authkey:
        return self.auth_key

    def get_address(self) -> address:
        return self.addr

    # -----------------------------------------------------------------------
    # Key management
    # -----------------------------------------------------------------------

    @classmethod
    def create(cls) -> "Wallet":
        """Generate a fresh keypair and return a new Wallet."""
        addr, key = generate_addr_and_key()
        return cls(key, addr)

    @classmethod
    def load(cls, wallet_file: dict, passphrase: str) -> "Wallet":
        """
        Decrypt and reconstruct a Wallet from a saved wallet file dict.
        Raises ValueError for wrong passphrase or malformed file.
        """
        try:
            if wallet_file.get("version") != WALLET_FILE_VERSION:
                raise ValueError("Unsupported wallet file version")
            sym_key = SymEncScheme.keygen(passphrase)
            plaintext = SymEncScheme.dec(sym_key, SymCiphertext(wallet_file["ciphertext"]))
            payload = json.loads(plaintext.decode("utf-8"))
            return cls(authkey(payload["auth_key"]), address(payload["addr"]))
        except ValueError:
            raise
        except Exception as exc:
            raise ValueError("Malformed wallet file") from exc

    def save(self, passphrase: str) -> dict:
        """
        Encrypt the wallet's key material with passphrase and return a
        JSON-serializable dict that load() can restore in a new session.

        Each call produces a different ciphertext, even with the same
        passphrase.
        """
        # Passphrase-based symmetric authenticated encryption (scrypt -> AES-256-GCM).
        # The same party encrypts and decrypts, so a symmetric scheme fits; GCM's
        # tag means a wrong passphrase or tampered file is detected on load.
        # Fresh randomness per save comes from the random nonce inside enc().
        # Both the authkey AND the address are encrypted; nothing about the
        # wallet's identity or holdings is readable from the file.
        sym_key = SymEncScheme.keygen(passphrase)
        payload = json.dumps({"auth_key": str(self.auth_key), "addr": str(self.addr)})
        ciphertext = SymEncScheme.enc(sym_key, payload.encode("utf-8"))
        return {
            "version": WALLET_FILE_VERSION,
            "ciphertext": str(ciphertext),
        }

    # -----------------------------------------------------------------------
    # Chain scanning and spending
    # -----------------------------------------------------------------------

    def scan_for_coins(self, chain: Blockchain) -> list[dict]:
        """
        Scan the blockchain and return all UTXOs currently owned by this wallet.

        Each returned UTXO dict contains: txid, out_idx, value, recipient.
        Returns an empty list for an empty chain.

        Scanning is incremental: on repeated calls only blocks added since the
        last call are processed. Raises ValueError if the chain is not an
        extension of the one previously scanned (detected in O(1) via the
        stored tip hash).
        """
        if len(chain) == 0:
            return []

        # Extension check in O(1): blocks are hash-linked, so if the block at our
        # old tip position hashes the same, every block before it is unchanged too.
        if self.chain_length > 0:
            if len(chain) < self.chain_length:
                raise ValueError("Provided chain is shorter than the previously scanned chain.")
            if compute_block_hash(chain[self.chain_length - 1]) != self.last_block_hash:
                raise ValueError("Provided chain is not an extension of the previously scanned chain.")

        # Process only the new blocks.
        for i in range(self.chain_length, len(chain)):
            tx = chain[i].transaction
            txid = str(compute_txid(tx))
            self.tx_index[txid] = tx

            # Remove any of our UTXOs this transaction spends.
            for inp in tx.txinputs:
                spent = self.UTXO_set.pop((str(inp.prev_txid), int(inp.prev_out_idx)), None)
                if spent is not None:
                    self.UTXO_balance -= spent["value"]
                    self._utxo_version += 1

            # Add any outputs paid to us.
            for idx, out in enumerate(tx.txoutputs):
                if out.recipient == self.get_address():
                    self.UTXO_set[(txid, idx)] = {
                        "txid": txid,
                        "out_idx": idx,
                        "value": int(out.value),
                        "recipient": self.get_address(),
                    }
                    self.UTXO_balance += int(out.value)
                    self._utxo_version += 1

        self.chain_length = len(chain)
        self.last_block_hash = compute_block_hash(chain[-1])
        return list(self.UTXO_set.values())

    def _is_tainted(self, key: tuple[str, int], blocklist: set[address]) -> bool:
        """Walk the ancestry of output `key`; memoize results across calls."""
        if key in self._tainted:
            return True
        if key in self._clean:
            return False

        # Iterative DFS (avoids Python's recursion limit on long chains).
        stack, visited = [key], {key}
        while stack:
            node = stack.pop()
            if node in self._tainted:
                self._tainted.add(key)
                return True
            if node in self._clean:
                continue                      # this whole branch is already known clean
            txid, idx = node
            tx = self.tx_index[txid]
            if tx.txoutputs[idx].recipient in blocklist:
                self._tainted.add(key)
                return True
            for inp in tx.txinputs:           # genesis tx has none, so the walk ends there
                parent = (str(inp.prev_txid), int(inp.prev_out_idx))
                if parent not in visited:
                    visited.add(parent)
                    stack.append(parent)

        # No taint anywhere in the ancestry, so every coin we visited is clean too.
        self._clean |= visited
        return False

    def classify_coins_by_taint(
        self,
        chain: Blockchain,
        blocklist: set[address],
        ) -> dict:
        """
        Classify owned UTXOs as tainted or untainted given a blocklist.

        A coin is tainted if any output anywhere in its ancestry was paid to
        an address in blocklist. Ancestry is found by following transaction
        inputs back to genesis.

        Call scan_for_coins first so the wallet's view of the chain is current.

        Returns:
            {"tainted": [<utxo>, ...], "untainted": [<utxo>, ...]}

        Results are memoized across calls: tainted coins stay tainted (the
        blocklist only grows), clean results are reused until the blocklist
        changes, and an identical repeat call returns the cached answer.
        """
        bl_len = len(blocklist)
        if bl_len != self._seen_bl_len:
            # Blocklist grew: coins once clean may now be tainted, so forget
            # them. Tainted results stay valid since entries are never removed.
            self._clean.clear()
            self._seen_bl_len = bl_len
        elif self._cached is not None and self._cached[0] == self._utxo_version:
            # Same blocklist and same coins as last time: reuse the result.
            # Return copies so a caller mutating the lists can't corrupt the cache.
            cached = self._cached[2]
            return {"tainted": list(cached["tainted"]), "untainted": list(cached["untainted"])}

        result = {"tainted": [], "untainted": []}
        for key, utxo in self.UTXO_set.items():
            bucket = "tainted" if self._is_tainted(key, blocklist) else "untainted"
            result[bucket].append(utxo)

        self._cached = (self._utxo_version, bl_len, result)
        return {"tainted": list(result["tainted"]), "untainted": list(result["untainted"])}

    def create_transaction(
        self,
        recipients: list[address],
        values: list[int],
    ) -> Transaction:
        """
        Construct and authorize a transaction paying each recipient the
        corresponding value, funded from this wallet's available UTXOs.

        Coins are selected greedily until the total is covered, and any
        excess is returned to this wallet as a change output. Call
        scan_for_coins first so the wallet's view of the chain is current.

        Raises ValueError if the balance is insufficient, if the recipient
        and value lists differ in length, or if any value is not positive.
        """
        if len(recipients) != len(values):
            raise ValueError("recipients and values must have the same length")
        if any(v <= 0 for v in values):
            raise ValueError("payment values must be positive")

        total = sum(values)
        if total > self.UTXO_balance:
            raise ValueError(
                f"Insufficient funds: need {total}, have {self.UTXO_balance}"
            )

        # Greedy selection: take UTXOs until the total is covered.
        selected, covered = [], 0
        for utxo in self.UTXO_set.values():
            selected.append(utxo)
            covered += utxo["value"]
            if covered >= total:
                break

        txinputs = [TxInput(TxID(u["txid"]), OutIndex(u["out_idx"])) for u in selected]
        txoutputs = [TxOutput(Value(v), str(r)) for r, v in zip(recipients, values)]
        change = covered - total
        if change > 0:
            txoutputs.append(TxOutput(Value(change), str(self.get_address())))

        tx = Transaction(txinputs=txinputs, txoutputs=txoutputs)
        tx.authorize_tx([self.get_authkey()] * len(txinputs))
        return tx
