from __future__ import annotations

from models import Block, Blockchain, TxOutput
from address import address

from chain_utils import compute_block_hash, compute_txid

from transaction import Transaction


class Validator:
    """
    A stateful validator that maintains a blockchain and its UTXO set.

    The validator is the chain authority: it receives proposed transactions,
    validates them against all applicable rules, and appends valid ones to
    the chain as new blocks.

    Attributes:
        chain (Blockchain): The chain of Block objects, genesis at index 0.
    """

    def __init__(self, genesis_block: Block) -> None:
        self.chain = Blockchain([genesis_block])

        # UTXO set: a hash map keyed by outpoint (txid, out_idx) -> TxOutput.
        # Every operation the validator needs -- "is this outpoint unspent?",
        # "who owns it / what is it worth?", "mark it spent" (delete), and
        # "add new outputs" (insert) -- is O(1) average time regardless of how
        # many UTXOs exist. Spent outputs are deleted rather than flagged, so
        # the map only ever holds currently unspent outputs: no list scanning,
        # no tombstones, and memory proportional to the live UTXO set.
        self.utxo_set: dict[tuple[str, int], TxOutput] = {}

        # Cache the tip's hash so append_block never re-serializes the previous
        # block. Without this, the first append after a genesis with N outputs
        # would re-hash all N outputs: an O(N) cost an attacker could exploit.
        self._tip_hash = compute_block_hash(genesis_block)

        genesis_txid = compute_txid(genesis_block.transaction)
        for idx, out in enumerate(genesis_block.transaction.txoutputs):
            self.utxo_set[(genesis_txid, idx)] = out

    def validate_transaction(self, authed_tx: Transaction, blocklist: set[address]) -> None:
        """
        Validate an authorized transaction against the current UTXO set.

        Raises ValueError if any of the following hold:
          - Any input references a non-existent or already-spent UTXO
          - Duplicate input outpoints exist in the transaction
          - The sum of output values does not equal the sum of input values
          - Any output pays to a blocklisted address
          - The transaction is not authorized by the rightful owners of the inputs
        """
        if blocklist is None:
            blocklist = set()

        txinputs = getattr(authed_tx, "txinputs", None)
        txoutputs = getattr(authed_tx, "txoutputs", None)
        if not isinstance(txinputs, list) or not isinstance(txoutputs, list):
            raise ValueError("Transaction inputs and outputs must be lists")

        # Only genesis may create coins from nothing.
        if len(txinputs) == 0:
            raise ValueError("Transaction must have at least one input")

        # Output sanity: blocks the negative-output trick (e.g. inputs 10 ->
        # outputs [110, -100]) that would pass a naive sum check and mint coins.
        total_out = 0
        for i, out in enumerate(txoutputs):
            value = getattr(out, "value", None)
            recipient = getattr(out, "recipient", None)
            if not isinstance(value, int) or isinstance(value, bool):
                raise ValueError(f"Output {i} value must be an integer")
            if value < 0:
                raise ValueError(f"Output {i} has negative value {value}")
            if not isinstance(recipient, str):
                raise ValueError(f"Output {i} recipient must be an address string")
            total_out += value

        # Rule 1: no duplicate inputs.
        outpoints = []
        for txin in txinputs:
            try:
                outpoints.append((str(txin.prev_txid), int(txin.prev_out_idx)))
            except Exception:
                raise ValueError(f"Malformed input {txin!r}")
        if len(set(outpoints)) != len(outpoints):
            raise ValueError("Transaction contains duplicate inputs")

        # Rule 2: every input is a currently unspent output. Owners and values
        # come from OUR UTXO set, never from the transaction itself.
        input_owners: list[address] = []
        total_in = 0
        for outpoint in outpoints:
            utxo = self.utxo_set.get(outpoint)
            if utxo is None:
                raise ValueError(f"Input {outpoint} is not an unspent output")
            input_owners.append(utxo.recipient)
            total_in += utxo.value

        # Rule 3: value conservation.
        if total_in != total_out:
            raise ValueError(
                f"Value not conserved: inputs total {total_in}, outputs total {total_out}"
            )

        # Rule 4: AML compliance.
        for i, out in enumerate(txoutputs):
            if out.recipient in blocklist:
                raise ValueError(f"Output {i} pays a blocklisted address")

        # Rule 5: authorization by the rightful owners (checked last: most expensive).
        if not authed_tx.check_authorization(input_owners):
            raise ValueError("Transaction is not authorized by the owners of its inputs")

    def append_block(self, authed_tx: Transaction, blocklist: set[address] | None = None) -> None:
        """
        Validate authed_tx and, if valid, append a new Block to self.chain.

        The new block's prev_hash must equal compute_block_hash(self.chain[-1]).
        The full authorized transaction (including any in-memory authentication
        material) is stored in the block.
        If blocklist is None, treat it as an empty set (no AML check).
        Raises ValueError (unchanged chain) if the transaction is invalid.
        """
        if blocklist is None:
            blocklist = set()

        # Snapshot the transaction so the submitter cannot mutate the object
        # they passed in after it has been validated or placed on the chain.
        try:
            tx = Transaction.from_dict(authed_tx.to_dict())
        except Exception as e:
            raise ValueError(f"Malformed transaction: {e}") from e

        # Raises ValueError before any state has been touched.
        self.validate_transaction(tx, blocklist)

        # Validation passed; nothing below can fail, so the update is atomic.
        txid = compute_txid(tx)
        block = Block(prev_hash=self._tip_hash, transaction=tx)
        new_tip_hash = compute_block_hash(block)    # O(size of this tx only)

        for txin in tx.txinputs:
            del self.utxo_set[(str(txin.prev_txid), int(txin.prev_out_idx))]
        for idx, out in enumerate(tx.txoutputs):
            self.utxo_set[(txid, idx)] = out

        self.chain.append(block)
        self._tip_hash = new_tip_hash
