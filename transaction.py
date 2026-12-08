from __future__ import annotations

from dataclasses import dataclass, field
import json

from models import TxInput, TxOutput
from address import address, authkey
from crypto_utils import Signature, SignScheme


@dataclass
class Transaction:
    """
    A transaction: a list of inputs, a list of outputs, and one ECDSA
    signature per input.

    Authorization scheme: every input owner signs a canonical encoding of
    the transaction's inputs and outputs (see signing_message). Because the
    signature covers the outputs, nobody can redirect or change the amounts
    after signing. Because it covers the inputs, a signature can't be
    replayed onto a different transaction.

    Usage:
        tx = Transaction(txinputs=[...], txoutputs=[...])
        tx.authorize_tx([authkey1, authkey2, ...])
        # tx is now ready to submit to the validator
    """

    txinputs: list[TxInput] = field(default_factory=list)
    txoutputs: list[TxOutput] = field(default_factory=list)
    txauthorizations: list[Signature] = field(default_factory=list)

    # -----------------------------------------------------------------------
    # Serialization
    # -----------------------------------------------------------------------

    def to_dict(self) -> dict:
        """
        Serialize this transaction, including its signatures, to a dict.
        This is what gets persisted to disk and hashed to produce the txid.
        """
        return {
            "txinputs": [inp.to_dict() for inp in self.txinputs],
            "txoutputs": [out.to_dict() for out in self.txoutputs],
            "txauthorizations": [str(sig) for sig in self.txauthorizations],
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Transaction":
        """
        Reconstruct a Transaction (including signatures) from a dict
        produced by to_dict(). Missing fields default to empty lists.
        """
        return cls(
            txinputs=[TxInput.from_dict(inp) for inp in data.get("txinputs", [])],
            txoutputs=[TxOutput.from_dict(out) for out in data.get("txoutputs", [])],
            txauthorizations=[Signature(sig) for sig in data.get("txauthorizations", [])],
        )

    # -----------------------------------------------------------------------
    # Authorization
    # -----------------------------------------------------------------------

    def authorize_tx(self, authkeys: list[authkey]) -> None:
        """
        Sign this transaction in place.

        authkeys[i] is the private key of the owner of self.txinputs[i].
        """
        msg = self.signing_message()
        self.txauthorizations = [SignScheme.sign(k, msg) for k in authkeys]

    def signing_message(self) -> bytes:
        """
        Canonical bytes that each input owner signs: the inputs and outputs
        encoded as JSON with sorted keys and no whitespace, so the same
        transaction always produces the same message.
        """
        core = {
            "txinputs": [inp.to_dict() for inp in self.txinputs],
            "txoutputs": [out.to_dict() for out in self.txoutputs],
        }
        return json.dumps(core, sort_keys=True, separators=(",", ":")).encode()


    def check_authorization(self, input_addresses: list[address]) -> bool:
        """
        Return True if every input carries a valid signature from its owner.

        input_addresses[i] is the address of the owner of txinputs[i].

        Never raises: mismatched counts, malformed signatures, and wrong keys
        all return False.
        """
        try:
            if not (len(input_addresses) == len(self.txinputs) == len(self.txauthorizations)):
                return False
            msg = self.signing_message()
            for addr, sig in zip(input_addresses, self.txauthorizations):
                if not SignScheme.verify(addr, msg, sig):
                    return False
            return True
        except Exception:
            return False

