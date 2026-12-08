"""
address.py — Wallet identity types.

`address` is the public identity of a wallet. It appears as TxOutput.recipient,
in validator blocklists, and anywhere a coin's owner is identified.

`authkey` is the secret credential used to authorize spending. It is passed to
Transaction.authorize_tx and never leaves the wallet unencrypted.

Design choice: an address is a secp256k1 ECDSA public key and an authkey is
the matching private key. A signature scheme fits this role because anyone
can verify ownership with only the public address, while only the holder of
the private key can produce a valid authorization. A MAC would require the
validator to hold every user's secret key.
"""

from crypto_utils import SignScheme, SignPublicKey, SignPrivateKey


address = SignPublicKey
authkey = SignPrivateKey


def generate_addr_and_key() -> tuple["address", "authkey"]:
    """Generate and return a fresh (address, authkey) keypair."""
    return SignScheme.keygen()
