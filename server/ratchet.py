"""
Server-side Double Ratchet logic template.
"""
import base64
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes


# HKDF key derivation function for generating symmetric keys from shared secrets
def hkdf(ikm, salt=b"", info=b"", length=32):
    return HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=salt,
        info=info,
    ).derive(ikm)


class ServerDoubleRatchet:
    def __init__(self, root_key, dh_pair=None, dh_remote_pub=None):
        # Accept bytes
        self.root_key = root_key
        self.recv_chain_key = None
        # dh_pair and dh_remote_pub are not used for replay, but kept for API compatibility
    
    def set_chain_key(self, chain_key: bytes):
        self.recv_chain_key = chain_key
    
    def _kdf_ck(self, ck):
        # KDF for chain key and message key
        hkdf_out = hkdf(ck, length=64)
        return hkdf_out[:32], hkdf_out[32:]  # (next_chain_key, message_key)
