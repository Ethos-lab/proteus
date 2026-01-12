"""
Handles DH key exchange between client and server.
"""
from typing import Tuple

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography import x509
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.backends import default_backend
from cryptography.x509.oid import ObjectIdentifier
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
import base64

class DHKeyExchange:
    @staticmethod
    def extract_x25519_pubkey_from_cert(cert_path: str) -> X25519PublicKey:
        with open(cert_path, "rb") as f:
            cert = x509.load_pem_x509_certificate(f.read(), default_backend())
        # Custom OID for X25519 public key
        x25519_oid = ObjectIdentifier("1.3.6.1.4.1.57181.3")
        for ext in cert.extensions:
            if ext.oid == x25519_oid:
                pub_bytes = ext.value.value
                return X25519PublicKey.from_public_bytes(pub_bytes)
        raise ValueError("X25519 public key extension not found in cert")


    def derive_shared_key(self, own_priv: X25519PrivateKey, peer_cert_path: str) -> Tuple[bytes, X25519PublicKey]:
        peer_pub = self.extract_x25519_pubkey_from_cert(peer_cert_path)
        shared_secret = own_priv.exchange(peer_pub)
        # Use HKDF to derive root key
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=b"root-key-derivation",
        )
        shared_root_key = hkdf.derive(shared_secret)
        return shared_root_key, peer_pub
