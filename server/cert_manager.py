"""
Handles server certificate generation and loading (X.509).
"""
import os
import datetime

from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.backends import default_backend
from cryptography.x509.oid import NameOID, ObjectIdentifier

class ServerCertManager:
    def __init__(self, cert_path: str = "server/certs/server_cert.pem", key_path: str = "server/certs/server_key.pem", ed_key_path: str = "server/certs/server_ed25519_key.pem"):
        self.cert_path = cert_path
        self.key_path = key_path
        self.ed_key_path = ed_key_path

    def load_or_generate_cert(self):
        # If key and cert exist, load them
        if os.path.exists(self.key_path) and os.path.exists(self.cert_path) and os.path.exists(self.ed_key_path):
            with open(self.key_path, "rb") as f:
                priv = x25519.X25519PrivateKey.from_private_bytes(f.read())
            with open(self.ed_key_path, "rb") as f:
                ed_priv = Ed25519PrivateKey.from_private_bytes(f.read())
            with open(self.cert_path, "rb") as f:
                cert = x509.load_pem_x509_certificate(f.read(), default_backend())
            return cert, priv
        # Otherwise, generate new keys and self-signed cert
        priv = x25519.X25519PrivateKey.generate()
        pub = priv.public_key()
        ed_priv = Ed25519PrivateKey.generate()
        ed_pub = ed_priv.public_key()
        # Save private keys
        with open(self.key_path, "wb") as f:
            f.write(priv.private_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PrivateFormat.Raw,
                encryption_algorithm=serialization.NoEncryption()
            ))
        with open(self.ed_key_path, "wb") as f:
            f.write(ed_priv.private_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PrivateFormat.Raw,
                encryption_algorithm=serialization.NoEncryption()
            ))
        # Create X.509 cert with X25519 public key as extension
        subject = issuer = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, u"Server"),
        ])
        valid_from = datetime.datetime.now(datetime.timezone.utc)
        valid_to = valid_from + datetime.timedelta(days=365)
        # Custom OID for X25519 public key
        x25519_oid = ObjectIdentifier("1.3.6.1.4.1.57181.3")
        x25519_pub_bytes = pub.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw
        )
        x25519_extension = x509.UnrecognizedExtension(x25519_oid, x25519_pub_bytes)
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(ed_pub)
            .serial_number(x509.random_serial_number())
            .not_valid_before(valid_from)
            .not_valid_after(valid_to)
            .add_extension(x25519_extension, critical=False)
            .sign(ed_priv, algorithm=None, backend=default_backend())
        )
        # Save cert
        with open(self.cert_path, "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM))
        return cert, priv

if __name__ == "__main__":
    manager = ServerCertManager()
    cert, priv = manager.load_or_generate_cert()
    print("Server certificate subject:", cert.subject)
    print("Server certificate extensions:")
    for ext in cert.extensions:
        print(f"  OID: {ext.oid}, Value: {ext.value}")
    print("X25519 private key (hex):", priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption()
    ).hex())
