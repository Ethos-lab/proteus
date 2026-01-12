import os
import uuid
import hashlib
import hmac
from datetime import datetime, timedelta, timezone
from typing import Optional

from dotenv import load_dotenv

from cryptography import x509
from cryptography.x509.oid import NameOID, ObjectIdentifier
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, NoEncryption
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

load_dotenv()
# DEBUG = os.getenv("DEBUG", "True").lower() == "true"
DEBUG = False

class DiceCert:
    """
    Simulates a DICE engine: computes CDI, derives identity keys, and provides device identity API.
    """
    HARDWARE_SECRET = b"dummy_hardware_secret_32bytes_long!"  # In real DICE, this is device-unique and secret
    FIRMWARE_IMAGE = b"dummy_firmware_image"  # In real DICE, this is the measured firmware

    @staticmethod
    def compute_firmware_hash(firmware_image: Optional[bytes] = None) -> bytes:
        """Compute SHA-256 hash of the firmware image."""
        if firmware_image is None:
            firmware_image = DiceCert.FIRMWARE_IMAGE
        return hashlib.sha256(firmware_image).digest()

    @staticmethod
    def compute_cdi(hardware_secret: Optional[bytes] = None, firmware_hash: Optional[bytes] = None) -> bytes:
        """
        Compute the Compound Device Identifier (CDI) as per DICE spec:
        CDI = H(HardwareSecret, FirmwareHash)
        """
        if hardware_secret is None:
            hardware_secret = DiceCert.HARDWARE_SECRET
        if firmware_hash is None:
            firmware_hash = DiceCert.compute_firmware_hash()
        # Use HMAC-SHA256 as recommended for DICE
        cdi = hmac.new(hardware_secret, firmware_hash, hashlib.sha256).digest()
        if DEBUG:
            print(f"CDI: {cdi.hex()}")
        return cdi

    @staticmethod
    def derive_identity_keypair(cdi: bytes):
        """
        Derive an X25519 identity keypair from the CDI using HKDF.
        """
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=b"DICE Identity Key",
            backend=default_backend()
        )
        seed = hkdf.derive(cdi)
        private_key = X25519PrivateKey.from_private_bytes(seed)
        public_key = private_key.public_key()
        if DEBUG:
            print(f"Identity Private Key: {private_key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()).hex()}")
            print(f"Identity Public Key: {public_key.public_bytes(Encoding.Raw, serialization.PublicFormat.Raw).hex()}")
        return private_key, public_key

    @staticmethod
    def create_cert():
        """
        Simulate DICE: Compute CDI, derive identity key, and create a self-signed certificate.
        """
        # Step 1: Compute CDI
        firmware_hash = DiceCert.compute_firmware_hash()
        cdi = DiceCert.compute_cdi(firmware_hash=firmware_hash)
        # Step 2: Derive identity keypair (X25519 for device identity)
        x25519_private_key, x25519_public_key = DiceCert.derive_identity_keypair(cdi)
        # Step 3: Generate Ed25519 key for certificate signing
        ed25519_private_key = Ed25519PrivateKey.generate()
        ed25519_public_key = ed25519_private_key.public_key()
        # Step 4: Create certificate
        issuer = x509.Name([
            x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Dummy CA"),
            x509.NameAttribute(NameOID.COMMON_NAME, "Dummy DICE Issuer")
        ])
        subject = x509.Name([
            x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Dummy Device"),
            x509.NameAttribute(NameOID.COMMON_NAME, "DICE Device Identity")
        ])
        valid_from = datetime.now(timezone.utc)
        valid_to = valid_from + timedelta(days=365)
        # Add DICE-specific extensions
        udi_oid = ObjectIdentifier("1.3.6.1.4.1.57181.1")
        device_id = str(uuid.uuid4()).encode('utf-8')
        udi_extension = x509.UnrecognizedExtension(udi_oid, device_id)
        cdi_oid = ObjectIdentifier("1.3.6.1.4.1.57181.2")
        cdi_extension = x509.UnrecognizedExtension(cdi_oid, cdi)
        # Add X25519 public key as a custom extension
        x25519_oid = ObjectIdentifier("1.3.6.1.4.1.57181.3")
        x25519_pub_bytes = x25519_public_key.public_bytes(Encoding.Raw, serialization.PublicFormat.Raw)
        x25519_extension = x509.UnrecognizedExtension(x25519_oid, x25519_pub_bytes)
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(ed25519_public_key)
            .serial_number(x509.random_serial_number())
            .not_valid_before(valid_from)
            .not_valid_after(valid_to)
            .add_extension(udi_extension, critical=False)
            .add_extension(cdi_extension, critical=False)
            .add_extension(x25519_extension, critical=False)
            .sign(ed25519_private_key, None, default_backend())
        )
        # Save cert and keys
        os.makedirs("certs", exist_ok=True)
        with open("certs/dummy-cert.pem", "wb") as cert_file:
            cert_file.write(cert.public_bytes(Encoding.PEM))
        with open("certs/dummy-ed25519-key.pem", "wb") as key_file:
            key_file.write(ed25519_private_key.private_bytes(
                encoding=Encoding.PEM,
                format=PrivateFormat.PKCS8,
                encryption_algorithm=NoEncryption()
            ))
        with open("certs/dummy-x25519-key.pem", "wb") as key_file:
            key_file.write(x25519_private_key.private_bytes(
                encoding=Encoding.Raw,
                format=PrivateFormat.Raw,
                encryption_algorithm=NoEncryption()
            ))
        if DEBUG:
            print("DICE Device Certificate, Ed25519, and X25519 Identity Key generated.")
        return cert, x25519_private_key, x25519_public_key

    @staticmethod
    def get_device_identity():
        """
        API to get the device identity: returns CDI, public key, and certificate.
        """
        firmware_hash = DiceCert.compute_firmware_hash()
        cdi = DiceCert.compute_cdi(firmware_hash=firmware_hash)
        private_key, public_key = DiceCert.derive_identity_keypair(cdi)
        # Try to load cert if exists, else create
        cert_path = "certs/dummy-cert.pem"
        if os.path.exists(cert_path):
            cert = DiceCert.read_cert(cert_path)
        else:
            cert, _, _ = DiceCert.create_cert()
        return {
            "cdi": cdi,
            "public_key": public_key,
            "certificate": cert
        }

    @staticmethod
    def read_cert(file_path: str) -> x509.Certificate:
        """
        Reads an X.509 certificate from a file and returns the certificate object.

        :param file_path: Path to the certificate file.
        :return: x509.Certificate object.
        """
        if not os.path.exists(file_path):
            raise FileNotFoundError(f"The file {file_path} does not exist.")
        
        try:
            with open(file_path, 'rb') as cert_file:
                cert_data = cert_file.read()
                # Load the certificate using the cryptography library
                certificate = x509.load_pem_x509_certificate(cert_data, default_backend())
                if DEBUG:
                    print(f"Issuer: {certificate.issuer}")
                    print(f"Subject: {certificate.subject}")
                    print(f"Serial Number: {certificate.serial_number}")
                    print(f"Not Valid Before: {certificate.not_valid_before_utc}")
                    print(f"Not Valid After: {certificate.not_valid_after_utc}")
                    print(f"Signature Algorithm: {certificate.signature_algorithm_oid}")
                    print(f"Extensions: {certificate.extensions}")
                    for ext in certificate.extensions:
                        print(f"Extension OID: {ext.oid}")
                        print(f"Extension Critical: {ext.critical}")
                        print(f"Extension Value: {ext.value}")
            return certificate
        except Exception as e:
            raise ValueError(f"An error occurred while reading the certificate: {e}")
        pass

    @staticmethod
    def derive_app_root_key(context: str = "app-root-key", salt: Optional[bytes] = None, length: int = 32) -> bytes:
        """
        Derives an application root key from the CDI using HKDF, as per DICE guidelines.
        The CDI is never exposed to the application layer.
        Args:
            context: Application-specific context string for HKDF info (default: "app-root-key")
            salt: Optional salt for HKDF (e.g., app name, timestamp)
            length: Length of the derived key in bytes (default: 32)
        Returns:
            bytes: The derived application root key
        """
        cdi = DiceCert.compute_cdi()
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=length,
            salt=salt,
            info=context.encode('utf-8'),
            backend=default_backend()
        )
        return hkdf.derive(cdi)

if __name__ == "__main__":
    cert, x25519_priv, x25519_pub = DiceCert.create_cert()
    identity = DiceCert.get_device_identity()
    print("Device CDI:", identity["cdi"].hex())
    print("Device Public Key:", identity["public_key"].public_bytes(Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode())
    print("Device Certificate Subject:", identity["certificate"].subject)
    print("DICE Public Certificate (PEM):\n", identity["certificate"].public_bytes(Encoding.PEM).decode())