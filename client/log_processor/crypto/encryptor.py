"""Encryption functionality for log processing."""

import base64
import logging
from typing import Dict
from datetime import datetime
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

from client.utils.logger import setup_logger
from client.ratchet_state_manager import RatchetStateManager
from client.keygen.ratchet import DoubleRatchet

logger = setup_logger()

# DEBUG = True

class LogEncryptor:
    """Handles encryption of PII values in logs using Double Ratchet."""
    
    def __init__(self, root_key: bytes, dh_pair: X25519PrivateKey, dh_remote_pub: X25519PublicKey):
        """
        Initialize the encryptor with DoubleRatchet and root key.
        
        Args:
            root_key: Root key from DICE certificate (bytes)
            dh_pair: Our X25519 private key
            dh_remote_pub: Remote X25519 public key
        """
        self.ratchet = DoubleRatchet(root_key, dh_pair, dh_remote_pub)
        self.key_cache: Dict[str, bytes] = {}
        self.last_date_str = None
        self.ratchet_state = RatchetStateManager()
        # Save root key as base64
        self.ratchet_state.set_root_key(base64.b64encode(root_key).decode())
    
    def get_key_for_date(self, date: datetime) -> bytes:
        """
        Get or generate ratcheted key for specific date.
        Advances the ratchet only when a new date is encountered in the log file.
        """
        date_str = date.strftime('%Y-%m-%d')
        if date_str not in self.key_cache:
            
            # For the first date, use root key (no advancement)
            if self.ratchet.send_chain_key is None:
                self.ratchet.send_chain_key = self.ratchet.root_key
            
            # For subsequent dates, advance the chain key before deriving message key
            elif self.last_date_str is not None and date_str != self.last_date_str:
                ck, _ = self.ratchet._kdf_ck(self.ratchet.send_chain_key)
                self.ratchet.send_chain_key = ck
            
            ck, mk = self.ratchet._kdf_ck(self.ratchet.send_chain_key)
            self.key_cache[date_str] = mk
            self.last_date_str = date_str
            
            # if DEBUG:
            #     print(f"date: {date_str} message key: {base64.b64encode(mk).decode()}, chain_key: {base64.b64encode(ck).decode()} and send_chain_key: {base64.b64encode(self.ratchet.send_chain_key).decode()}") # type: ignore
            
            # update ratchet states
            self.ratchet_state.update_chain_key(date_str, base64.b64encode(self.ratchet.send_chain_key).decode())
        return self.key_cache[date_str]
    
    def encrypt_string(self, text: str, key: bytes) -> str:
        """
        Encrypt a string using the provided key.
        
        Args:
            text: Text to encrypt
            key: Key to use for encryption
            
        Returns:
            str: Encrypted text in base64 format
        """
        fernet_key = base64.urlsafe_b64encode(key[:32])
        f = Fernet(fernet_key)
        return f.encrypt(text.encode()).decode()


if __name__ == "__main__":
    # local testing to ensure client and server are symmetric

    # import only when run directly
    from client.dice_cert import DiceCert
    from utils.dh_exchange import DHKeyExchange

    cert_path = 'client/dice_cert/certs/dummy-cert.pem'
    server_cert_path = 'exported_data/certs/server_cert.pem'
    client_priv_path = 'client/dice_cert/certs/dummy-x25519-key.pem'

    # Read certificate and get root key
    print("Reading DICE certificate...")
    certificate = DiceCert.read_cert(cert_path)
    # Load our X25519 private key
    with open(client_priv_path, "rb") as f:
        client_priv = X25519PrivateKey.from_private_bytes(f.read()) 
        # this is client's priv id

    root_key, server_pub = DHKeyExchange().derive_shared_key(client_priv, server_cert_path)

    print(f"root_key = {base64.b64encode(root_key).decode()}")
    # Initialize encryptor
    encryptor = LogEncryptor(root_key, client_priv, server_pub)

    for date in ["2016-12-17","2015-12-22","2016-12-16","2016-12-19", "2016-12-18"]:
        # get the key for the date
        encryptor.get_key_for_date(datetime.strptime(date,'%Y-%m-%d'))
        # print(f"message key retrieved for {date} = {key}")

    pass
