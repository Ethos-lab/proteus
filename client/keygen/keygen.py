import base64
from datetime import datetime, timezone, timedelta
from typing import Optional

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from client.dice_cert.dice_cert import DiceCert

DEBUG = False


class KeyGen:
    """
    Class to handle the key derivation and encoding functions using the derived key.
    This class is responsible for securely deriving application root keys using the DICE engine.
    """

    @staticmethod
    def get_root_key(context: str = "app-root-key", salt: Optional[bytes] = None, length: int = 32) -> bytes:
        """
        Derives an application root key using the DICE engine, as per DICE guidelines.
        The CDI is never exposed to the application layer.
        
        Args:
            context: Application-specific context string for HKDF info (default: "app-root-key")
            salt: Optional salt for HKDF (e.g., app name, timestamp)
            length: Length of the derived key in bytes (default: 32)
            
        Returns:
            bytes: The derived application root key
        """
        return DiceCert.derive_app_root_key(context=context, salt=salt, length=length)

    @staticmethod
    def derive_key(root_key, timestamp: str, length: int = 32) -> bytes:
        """
        Derives a new key from the root key using HKDF and a timestamp.
        
        Args:
            root_key: The root key derived from the DICE engine
            timestamp: Current timestamp to use as a salt for key derivation
            length: Length of the derived key in bytes (default: 32)
            
        Returns:
            bytes: A new derived key as raw bytes
        """
        if isinstance(root_key, str):
            root_key = root_key.encode('utf-8')
        salt = str(timestamp).encode('utf-8')
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=length,
            salt=salt,
            info=b"key_derivation",  # Optional context/application info
        )
        derived_key = hkdf.derive(root_key)
        return derived_key


if __name__ == "__main__":
    # Example usage and testing
    # Derive a secure application root key using DICE engine
    app_context = "app-root-key"
    root_key = KeyGen.get_root_key(context=app_context)
    
    # Example of deriving new keys with different timestamps
    current_time = datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')
    derived_key = KeyGen.derive_key(root_key, current_time)
    print(f"\nDerived key at {current_time}: {base64.b64encode(derived_key).decode('utf-8')}")
    
    # Simulate key derivation at different times
    future_time = (datetime.now(timezone.utc) + timedelta(hours=1)).strftime('%Y-%m-%d %H:%M:%S')
    future_key = KeyGen.derive_key(root_key, future_time)
    print(f"Derived key at {future_time}: {base64.b64encode(future_key).decode('utf-8')}")
