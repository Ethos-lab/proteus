"""
Server-side ratchet state import and replay for log decryption.
Accepts ratchet metadata from client and replays the ratchet for time-limited decryption.
"""
from typing import Dict, Any
from datetime import datetime, timedelta

import base64
from cryptography.fernet import Fernet

from server.ratchet import ServerDoubleRatchet
import logging


class LogDecryptor:
    """
    Handles decryption of PII values in logs using the Ratchet.
    """

    def __init__(self, root_key: bytes, chain_key: bytes, last_date: str):
        """
        Initialize with a root_key for the ratchet.
        Note: It is possible to use the recv_chain_key as the root key. TBD
        """
        self.ratchet = ServerDoubleRatchet(root_key)
        self.key_cache: Dict[str, bytes] = {}
        self.last_date_str = last_date
        self.ratchet.set_chain_key(chain_key)
    
    def get_key_for_date(self, date: datetime) -> bytes:
        """
        Get or generate ratcheted key for specific date.
        Advances the rathcet only when a new date is encountered in the logs.
        """
        logger = logging.getLogger("server.decryptor")
        date_str = date.strftime('%Y-%m-%d')
        if date_str not in self.key_cache:
            # Defensive check: ensure chain key is initialized
            if self.ratchet.recv_chain_key is None:
                self.ratchet.recv_chain_key = self.ratchet.root_key
                logger.warning(f"Chain key was not initialized for date {date_str}. Set to root key.")
            # server does not receive the root key, only an intermediate chain key 
            if self.last_date_str is not None and date_str != self.last_date_str:
                ck, _ = self.ratchet._kdf_ck(self.ratchet.recv_chain_key)
                logger.info(f"Ratchet advanced for date change: {self.last_date_str} -> {date_str}. New chain key: {base64.b64encode(ck).decode()}")
                self.ratchet.recv_chain_key = ck
            ck, mk = self.ratchet._kdf_ck(self.ratchet.recv_chain_key)
            logger.debug(f"Derived message key for {date_str}: {base64.b64encode(mk).decode()}")
            self.key_cache[date_str] = mk
            self.last_date_str = date_str
        return self.key_cache[date_str]
    
    def decrypt_string(self, text: str, key: bytes) -> str:
        """
        Decrypt a string using the provided key.

        Args:
            text (str): The encrypted string (base64 encoded).
            key (bytes): The Fernet key for decryption.

        Returns:
            str: The decrypted plaintext string.
        """
        fernet_key = base64.urlsafe_b64encode(key[:32])
        f = Fernet(fernet_key)
        return f.decrypt(text.encode()).decode()
    

if __name__ == "__main__":
    # local testing to ensure client and server ratchets are symmetric

    root_key = base64.b64decode("71iZB9I1R3XlLbFCNL/5FEXtCAL+K+gUaLbBEIrjqvQ=")
    chain_key = base64.b64decode("WvpBRW3YNj+nxOQvVGQ70kWyoDCDqRHlkG/rmtaP3qI=")
    from_day = "2016-12-17"

    decryptor = LogDecryptor(root_key, chain_key, from_day)

    for date in ["2015-12-22","2016-12-16","2016-12-19", "2016-12-18"]:
        # get the key for the date
        decryptor.get_key_for_date(datetime.strptime(date,'%Y-%m-%d'))
        # print(f"message key retrieved for {date} = {key}")


