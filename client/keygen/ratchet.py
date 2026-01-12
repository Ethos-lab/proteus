"""
Double Ratchet Algorithm Example in Python

This implementation demonstrates a simplified version of the Double Ratchet algorithm, which is used in secure messaging protocols (like Signal) to provide forward secrecy and post-compromise security. It uses X25519 for Diffie-Hellman key exchange and AES-GCM for authenticated encryption.
"""
import os

from dotenv import load_dotenv

from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

from client.dice_cert.dice_cert import DiceCert


load_dotenv()
DEBUG = os.getenv("DEBUG", "True").lower() == "true"



# HKDF key derivation function for generating symmetric keys from shared secrets
def hkdf(ikm, salt=b"", info=b"", length=32):
    return HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=salt,
        info=info,
    ).derive(ikm)

class DoubleRatchet:
    """
    Implements the core Double Ratchet logic for secure message encryption and decryption.
    Each message uses a new ephemeral DH key pair for forward secrecy.
    """
    def __init__(self, root_key, dh_pair, dh_remote_pub):
        # Root key shared between both parties (from X3DH or similar)
        self.root_key = root_key
        # Our current DH key pair
        self.dh_pair = dh_pair
        # The remote party's current DH public key
        self.dh_remote_pub = dh_remote_pub
        # Symmetric chain keys for sending and receiving
        self.send_chain_key = None
        self.recv_chain_key = None
        # Message counters
        self.send_message_num = 0
        self.recv_message_num = 0
        # Skipped message keys (not used in this simple example)
        self.skipped_message_keys = {}

        # Initialize the receiving chain with the remote public key
        self._dh_ratchet(dh_remote_pub)

    def _dh_ratchet(self, dh_remote_pub):
        """
        Perform a DH ratchet step: derive a new root key and receiving chain key
        using the current DH private key and the new remote public key.
        """
        shared_secret = self.dh_pair.exchange(dh_remote_pub)
        self.root_key, self.recv_chain_key = self._kdf_rk(self.root_key, shared_secret)
        self.send_chain_key = None
        self.send_message_num = 0
        self.recv_message_num = 0

    def _kdf_rk(self, rk, dh_out):
        """
        Derive a new root key and chain key from the current root key and DH output.
        """
        hkdf_out = hkdf(rk + dh_out, length=64)
        return hkdf_out[:32], hkdf_out[32:]

    def _kdf_ck(self, ck):
        """
        Derive a new chain key and message key from the current chain key.
        """
        hkdf_out = hkdf(ck, length=64)
        return hkdf_out[:32], hkdf_out[32:]

    def ratchet_encrypt(self, plaintext, aad=b""):
        """
        Encrypt a message using the Double Ratchet:
        - Generate a new ephemeral DH key pair for this message
        - Perform a DH ratchet step
        - Derive a message key from the send chain key
        - Encrypt the plaintext with AES-GCM
        - Return the header (with our ephemeral public key) and ciphertext
        """
        self.dh_pair = X25519PrivateKey.generate()
        shared_secret = self.dh_pair.exchange(self.dh_remote_pub)
        self.root_key, self.send_chain_key = self._kdf_rk(self.root_key, shared_secret)
        self.send_chain_key, mk = self._kdf_ck(self.send_chain_key)
        aesgcm = AESGCM(mk)
        nonce = os.urandom(12)
        ciphertext = aesgcm.encrypt(nonce, plaintext, aad)
        header = {
            "dh_pub": self.dh_pair.public_key().public_bytes_raw(),
            "pn": self.send_message_num,
            "nonce": nonce,
        }
        self.send_message_num += 1
        return header, ciphertext

    def ratchet_decrypt(self, header, ciphertext, aad=b""):
        """
        Decrypt a message using the Double Ratchet:
        - Use the sender's ephemeral public key from the header
        - If the public key has changed, perform a DH ratchet step
        - Derive a message key from the receive chain key
        - Decrypt the ciphertext with AES-GCM
        """
        dh_pub = X25519PublicKey.from_public_bytes(header["dh_pub"])
        if dh_pub.public_bytes_raw() != self.dh_remote_pub.public_bytes_raw():
            self.dh_remote_pub = dh_pub
            shared_secret = self.dh_pair.exchange(self.dh_remote_pub)
            self.root_key, self.recv_chain_key = self._kdf_rk(self.root_key, shared_secret)
        if self.recv_chain_key is None:
            shared_secret = self.dh_pair.exchange(self.dh_remote_pub)
            self.root_key, self.recv_chain_key = self._kdf_rk(self.root_key, shared_secret)
        self.recv_chain_key, mk = self._kdf_ck(self.recv_chain_key)
        aesgcm = AESGCM(mk)
        plaintext = aesgcm.decrypt(header["nonce"], ciphertext, aad)
        self.recv_message_num += 1
        return plaintext

# Example usage of the Double Ratchet

def main():
    # Get DICE X25519 identity keys for Alice and Bob
    alice_priv, alice_pub = DiceCert.derive_identity_keypair(DiceCert.compute_cdi())
    bob_priv, bob_pub = DiceCert.derive_identity_keypair(DiceCert.compute_cdi())  # In real use, Bob's CDI would be different

    # Both sides compute the same shared root key using ECDH between DICE X25519 keys
    shared_secret = alice_priv.exchange(bob_pub)
    root_key = hkdf(shared_secret)
    if DEBUG:
        print(f"shared_secret = {shared_secret}")
        print(f"root_key = {root_key}")
        bob_secret = bob_priv.exchange(alice_pub)
        print(f"bob's shared secret key = {bob_secret}")
        print(f"they are the same") if bob_secret == shared_secret else print("Not equivalent shared keys")

    # Initialize Double Ratchet for Alice and Bob
    alice_ratchet = DoubleRatchet(root_key, alice_priv, bob_pub)
    bob_ratchet = DoubleRatchet(root_key, bob_priv, alice_pub)

    for count in range(20):
        # Alice sends a message to Bob
        msg = f"Hello Bob! count: {count}"
        header, ciphertext = alice_ratchet.ratchet_encrypt(msg.encode())
        print("Ciphertext:", ciphertext)

        # Bob receives and decrypts the message
        plaintext = bob_ratchet.ratchet_decrypt(header, ciphertext)
        print("Decrypted:", plaintext)

if __name__ == "__main__":
    main()



