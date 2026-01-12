# DICE-based Key Derivation and Double Ratchet Security

## Using DICE CDI with Diffie-Hellman for Initial Root Key

In this implementation, each device derives its X25519 identity key pair deterministically from its DICE Compound Device Identifier (CDI). The CDI is a cryptographically strong value, rooted in device-unique hardware secrets and firmware measurements, and is never exposed outside the device.

When two devices (e.g., Alice and Bob) want to establish a secure session, they perform a Diffie-Hellman (DH) key exchange using their DICE-derived X25519 public keys. The resulting shared secret is then used as the initial root key for the Double Ratchet protocol.

**Security Properties Achieved:**
- **Device-Bound Identity:** The private key is bound to the device's hardware and firmware, making impersonation or key extraction extremely difficult.
- **Forward Secrecy:** The Double Ratchet protocol ensures that compromise of current keys does not compromise past session keys.
- **Post-Compromise Security:** Even if a device is compromised, future sessions remain secure after a key update.
- **Attestation:** The DICE certificate can be used to prove device identity and integrity to a remote party.

By combining DICE CDI-derived keys with DH, the initial root key is both device-unique and cryptographically strong, providing a hardware-rooted trust anchor for all subsequent secure messaging.

## Comparison: Signal Protocol vs. DICE-based Approach

| Property                | Standard Signal Protocol         | DICE-based Approach                |
|------------------------|----------------------------------|------------------------------------|
| Key Generation         | Random, software-based           | Hardware/firmware-rooted (CDI)     |
| Identity Binding       | User/app instance                | Device hardware & firmware         |
| Key Storage            | On device/server                 | Re-derived on boot/attestation     |
| Initial DH Exchange    | X25519, random keys              | X25519, DICE-derived keys          |
| Forward Secrecy        | Yes                              | Yes                                |
| Post-Compromise Sec.   | Yes                              | Yes                                |
| Attestation            | No                               | Yes (via DICE certificate)         |
| Resistance to Cloning  | Moderate                         | Strong (hardware-bound)            |

**Summary:**
- The DICE-based approach provides all the security guarantees of the Signal protocol (forward secrecy, post-compromise security), but adds strong device identity, attestation, and resistance to key extraction or device cloning, thanks to the hardware-rooted CDI.

