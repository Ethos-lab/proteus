# Artifact Appendix

Paper title: **Proteus: A Practical Framework for Privacy-Preserving Device Logs**

Requested Badge(s):
  - [x] **Available**

## Description

This artifact accompanies the paper "Proteus: A Practical Framework for Privacy-Preserving Device Logs." Proteus is a secure logging framework that integrates cryptographic mechanisms into the logging pipeline to prevent sensitive data leakage while preserving operational utility.

The artifact is an executable Python prototype that demonstrates the core Proteus mechanisms:

- **Client prototype** (`client/`): Reads Android-format log files, detects PII using regex patterns, and encrypts each PII occurrence with an ephemeral Fernet key derived per log line via the Double Ratchet protocol. DICE-based X.509 certificates establish a hardware-rooted device identity and derive the initial shared root key via Diffie-Hellman.
- **Server prototype** (`server/`): Receives the encrypted logs and a ratchet metadata checkpoint from the client, reconstructs the ratchet state, and decrypts all PII to recover the original log content.
- **Performance data** (`exported_data/`): Pre-computed performance metrics and figures from the paper's experiments, including timing and space overhead measurements for the client and server pipelines.

### Security/Privacy Issues and Ethical Concerns

The artifact processes log files that may contain PII. No real user data is bundled with the artifact. The Android log dataset used in the paper is publicly available from the [loghub repository](https://github.com/logpai/loghub/tree/master/Android). Encryption keys are stored transiently in `client/ratchet_state.json` during execution and are cleared at the start of each run. The DICE implementation is a software-only simulation; no hardware security module or TEE is accessed.

## Environment

### Accessibility

The artifact is publicly available at:
https://github.com/Ethos-lab/proteus/tree/main

## Notes on Reusability

Proteus is designed as a modular framework. Individual components can be adapted or extended:

- **PII detection** (`client/log_processor/pii/patterns.py`): The regex pattern set can be extended to support other log formats, PII categories, or locale-specific formats.
- **Double Ratchet** (`client/keygen/ratchet.py`, `server/ratchet.py`): A general-purpose implementation adaptable to other secure channel protocols or logging backends.
- **DICE certificate** (`client/dice_cert/`): The software-simulation certificate can be replaced with a real DICE hardware integration on supported devices (e.g., ARM CCA).
- **Log format**: `client/log_processor/processor.py` can be adapted to other structured log formats by modifying the date extraction and line-parsing logic.

The client and server are designed to run on separate machines. The only required out-of-band exchange is the initial X.509 certificates (for DH key agreement) and a ratchet metadata checkpoint file.
