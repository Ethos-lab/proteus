# Proteus: A Practical Framework for Privacy-Preserving Device Logs

System logging is a foundational component of modern computing platforms, providing essential support for debugging, auditing, and postmortem forensic analysis. However, recent findings demonstrate that logging subsystems --- particularly in mobile operating systems such as Android --- frequently record sensitive user data in plaintext and store it in globally readable buffers. These logs are often exported off-device, unencrypted, by device administrators, forensic investigators, or vendors, thereby introducing significant privacy and security risks.

**Proteus** is a secure logging framework that mitigates sensitive data leakage in log systems while preserving operational utility. It integrates the Double Ratchet protocol for per-line forward secrecy and DICE-based X.509 certificates for hardware-rooted device identity, enabling structured logging with strong privacy guarantees.

See [ARTIFACT-APPENDIX.md](ARTIFACT-APPENDIX.md) for the PETS artifact evaluation appendix.

## Features

- **DICE-based Device Identity**: Cryptographically verifiable device-bound log identities using X.509 certificates.
- **Double Ratchet Encryption**: Per-line forward secrecy and post-compromise security for log data.
- **PII Detection and Encryption**: Detects PII patterns in logs and encrypts each occurrence using ephemeral keys.
- **Server-Side Decryption**: Decrypts logs on the server using a synchronized ratchet state seeded from a single exported checkpoint.
- **Performance Metrics**: Timing and space overhead measurements for both client and server pipelines.

## Repository Structure

```
proteus/
├── client/          # Client prototype (PII detection, encryption, ratchet)
├── server/          # Server prototype (ratchet reconstruction, decryption)
├── utils/           # Shared utilities (DH exchange, performance metrics)
├── exported_data/   # Pre-computed metrics and figures from the paper
├── requirements.txt
└── .env.example
```

## Setting Up a Conda Environment

```sh
conda create -n proteus-env python=3.13 -y
conda activate proteus-env
pip install -r requirements.txt
python -m pip check   # verify installation
```

## Quick Start

**1. Install dependencies:**
```sh
pip install -r requirements.txt
```

**2. Configure environment:**
```sh
cp .env.example .env
```

**3. Provide input log files:**

Place Android-format `.log` files in `client/logs/`. The dataset used in the paper is publicly available from the [loghub repository](https://github.com/logpai/loghub/tree/master/Android). Download `Android.log` and place it at `client/logs/Android.log`:
```sh
mkdir -p client/logs
# Download Android.log from https://github.com/logpai/loghub/tree/master/Android
```

**4. Run the client** (encrypts PII in logs):
```sh
TEST=true python -m client.main
```
Encrypted logs are written to `exported_data/logs/`. Ratchet metadata is exported to `exported_data/ratchet_metadata.json`.

**5. Run the server** (decrypts logs):
```sh
TEST=true python -m server.main
```
Decrypted logs are written to `server/decrypted_logs/`.

Set `TEST=false` (the default) to process multiple log files from `client/logs/duplicate_type1/` and `client/logs/duplicate_type2/` instead of a single file.


## License

This artifact is released under the [Creative Commons Attribution-NonCommercial-NoDerivatives 4.0 International License (CC BY-NC-ND 4.0)](https://creativecommons.org/licenses/by-nc-nd/4.0/).

You may share and redistribute the material for non-commercial purposes with attribution. Modifications and commercial use are not permitted. See [LICENSE](LICENSE) for the full terms.

> **Patent Notice:** This software is associated with one or more pending patent applications. No patent license is granted. Commercial use requires a separate written agreement with the authors.
