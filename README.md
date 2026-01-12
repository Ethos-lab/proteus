# Privacy Filter Framework

System logging is a foundational component of modern computing platforms, providing essential support for debugging, auditing, and postmortem forensic analysis. However, recent findings demonstrate that logging subsystems --- particularly in mobile operating systems such as Android --- frequently record sensitive user data in plaintext and store it in globally readable buffers. These logs are often exported off-device, unencrypted, by device administrators, forensic investigators, or vendors, thereby introducing significant privacy and security risks. This problem is exacerbated by the architectural complexity of contemporary logging systems, which combine multiple heterogeneous logging frameworks with varying guarantees around access control and data minimization.

In this work, we present a new secure logging framework designed to mitigate the risk of sensitive data leakage in log systems while preserving essential operational utility. Our approach integrates cryptographic mechanisms from modern secure messaging protocols into the logging pipeline. Specifically, we leverage the Device Identifier Composition Engine (DICE) to establish cryptographically verifiable device-bound log identities and employ the Double Ratchet protocol to ensure forward secrecy and post-compromise confidentiality of log data. Our design enables structured logging with strong privacy guarantees, supports efficient verification, and remains practical for deployment on resource-constrained devices. We demonstrate that our system provides a viable path toward secure-by-design logging infrastructures in complex, privacy-sensitive computing environments.

## Features

- **Client-Server Symmetric Ratchet**: Ensures forward secrecy and post-compromise security for log data.
- **PII Detection and Encryption**: Detects Personally Identifiable Information (PII) in logs and encrypts it using ephemeral keys.
- **Server-Side Decryption**: Decrypts logs on the server using synchronized ratchet states.
- **Performance Metrics**: Tracks processing time, storage overhead, and encryption/decryption efficiency.

## Updated Directory Structure

```
privacy-filter/
|-- analyze_metrics.py        # Script to analyze performance metrics
|-- PERFORMANCE.md            # Performance documentation
|-- README.md                 # Project documentation
|-- requirements.txt          # Python dependencies
|-- client/                   
|   |-- main.py               # Entry point for the client
|   |-- passkey_manager.py    # Manages root keys and metadata
|   |-- ratchet_state_manager.py # Handles ratchet state persistence
|   |-- keygen/               
|   |   |-- keygen.py         # Key generation logic
|   |   |-- ratchet.py        # Double Ratchet implementation
|   |   |-- README.md         # Keygen module documentation
|   |-- log_processor/        
|   |   |-- processor.py      # Main log processing logic
|   |   |-- pii/              
|   |   |   |-- patterns.py   # PII regex patterns
|   |   |   |-- detector.py   # PII detection logic
|   |   |-- crypto/           
|   |   |   |-- encryptor.py  # Encryption utilities
|   |   |   |-- decryptor.py  # Decryption utilities
|   |-- utils/                
|   |   |-- logger.py         # Centralized logging configuration
|   |-- certs/                
|   |-- logs/                 # Input logs
|   |-- privacy_filter.log    # Client log file
|-- server/                   
|   |-- main.py               # Server entry point
|   |-- decryptor.py          # Handles log decryption
|   |-- ratchet.py            # Server-side ratchet logic
|   |-- cert_manager.py       # Manages server certificates
|   |-- log_processor.py      # Processes decrypted logs
|   |-- decrypted_logs/       # Output decrypted logs
|   |-- certs/                
|-- exported_data/            
|   |-- metrics/              
|   |   |-- raw/              # Raw metrics data
|   |-- certs/                
|   |-- analysis/             
|   |   |-- metrics_summary.txt # Summary of metrics analysis
|-- utils/                    
|   |-- dh_exchange.py        # Diffie-Hellman key exchange logic
|   |-- performance_metrics.py # Performance metrics utilities
```

## Quick Start

1. **Install dependencies:**
   ```sh
   pip install -r requirements.txt
   ```

2. **Configure environment:**
   - Copy `.env.example` to `.env` and adjust as needed (DEBUG, LOG_FILE, etc).

3. **Run the client application:**
   ```sh
   python -m client.main
   ```

4. **Run the server application:**
   ```sh
   python -m server.main
   ```

## Setting Up Conda Environment

To set up a Conda environment with all the required dependencies, follow these steps:

1. **Install Conda**:
   If you don't have Conda installed, download and install it from [Miniconda](https://docs.conda.io/en/latest/miniconda.html).

2. **Create a New Environment**:
   ```sh
   conda create -n privacy-filter-env python=3.13 -y
   ```

3. **Activate the Environment**:
   ```sh
   conda activate privacy-filter-env
   ```

4. **Install Dependencies**:
   Use the `requirements.txt` file to install all dependencies:
   ```sh
   pip install -r requirements.txt
   ```

5. **Verify Installation**:
   Ensure all dependencies are installed correctly:
   ```sh
   python -m pip check
   ```


## Performance Metrics

The system tracks both **time complexity** and **space complexity** metrics during log processing on both client and server sides.

### Time Complexity Measurements

- **Client Side**:
  - **PII Detection Time**: Time to find PII patterns in each log line.
  - **Date Extraction Time**: Time to extract timestamps from log lines.
  - **Key Derivation Time**: Time to derive encryption keys using the ratchet.
  - **Encryption Time**: Time to encrypt PII values.
  - **Total Line Processing Time**: Overall time per log line.

- **Server Side**:
  - **Decryption Time**: Time to decrypt PII values.
  - **Key Derivation Time**: Time to derive decryption keys using the ratchet.
  - **Total Line Processing Time**: Overall time per log line.

### Space Complexity Measurements

- **Client Side**:
  - Tracks storage overhead due to encryption.
  - Measures size increase for each log line and PII type.

- **Server Side**:
  - Tracks storage overhead due to decryption.
  - Measures size reduction for each log line and PII type.

## Pictorial Representation of Key Derivation

**1. Key and Certificate Generation**
```
+-------------------+         +-------------------+
|   Client Device   |         |      Server       |
+-------------------+         +-------------------+
|                   |         |                   |
|  [DICE Engine]    |         |  [Random]         |
|  Hardware Secret  |         |                   |
|  Firmware Hash    |         |                   |
|       |           |         |                   |
|       v           |         |                   |
|   Compute CDI     |         |                   |
|       |           |         |                   |
|       v           |         |                   |
| Derive X25519     |         | Generate X25519   |
| Identity Keypair  |         | Identity Keypair  |
| (from CDI)        |         |                   |
|       |           |         |                   |
|       v           |         |                   |
|  X25519 pubkey    |         |  X25519 pubkey    |
|  (as extension)   |         |  (as extension)   |
|       |           |         |                   |
|       v           |         |                   |
|  Ed25519 keypair  |         |  Ed25519 keypair  |
|  (for signing)    |         |  (for signing)    |
|       |           |         |                   |
|       v           |         |                   |
|  X.509 Cert       |         |  X.509 Cert       |
|  (Ed25519 signed, |         |  (Ed25519 signed, |
|   X25519 pub ext) |         |   X25519 pub ext) |
+-------------------+         +-------------------+
```

**2. Handshake and Shared Root Key Derivation**

```
+-------------------+                         +-------------------+
|   Client Device   |                         |      Server       |
+-------------------+                         +-------------------+
| 1. Loads server's X.509 cert                | 1. Loads client's X.509 cert
|    - Extracts server's X25519 pubkey        |    - Extracts client's X25519 pubkey
| 2. Derives own X25519 keypair from CDI      | 2. Loads own X25519 keypair
| 3. Computes shared_secret =                 | 3. Computes shared_secret =
|    X25519(client_priv, server_pub)          | X25519(server_priv, client_pub)
|                                             |
| 4. Both sides use shared_secret             | 4. Both sides use shared_secret
|    as the root key                          |    for Double Ratchet
|    for Double Ratchet                       |    for Double Ratchet
+-------------------+                         +-------------------+
```

**3. Certificate Structure (X.509)**

```
Certificate:
  - Subject, Issuer, Validity, etc.
  - Public Key: Ed25519 (for signature)
  - Extensions:
      - X25519 Public Key (OID: 1.3.6.1.4.1.57181.3)
      - (Client only) DICE-specific extensions (UDI, CDI)
```