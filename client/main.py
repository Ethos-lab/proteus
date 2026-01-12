#!/usr/bin/env python3
"""
Main entry point for the privacy filter application.
This script demonstrates the usage of all components: DICE certificate handling,
key generation, passkey management, and log processing with PII protection.
"""

import base64
import os
from datetime import datetime, timezone, timedelta
import logging
from pathlib import Path
import json
import sys
import re

from dotenv import load_dotenv
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography import x509
from cryptography.x509.oid import ObjectIdentifier
from cryptography.hazmat.primitives import serialization

from client.dice_cert.dice_cert import DiceCert
from client.keygen.keygen import KeyGen
from client.keygen.ratchet import DoubleRatchet
from client.passkey_manager import PasskeyManager
from client.log_processor.processor import LogProcessor
from client.utils.logger import setup_logger
from client.ratchet_state_manager import RatchetStateManager

from utils.dh_exchange import DHKeyExchange

# Load environment variables from .env file
env_path = Path(__file__).resolve().parent.parent / '.env'
if env_path.exists():
    load_dotenv(dotenv_path=env_path)
else:
    print(f"Warning: No .env file found at {env_path}")
    print("Using default environment variables")


def process_log_directory(processor: LogProcessor, input_dir: str, output_dir: str):
    """
    Process all log files in a directory and its subdirectories.
    Sorts each log file by timestamp before processing.
    Args:
        processor: Initialized LogProcessor instance
        input_dir: Directory containing log files
        output_dir: Directory to write processed files
    """
    for root, dirs, files in os.walk(input_dir):
        # Sort directories and files to ensure consistent order
        dirs.sort()
        files.sort()
        
        for file in files:
            if file.endswith('.log'):
                # Create relative path to maintain directory structure
                rel_path = os.path.relpath(root, input_dir)
                input_path = os.path.join(root, file)
                output_path = os.path.join(output_dir, rel_path, file)
                print(f"[DEBUG] Will process log file: {input_path} -> {output_path}")
                # Create output directory if it doesn't exist
                os.makedirs(os.path.dirname(output_path), exist_ok=True)
                # Sort the log file by timestamp before processing
                # sort_log_file_by_timestamp(input_path)
                print(f"Processing: {input_path}")
                processor.read_log(input_path, output_path)
            else:
                print(f"[DEBUG] Skipping non-log file: {file}")


def export_ratchet_metadata(n_days: int):
    """
    Export ratchet metadata for the last n days for server extraction.
    """
    state_mgr = RatchetStateManager()
    
    # Extract chain_keys and get them as a list preserving original order
    chain_keys = state_mgr.state.get("chain_keys", {})
    dates = list(chain_keys.keys())
    
    if len(dates) < n_days or n_days == 0:
        logging.error(f"Not enough chain keys. Requested {n_days} days back, but only {len(dates)} entries available.")
        target_date = dates[0]
    else:
        # Get the entry that is `end - n_days` where end is the last element
        target_index = len(dates) - n_days
        target_date = dates[target_index]
    
    
    metadata = state_mgr.export_metadata(target_date)
    
    print("\n=== EXPORT THIS METADATA TO SERVER ===")
    print(metadata)
    print("====================================\n")
    
    metadata_path = "exported_data/ratchet_metadata.json"
    with open(metadata_path, "w", encoding="utf-8") as f:
        json.dump(metadata, f, indent=2)
    print(f"Ratchet metadata exported to {metadata_path}")
    pass


def extract_datetime(line: str):
    date_pattern = re.compile(r'(\d{2}-\d{2}) \d{2}:\d{2}:\d{2}\.\d{3}')
    match = date_pattern.search(line)
    if match:
        try:
            # Extract MM-DD and assume year 2022
            mm_dd = match.group(1)
            date_str = f"2022-{mm_dd}"
            return datetime.strptime(date_str, '%Y-%m-%d')
        except Exception:
            return datetime.min
    return datetime.min

def sort_log_file_by_timestamp(log_file_path: str) -> None:
    """
    Sorts the log file by timestamp and overwrites the original file if not sorted.
    Assumes each line contains a date in YYYY-MM-DD format.
    """
    with open(log_file_path, 'r') as f:
        lines = f.readlines()
    sorted_lines = sorted(lines, key=extract_datetime)
    if lines != sorted_lines:
        with open(log_file_path, 'w') as f:
            f.writelines(sorted_lines)
        print(f"Log file {log_file_path} was not sorted. Overwritten with sorted lines.")
    else:
        print(f"Log file {log_file_path} is already sorted by timestamp.")


def main():
    """Main execution function."""
    # Set up logging
    debug_mode = os.getenv('DEBUG', 'false').lower() == 'true'
    log_file = os.getenv('LOG_FILE', 'client/privacy_filter.log')
    
    # Use OUTPUT_LOG_DIR from environment or default
    output_log_dir = os.getenv('OUTPUT_LOG_DIR', 'exported_data/logs')

    # Set up logger with explicit boolean
    logger = setup_logger(log_file=log_file, debug=bool(debug_mode))
    logger.info("Starting privacy filter application")

    if debug_mode:
        logger.debug("Debug logging enabled")
        logger.debug(f"Using environment variables from: {env_path if env_path.exists() else 'defaults'}")
        logger.debug(f"Output log directory: {output_log_dir}")

    # Initialize components
    manager = PasskeyManager()
    cert_path = os.getenv('CERT_PATH', 'client/dice_cert/certs/dummy-cert.pem')
    server_cert_path = os.getenv('SERVER_CERT_PATH', 'exported_data/certs/server_cert.pem')
    client_priv_path = os.getenv('CLIENT_PRIV_PATH', 'client/dice_cert/certs/dummy-x25519-key.pem')

    ratchet_state = RatchetStateManager()
    # Ensure ratchet state is empty before starting
    ratchet_state.clear_state()

    # Read certificate and get root key
    print("Reading DICE certificate...")
    certificate = DiceCert.read_cert(cert_path)
    # Load our X25519 private key
    with open(client_priv_path, "rb") as f:
        client_priv = X25519PrivateKey.from_private_bytes(f.read()) 
        # this is client's priv id

    root_key, server_pub = DHKeyExchange().derive_shared_key(client_priv, server_cert_path)

    # Store the key in database
    print("Storing root key in database...")
    root_key_str = base64.b64encode(root_key).decode('utf-8')
    manager.add_key(root_key_str, certificate)
    
    # Initialize log processor with DoubleRatchet
    print("Initializing log processor...")
    processor = LogProcessor(root_key, client_priv, server_pub)
    
    # Check if we're in test mode
    test_mode = os.getenv('TEST', 'false').lower() == 'true'
    logger.info(f"Running in {'test' if test_mode else 'production'} mode")

    if test_mode:
        # Test with a single log file
        input_file = os.getenv('TEST_LOG_FILE', 'client/logs/Android.log')
        output_file = os.path.join(output_log_dir, "Android.log")

        # Create output directory if it doesn't exist
        os.makedirs(os.path.dirname(output_file), exist_ok=True)

        # Sort the log file by timestamp before processing
        # sort_log_file_by_timestamp(input_file)

        print(f"\nProcessing single file: {input_file}")
        processor.read_log(input_file, output_file)

        # Print statistics for the single file
        stats = processor.get_statistics()
        print(f"\nStatistics for {input_file}:")
        print(f"Total lines processed: {stats['total_lines']}")
        print(f"PII instances found: {stats['pii_found']}")
        print("\nPII types found:")
        for pii_type, count in stats['pii_types'].items():
            print(f"  {pii_type}: {count}")
        
        processor._log_statistics()
        
        # Print and export performance metrics
        performance_metrics = processor.get_performance_metrics()
        performance_metrics.print_summary()
        performance_metrics.export_metrics("exported_data/metrics")

    else:
        # Process logs from different directories
        log_dirs = [
            ("client/logs/duplicate_type1", os.path.join(output_log_dir, "duplicate_type1")),
            ("client/logs/duplicate_type2", os.path.join(output_log_dir, "duplicate_type2"))
        ]
        
        for input_dir, output_dir in log_dirs:
            print(f"\nProcessing logs in: {input_dir}")
            process_log_directory(processor, input_dir, output_dir)
            
        # Print statistics for this directory
        stats = processor.get_statistics()
        print(f"\nStatistics :")
        print(f"Total lines processed: {stats['total_lines']}")
        print(f"PII instances found: {stats['pii_found']}")
        print("\nPII types found:")
        for pii_type, count in stats['pii_types'].items():
            print(f"  {pii_type}: {count}")
        
        # Print the final log statistics
        processor._log_statistics()
        
        # Print and export performance metrics
        performance_metrics = processor.get_performance_metrics()
        performance_metrics.print_summary()
        performance_metrics.export_metrics("exported_data/metrics")

if __name__ == "__main__":
    main()
    # export ratchet metadata for last n days
    export_ratchet_metadata(0)