"""
Server entry point for secure log decryption.
Handles certificate management, ratcheting setup, and log decryption.
"""
import os
import json
import logging
from datetime import datetime, timedelta
import base64
from pathlib import Path
from dotenv import load_dotenv
import re

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from server.cert_manager import ServerCertManager
from server.ratchet import ServerDoubleRatchet
from server.decryptor import LogDecryptor
from server.log_processor import ServerLogProcessor
from utils.dh_exchange import DHKeyExchange

EXPORT_DIR = "exported_data"
LOGS_DIR = os.path.join(EXPORT_DIR, "logs")
METADATA_PATH = os.path.join(EXPORT_DIR, "ratchet_metadata.json")


def load_metadata(metadata_path: str):
    with open(metadata_path, "r", encoding="utf-8") as f:
        return json.load(f)


def process_log_directory(processor: ServerLogProcessor, input_dir: str, output_dir: str):
    """
    Process all log files in a directory and its subdirectories.
    Processes files in the same sequential order as the client.
    Args:
        processor: Initialized ServerLogProcessor instance
        input_dir: Directory containing log files
        output_dir: Directory to write processed files
    """
    logger = logging.getLogger("server.main")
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
                
                # Create output directory if it doesn't exist
                os.makedirs(os.path.dirname(output_path), exist_ok=True)
                
                logger.info(f"Processing: {input_path} -> {output_path}")
                processor.read_log(input_path, output_path)


def get_log_files(logs_dir: str):
    log_files = []
    for root, _, files in os.walk(logs_dir):
        for file in files:
            if file.endswith(".log"):
                log_files.append(os.path.join(root, file))
    return log_files


def decrypt_pii(enc_value: str, key: bytes) -> str:

    fernet_key = base64.urlsafe_b64encode(key[:32])
    f = Fernet(fernet_key)
    try:
        return f.decrypt(enc_value.encode()).decode()
    except Exception as e:
        logging.error(f"Decryption failed: {e}")
        return "<DECRYPTION_FAILED>"


def main():
    # Load environment variables from .env file
    env_path = Path(__file__).resolve().parent.parent / '.env'
    if env_path.exists():
        load_dotenv(dotenv_path=env_path)
    else:
        print(f"Warning: No .env file found at {env_path}")
        print("Using default environment variables")
    
    # Set up logging with separate handlers for console and file
    log_file = os.getenv('SERVER_LOG_FILE', 'server/server-decryption.log')
    
    # Create formatters
    file_formatter = logging.Formatter('%(levelname)s:%(name)s:%(message)s')
    console_formatter = logging.Formatter('%(levelname)s:%(message)s')
    
    # Create file handler (captures all levels including DEBUG)
    file_handler = logging.FileHandler(log_file, mode='w', encoding='utf-8')
    file_handler.setLevel(logging.DEBUG)
    file_handler.setFormatter(file_formatter)
    
    # Create console handler (only INFO and ERROR)
    console_handler = logging.StreamHandler()
    console_handler.setLevel(logging.INFO)
    console_handler.setFormatter(console_formatter)
    
    # Configure root logger
    logging.basicConfig(
        level=logging.DEBUG,
        handlers=[file_handler, console_handler]
    )
    logger = logging.getLogger("server.main")
    logger.info("Starting server-side log decryption...")

    # output dir for decrypted files on the server
    output_log_dir = 'server/decrypted_logs'

    # Load server private key
    server_priv_path = os.getenv('SERVER_PRIV_PATH', 'server/certs/server_key.pem')
    client_cert_path = os.getenv('CLIENT_CERT_PATH', 'exported_data/certs/dummy-cert.pem')
    
    with open(server_priv_path, "rb") as f:
        server_priv = X25519PrivateKey.from_private_bytes(f.read())
    
    # Derive root key using DH exchange with client's public cert
    root_key, client_pub = DHKeyExchange().derive_shared_key(server_priv, client_cert_path)
    
    # Load ratchet metadata
    metadata = load_metadata(METADATA_PATH)
    logger.debug(f"Loaded ratchet metadata: {metadata}")
    


    test_mode = os.getenv('TEST', 'false').lower() == 'true'
    logger.info(f"Running in {'test' if test_mode else 'production'} mode")

    if test_mode:
        # Test with a single log file
        input_file = os.getenv('TEST_LOG_FILE', os.path.join(LOGS_DIR, "Android.log"))
        output_file = os.path.join(output_log_dir, 'Android.log')

        logger.info(f"Processing single file: {input_file}")
        processor = ServerLogProcessor(root_key, metadata['chain_key'], metadata['from_day'])
        
        processor.read_log(input_file, output_file)
        
        # Print and export performance metrics
        performance_metrics = processor.get_performance_metrics()
        performance_metrics.print_summary()
        performance_metrics.export_metrics("exported_data/metrics")
        
        logger.info("Decryption complete.")
    else:
        # Production: process all log files using the same directory structure as client
        processor = ServerLogProcessor(root_key, metadata['chain_key'], metadata['from_day'])
        
        # Process logs from different directories in the same order as client
        log_dirs = [
            (os.path.join(LOGS_DIR, "duplicate_type1"), os.path.join(output_log_dir, "duplicate_type1")),
            (os.path.join(LOGS_DIR, "duplicate_type2"), os.path.join(output_log_dir, "duplicate_type2"))
        ]
        
        for input_dir, output_dir in log_dirs:
            logger.info(f"Processing logs in: {input_dir}")
            process_log_directory(processor, input_dir, output_dir)
        
        # Print and export performance metrics
        performance_metrics = processor.get_performance_metrics()
        performance_metrics.print_summary()
        performance_metrics.export_metrics("exported_data/metrics")
        
        logger.info("Decryption complete.")


if __name__ == "__main__":
    main()
