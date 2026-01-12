"""Main log processing functionality."""

import os
from typing import Optional, List, Tuple, Dict, Any
from datetime import datetime
import logging
import hmac
import hashlib
import base64
import json

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

from .pii.detector import PIIDetector
from .crypto.encryptor import LogEncryptor
from client.utils.logger import setup_logger
from client.keygen.ratchet import DoubleRatchet
from utils.performance_metrics import PerformanceMetrics
from client.dice_cert.dice_cert import DiceCert

debug_mode = os.getenv('DEBUG', 'false').lower() == 'true'
log_file = os.getenv('LOG_FILE', 'client/privacy_filter.log')

# Set up logger with explicit boolean
logger = setup_logger(log_file=log_file, debug=bool(debug_mode))


class LogProcessor:
    """Main log processing class that orchestrates PII detection and encryption."""

    # Static hashing key for HMAC, derived once per module using DICE cert
    HASHING_KEY: bytes = DiceCert.derive_app_root_key(context="log-hashing-key")
    PII_CACHE_FILE = "client/pii_cache.json"
    _pii_cache = None
    _cache_dirty = False

    @classmethod
    def _load_pii_cache(cls):
        if cls._pii_cache is None:
            try:
                with open(cls.PII_CACHE_FILE, 'r') as f:
                    cls._pii_cache = json.load(f)
            except (FileNotFoundError, json.JSONDecodeError):
                cls._pii_cache = {}

    @classmethod
    def save_pii_cache(cls):
        if cls._pii_cache is not None and cls._cache_dirty:
            with open(cls.PII_CACHE_FILE, 'w') as f:
                json.dump(cls._pii_cache, f, indent=2)
            cls._cache_dirty = False

    @classmethod
    def cache_pii(cls, pii_type: str, pii_value: str, pii_hash_b64: str):
        cls._load_pii_cache()
        if cls._pii_cache is None:
            cls._pii_cache = {}
        if pii_type not in cls._pii_cache:
            cls._pii_cache[pii_type] = []
        # Only add if not already present
        if not any(pii_hash_b64 in entry for entry in cls._pii_cache[pii_type]):
            cls._pii_cache[pii_type].append({pii_hash_b64: pii_value})
            cls._cache_dirty = True

    def __init__(self, root_key: bytes, dh_pair: X25519PrivateKey, dh_remote_pub: X25519PublicKey):
        """
        Initialize the log processor.
        
        Args:
            root_key: Root key from DICE certificate (bytes)
            dh_pair: Our X25519 private key
            dh_remote_pub: Remote X25519 public key
        """
        # Clear the PII cache file at initialization
        with open(self.PII_CACHE_FILE, 'w') as f:
            json.dump({}, f)
        self._pii_cache = {}
        self._cache_dirty = False
        self.detector = PIIDetector()
        self.encryptor = LogEncryptor(root_key, dh_pair, dh_remote_pub)
        self.statistics = {
            'total_lines': 0,
            'pii_found': 0,
            'pii_types': {},
            'unique_pii_counts': {}
        }
        # Initialize performance metrics
        self.performance_metrics = PerformanceMetrics("client")
        logger.info("Initialized LogProcessor with DoubleRatchet and performance metrics")

    def process_line(self, line: str, line_number: int = 0) -> str:
        """
        Process a single log line.
        
        Args:
            line: Log line to process
            line_number: Line number for metrics tracking
            
        Returns:
            str: Modified log line with encrypted PII
        """
        original_line = line
        self.statistics['total_lines'] += 1
        
        # Start timing the entire line processing
        with self.performance_metrics.time_operation("total_line_processing", line_number):
            
            # Extract date for key derivation
            with self.performance_metrics.time_operation("date_extraction", line_number):
                date = self.detector.extract_date(line)
            
            if not date:
                # Record space metrics for lines without dates
                self.performance_metrics.record_space_metrics(
                    line_number, original_line, line, pii_count=0
                )
                return line
                
            # Find PII in the line
            with self.performance_metrics.time_operation("pii_detection", line_number):
                pii_matches = self.detector.find_pii(line)
            
            if not pii_matches:
                # Record space metrics for lines without PII
                self.performance_metrics.record_space_metrics(
                    line_number, original_line, line, pii_count=0
                )
                return line
            
            # Update statistics for all matches
            self.statistics['pii_found'] += len(pii_matches)
            # Sort matches by start index descending to avoid overlap when replacing
            pii_matches_sorted = sorted(pii_matches, key=lambda x: x[1], reverse=True)
            modified_line = line  # Use a separate variable for modifications
            for pii_type, start, end, value in pii_matches_sorted:
                self.statistics['pii_types'][pii_type] = self.statistics['pii_types'].get(pii_type, 0) + 1
                logger.debug(f"Found PII of type '{pii_type}': {value}")
                logger.debug(f"Original line: {modified_line}")
                # Get key and encrypt PII
                with self.performance_metrics.time_operation("key_derivation", line_number, 
                                                           pii_type=pii_type, date=date.strftime('%Y-%m-%d')):
                    key = self.encryptor.get_key_for_date(date)
                logger.debug(f"Using key for date {date.strftime('%Y-%m-%d')}")
                # Encrypt the PII value
                with self.performance_metrics.time_operation("encryption", line_number, 
                                                           pii_type=pii_type):
                    pii_hash = hmac.new(self.HASHING_KEY, value.encode('utf-8'), hashlib.sha256).digest()[:16]
                    pii_hash_b64 = base64.b64encode(pii_hash).decode('utf-8')
                    # Cache the raw PII and its hash by category
                    self.cache_pii(pii_type, value, pii_hash_b64)
                    encrypted_value = self.encryptor.encrypt_string(pii_hash_b64, key)
                # Record PII-specific size metrics
                self.performance_metrics.record_pii_size_metrics(
                    value, encrypted_value, pii_type, "encryption"
                )
                # Replace the PII in the modified_line (replace from end to start to avoid overlap)
                modified_line = modified_line[:start] + f'<PII type="{pii_type}">{encrypted_value}</PII>' + modified_line[end:]
            
            # Record overall line size metrics
            self.performance_metrics.record_space_metrics(
                line_number, original_line, modified_line, pii_type, pii_count=len(pii_matches)
            )
            return modified_line

    def read_log(self, input_path: str, output_path: str):
        """
        Process entire log file.
        
        Args:
            input_path: Path to input log file
            output_path: Path to output log file
        """
        logger.info(f"Starting to process file: {input_path}")
        logger.info(f"Output will be written to: {output_path}")
        
        os.makedirs(os.path.dirname(output_path), exist_ok=True)
        
        # Start total processing timer
        self.performance_metrics.start_total_processing()
        lines_processed = 0
        
        try:
            with open(input_path, 'r') as infile, open(output_path, 'w') as outfile:
                for line_num, line in enumerate(infile, 1):
                    try:
                        modified_line = self.process_line(line.strip(), line_num)
                        outfile.write(modified_line + '\n')
                        lines_processed += 1
                    except Exception as e:
                        logger.error(f"Error processing line {line_num}: {e}")
                        logger.error(f"Line content: {line.strip()}")
                        # Continue processing despite errors
                        outfile.write(line)
            # Record file-level metrics
            self.performance_metrics.record_file_metrics(input_path, output_path, lines_processed)
            # End total processing timer
            total_time = self.performance_metrics.end_total_processing()
            logger.info(f"Completed processing {input_path} in {total_time:.4f} seconds")
            # Save PII cache at the end
            self.save_pii_cache()
        except Exception as e:
            logger.error(f"Error processing file {input_path}: {e}")
            raise
                
    def get_statistics(self) -> Dict[str, Any]:
        """
        Get processing statistics.
        
        Returns:
            dict: Statistics about processed logs
        """
        # Update unique PII counts before returning
        self.statistics['unique_pii_counts'] = self.detector.get_unique_pii_counts()
        return self.statistics
    
    def get_performance_metrics(self) -> PerformanceMetrics:
        """
        Get the performance metrics object.
        
        Returns:
            PerformanceMetrics: The performance metrics tracker
        """
        return self.performance_metrics
        
    def _log_statistics(self):
        """Log current processing statistics."""
        stats = self.get_statistics()  # This will update unique PII counts
        
        # Print detailed PII value statistics in table format
        logger.info("\nDetailed PII Value Statistics:")
        # Print table header
        headers = ["PII Value", "Type", "Frequency"]
        row_format = "{:<50} {:<20} {:<10}"
        logger.info("\n" + row_format.format(*headers))
        logger.info("-" * 80)  # Table separator
        
        # Get frequencies for all PII values
        frequencies = self.detector.get_pii_value_frequencies()
        
        # Create a list of all entries for sorting
        all_entries = []
        for pii_type, value_freqs in frequencies.items():
            for value, freq in value_freqs.items():
                all_entries.append((value, pii_type, freq))
        
        # Sort by frequency (descending), then PII type, then value
        for value, pii_type, freq in sorted(all_entries, key=lambda x: (-x[2], x[1], x[0])):
            logger.info(row_format.format(value, pii_type, freq))
        
        logger.info("-" * 80)  # Table separator

        logger.info(f"Total lines processed: {stats['total_lines']}")
        logger.info(f"PII instances found: {stats['pii_found']}")
        logger.info("PII types found:")
        for pii_type, count in stats['pii_types'].items():
            logger.info(f"  {pii_type}: {count} occurrences, {stats['unique_pii_counts'].get(pii_type, 0)} unique values")
