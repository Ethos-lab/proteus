"""
Server-side log processor for reading processed_logs and extracting/encrypting/decrypting PII.
"""
import os
import re
import json
from datetime import datetime

from typing import List, Dict, Any
import logging
from dotenv import load_dotenv
import base64

from server.decryptor import LogDecryptor
from utils.performance_metrics import PerformanceMetrics

logger = logging.getLogger("server.log_processor")

# load DEBUG from .env file
load_dotenv()
DEBUG = os.getenv("DEBUG", "False").lower() == "true"

class ServerLogProcessor:
    """Processes logs, extracts <PII ...>...</PII> elements, and prepares for decryption."""
    
    PII_PATTERN = re.compile(r'<PII type="([^"]+)">([^<]+)</PII>')
    PII_CACHE_FILE = "server/pii_cache.json"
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
    def cache_pii(cls, pii_type: str, pii_value: str):
        cls._load_pii_cache()
        if cls._pii_cache is None:
            cls._pii_cache = {}
        if pii_type not in cls._pii_cache:
            cls._pii_cache[pii_type] = []
        if pii_value not in cls._pii_cache[pii_type]:
            cls._pii_cache[pii_type].append(pii_value)
            cls._cache_dirty = True

    def __init__(self, root_key: bytes, chain_key: bytes, last_date: str):
        """
        Intialize the log processor.
        """
        # Clear the PII cache file at initialization
        with open(self.PII_CACHE_FILE, 'w') as f:
            json.dump({}, f)
        self._pii_cache = {}
        self._cache_dirty = False
        # If chain_key and root_key are base64 strings, decode them:
        root_key = base64.b64decode(root_key) if isinstance(root_key, str) else root_key
        chain_key = base64.b64decode(chain_key) if isinstance(chain_key, str) else chain_key
        
        self.decryptor = LogDecryptor(root_key, chain_key, last_date)     
        self.statistics = {
            'total_lines': 0,
            'pii_found': 0,
            'pii_types': {},
            'unique_pii_counts': {},
            'unique_pii_values': {}  
        }
        # Initialize performance metrics
        self.performance_metrics = PerformanceMetrics("server")
        logger.info("Initialized ServerLogProcessor with performance metrics")
    
    def extract_date_from_line(self, line: str):
        date_pattern = re.compile(r'(\d{2}-\d{2}) \d{2}:\d{2}:\d{2}\.\d{3}')
        match = date_pattern.search(line)
        if match:
            # Extract MM-DD and assume current year (or a default year like 2022)
            mm_dd = match.group(1)
            # For this project, we'll assume year 2022, assuming the source db
            date_str = f"2022-{mm_dd}"
            return datetime.strptime(date_str, '%Y-%m-%d')
        return None

    def process_line(self, line: str, line_number: int = 0) -> str:
        """
        Extract all PII elements from a log line.
        Returns a list of dicts with type and encrypted value.
        """
        original_line = line
        self.statistics['total_lines'] += 1
        logger = logging.getLogger("server.log_processor")
        
        # Start timing the entire line processing
        with self.performance_metrics.time_operation("total_line_processing", line_number):
            
            # Extract PII patterns
            with self.performance_metrics.time_operation("pii_extraction", line_number):
                matches = list(self.PII_PATTERN.finditer(line))

            if not matches: 
                # no PII encrypted value, so skip
                return line
            
            # Extract date for key derivation
            with self.performance_metrics.time_operation("date_extraction", line_number):
                date = self.extract_date_from_line(line)
                # Skip lines that do not have a date
                if not date: 
                    return line
            
            # Get key for the date
            with self.performance_metrics.time_operation("key_derivation", line_number, date=date.strftime('%Y-%m-%d') if date else None):
                key = self.decryptor.get_key_for_date(date) # type: ignore
            
            # Sort matches by start index descending to avoid overlap when replacing
            matches_sorted = sorted(matches, key=lambda m: m.start(), reverse=True)
            modified_line = line
            for match in matches_sorted:
                pii_type, enc_value = match.group(1), match.group(2)
                self.statistics['pii_found'] += 1
                self.statistics['pii_types'][pii_type] = self.statistics['pii_types'].get(pii_type, 0) + 1
                decrypted_value = None
                # Decrypt the PII value
                with self.performance_metrics.time_operation("decryption", line_number, pii_type=pii_type):
                    try:
                        decrypted_value = self.decryptor.decrypt_string(enc_value, key)
                        if DEBUG:
                            logger.debug(f"PII detected: type={pii_type}, ciphertext={enc_value}, plaintext={decrypted_value}")
                        # Record unique pii value and its type
                        if decrypted_value is not None and decrypted_value != '<DECRYPTION_FAILED>':
                            if pii_type not in self.statistics['unique_pii_values']:
                                self.statistics['unique_pii_values'][pii_type] = {}
                            self.statistics['unique_pii_values'][pii_type][decrypted_value] = self.statistics['unique_pii_values'][pii_type].get(decrypted_value, 0) + 1
                            
                            # Cache the decrypted PII value
                            self.cache_pii(pii_type, decrypted_value)
                        
                        # Record PII-specific size metrics
                        self.performance_metrics.record_pii_size_metrics(
                            enc_value, decrypted_value, pii_type, "decryption"
                        )
                    except Exception as e:
                        logger.error(f"Decryption failed for PII type={pii_type}, ciphertext={enc_value}: {e} for date {date}")
                        decrypted_value = '<DECRYPTION_FAILED>'
                start, end = match.span()
                modified_line = modified_line[:start] + decrypted_value + modified_line[end:]
            # Record overall line size metrics
            pii_count = len(matches)
            first_pii_type = matches[0].group(1) if matches else None
            self.performance_metrics.record_space_metrics(
                line_number, original_line, modified_line, first_pii_type, pii_count
            )
            return modified_line


    def read_log(self, input_path: str, output_path: str):
        """
        Process an entire log file, streaming and extracting and decrypting PII.
        """
        logger.info(f"Starting to process file: {input_path}")
        logger.debug(f"Output will be written to: {output_path}")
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
                        continue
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
        stats = self.get_statistics()
        logger = logging.getLogger("server.log_processor")
        logger.info("\nDetailed PII Value Statistics:")
        headers = ["PII Value", "Type", "Frequency"]
        row_format = "{:<50} {:<20} {:<10}"
        logger.info("\n" + row_format.format(*headers))
        logger.info("-" * 80)
        # Use new unique_pii_values dict for frequencies
        all_entries = []
        unique_pii_values = stats.get('unique_pii_values', {})
        for pii_type, value_freqs in unique_pii_values.items():
            for value, freq in value_freqs.items():
                all_entries.append((value, pii_type, freq))
        for value, pii_type, freq in sorted(all_entries, key=lambda x: (-x[2], x[1], x[0])):
            logger.info(row_format.format(value, pii_type, freq))
        logger.info("-" * 80)
        logger.info(f"Total lines processed: {stats['total_lines']}")
        logger.info(f"PII instances found: {stats['pii_found']}")
        logger.info("PII types found:")
        for pii_type, count in stats['pii_types'].items():
            logger.info(f"  {pii_type}: {count} occurrences, {len(unique_pii_values.get(pii_type, {}))} unique values")
