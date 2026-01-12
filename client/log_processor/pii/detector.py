"""PII detection functionality."""

from typing import Optional, Tuple, Dict, Counter
from datetime import datetime
import re
from collections import defaultdict, Counter

from .patterns import PII_PATTERNS

class PIIDetector:
    """Detects PII in log statements."""
    
    def __init__(self):
        """Initialize the PII detector."""
        self.date_pattern = re.compile(r'(\d{2}-\d{2}) \d{2}:\d{2}:\d{2}\.\d{3}')
        # Dictionary to store PII values and their frequencies by type
        self.pii_values: Dict[str, Counter] = defaultdict(Counter)

    def _track_pii_value(self, pii_type: str, value: str) -> None:
        """
        Track a PII value and increment its frequency.
        
        Args:
            pii_type: Type of PII detected
            value: The PII value found
        """
        self.pii_values[pii_type][value] += 1

    def get_unique_pii_counts(self) -> Dict[str, int]:
        """
        Get the count of unique PII values by type.
        
        Returns:
            Dictionary with PII types as keys and count of unique values as values
        """
        return {pii_type: len(counter) for pii_type, counter in self.pii_values.items()}

    def get_pii_value_frequencies(self) -> Dict[str, Dict[str, int]]:
        """
        Get all PII values and their frequencies by type.
        
        Returns:
            Dictionary with PII types as keys and dictionaries of value:frequency pairs as values
        """
        return {pii_type: dict(counter) for pii_type, counter in self.pii_values.items()}

    def extract_date(self, log_line: str) -> Optional[datetime]:
        """
        Extract date from log line.
        
        Args:
            log_line: The log line to extract date from
            
        Returns:
            datetime object if date found, None otherwise
        """
        match = self.date_pattern.search(log_line)
        if match:
            # Extract MM-DD and assume current year (or a default year like 2022)
            mm_dd = match.group(1)
            # For this project, we'll assume year 2022 based on the ratchet state
            date_str = f"2022-{mm_dd}"
            return datetime.strptime(date_str, '%Y-%m-%d')
        return None

    def find_pii(self, log_line: str) -> Optional[list[Tuple[str, int, int, str]]]:
        """
        Find all PII in log line.
        
        Args:
            log_line: The log line to search for PII
            
        Returns:
            List of Tuple(pii_type, start_pos, end_pos, matched_value) or None
        """
        results = []
        for pii_type, pattern in PII_PATTERNS.items():
            for match in pattern.finditer(log_line):
                result = (pii_type, match.start(), match.end(), match.group())
                self._track_pii_value(pii_type, match.group())
                results.append(result)
        return results if results else None
