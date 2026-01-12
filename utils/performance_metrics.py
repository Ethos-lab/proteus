#!/usr/bin/env python3
"""
Performance measurement utilities for the privacy filter system.
Handles timing measurements and space complexity analysis using streaming statistics.
"""

import time
import os
import json
from typing import Dict, List, Any, Optional
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from collections import defaultdict


class StreamingStatistics:
    """Helper class for computing statistics incrementally without storing raw data."""
    
    def __init__(self):
        self.count = 0
        self.sum = 0.0
        self.sum_squares = 0.0
        self.min_val = float('inf')
        self.max_val = float('-inf')
        self._median_values = []  # Only keep for median calculation, cleared periodically
        
    def add_measurement(self, value: float):
        """Add a new measurement and update running statistics."""
        self.count += 1
        self.sum += value
        self.sum_squares += value * value
        self.min_val = min(self.min_val, value)
        self.max_val = max(self.max_val, value)
        
        # Keep values for median calculation, but limit memory usage
        self._median_values.append(value)
        if len(self._median_values) > 10000:  # Limit memory usage
            # Keep a sample for median approximation
            self._median_values = sorted(self._median_values)[::10]  # Keep every 10th value
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get computed statistics."""
        if self.count == 0:
            return {}
        
        mean = self.sum / self.count
        median = sorted(self._median_values)[len(self._median_values) // 2] if self._median_values else mean
        
        return {
            'count': self.count,
            'total_seconds': self.sum,
            'average_seconds': mean,
            'min_seconds': self.min_val if self.min_val != float('inf') else 0.0,
            'max_seconds': self.max_val if self.max_val != float('-inf') else 0.0,
            'median_seconds': median
        }


class PerformanceMetrics:
    """
    Handles performance measurements for log processing operations.
    Tracks time complexity and space complexity metrics using streaming statistics.
    """
    
    def __init__(self, measurement_type: str = "client"):
        """
        Initialize performance metrics tracker.
        
        Args:
            measurement_type: Either "client" or "server" to distinguish metrics
        """
        self.measurement_type = measurement_type
        self.total_processing_start: Optional[float] = None
        self.total_lines_processed = 0
        
        # Check if we're in test mode to decide whether to store raw data
        self.test_mode = os.getenv('TEST', 'false').lower() == 'true'
        
        # Streaming statistics for timing data
        self.timing_stats = defaultdict(StreamingStatistics)
        
        # Streaming statistics for space data
        self.line_level_stats = {
            'total_lines': 0,
            'total_size_increase_bytes': 0,
            'size_increase_sum_squares': 0.0,
            'size_ratio_sum': 0.0,
            'max_size_increase_bytes': float('-inf'),
            'min_size_increase_bytes': float('inf')
        }
        
        # PII-level streaming stats
        self.pii_level_stats = defaultdict(lambda: {
            'count': 0,
            'total_size_increase_bytes': 0,
            'size_increase_sum': 0.0,
            'size_ratio_sum': 0.0
        })
        
        # File-level data (small amount, safe to keep in memory)
        self.file_size_data: List[Dict[str, Any]] = []
        
        # Raw data files for test mode
        self.raw_timing_file = None
        self.raw_space_file = None
        
        if self.test_mode:
            # Create raw data files for test mode
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            os.makedirs("exported_data/metrics/raw", exist_ok=True)
            self.raw_timing_file = open(f"exported_data/metrics/raw/{measurement_type}_raw_timing_{timestamp}.jsonl", 'w')
            self.raw_space_file = open(f"exported_data/metrics/raw/{measurement_type}_raw_space_{timestamp}.jsonl", 'w')
        
    def __del__(self):
        """Clean up file handles."""
        if self.raw_timing_file:
            self.raw_timing_file.close()
        if self.raw_space_file:
            self.raw_space_file.close()
        
    def start_total_processing(self) -> None:
        """Start timing for total processing session."""
        self.total_processing_start = time.perf_counter()
        
    def end_total_processing(self) -> float:
        """
        End timing for total processing session.
        
        Returns:
            float: Total processing time in seconds
        """
        if self.total_processing_start is None:
            return 0.0
        return time.perf_counter() - self.total_processing_start
    
    @contextmanager
    def time_operation(self, operation_name: str, line_number: int = 0, **kwargs):
        """
        Context manager for timing operations.
        
        Args:
            operation_name: Name of the operation being timed
            line_number: Line number being processed
            **kwargs: Additional metadata to store with timing
        """
        start_time = time.perf_counter()
        try:
            yield
        finally:
            end_time = time.perf_counter()
            duration = end_time - start_time
            
            # Update streaming statistics
            self.timing_stats[operation_name].add_measurement(duration)
            
            # Write raw data to file in test mode
            if self.test_mode and self.raw_timing_file:
                timing_entry = {
                    'operation': operation_name,
                    'line_number': line_number,
                    'duration_seconds': duration,
                    'timestamp': time.time(),
                    **kwargs
                }
                self.raw_timing_file.write(json.dumps(timing_entry) + '\n')
                self.raw_timing_file.flush()  # Ensure data is written
    
    def record_space_metrics(self, 
                           line_number: int,
                           original_text: str, 
                           processed_text: str,
                           pii_type: Optional[str] = None,
                           pii_count: int = 0) -> None:
        """
        Record space complexity metrics for a processed line.
        
        Args:
            line_number: Line number being processed
            original_text: Original line text
            processed_text: Processed line text (with PII encrypted/decrypted)
            pii_type: Type of PII found (if any)
            pii_count: Number of PII instances in this line
        """
        original_size = len(original_text.encode('utf-8'))
        processed_size = len(processed_text.encode('utf-8'))
        size_difference = processed_size - original_size
        size_ratio = processed_size / original_size if original_size > 0 else 1.0
        
        # Update line-level streaming statistics
        self.line_level_stats['total_lines'] += 1
        self.line_level_stats['total_size_increase_bytes'] += size_difference
        self.line_level_stats['size_increase_sum_squares'] += size_difference * size_difference
        self.line_level_stats['size_ratio_sum'] += size_ratio
        self.line_level_stats['max_size_increase_bytes'] = max(
            self.line_level_stats['max_size_increase_bytes'], size_difference)
        self.line_level_stats['min_size_increase_bytes'] = min(
            self.line_level_stats['min_size_increase_bytes'], size_difference)
        
        # Write raw data to file in test mode
        if self.test_mode and self.raw_space_file:
            space_entry = {
                'line_number': line_number,
                'original_size_bytes': original_size,
                'processed_size_bytes': processed_size,
                'size_difference_bytes': size_difference,
                'size_ratio': size_ratio,
                'pii_type': pii_type,
                'pii_count': pii_count,
                'timestamp': time.time()
            }
            self.raw_space_file.write(json.dumps(space_entry) + '\n')
            self.raw_space_file.flush()  # Ensure data is written
        
    def record_pii_size_metrics(self,
                              original_pii: str,
                              processed_pii: str,
                              pii_type: str,
                              operation: str) -> None:
        """
        Record size metrics specifically for PII transformations.
        
        Args:
            original_pii: Original PII value
            processed_pii: Encrypted/decrypted PII value
            pii_type: Type of PII
            operation: Either "encryption" or "decryption"
        """
        original_size = len(original_pii.encode('utf-8'))
        processed_size = len(processed_pii.encode('utf-8'))
        size_difference = processed_size - original_size
        size_ratio = processed_size / original_size if original_size > 0 else 1.0
        
        # Update PII-level streaming statistics
        pii_stats = self.pii_level_stats[pii_type]
        pii_stats['count'] += 1
        pii_stats['total_size_increase_bytes'] += size_difference
        pii_stats['size_increase_sum'] += size_difference
        pii_stats['size_ratio_sum'] += size_ratio
        
        # Write raw data to file in test mode
        if self.test_mode and self.raw_space_file:
            pii_entry = {
                'original_pii_size_bytes': original_size,
                'processed_pii_size_bytes': processed_size,
                'size_difference_bytes': size_difference,
                'size_ratio': size_ratio,
                'pii_type': pii_type,
                'operation': operation,
                'timestamp': time.time()
            }
            self.raw_space_file.write(json.dumps(pii_entry) + '\n')
            self.raw_space_file.flush()  # Ensure data is written
    
    def record_file_metrics(self, 
                          input_file: str, 
                          output_file: str,
                          lines_processed: int) -> None:
        """
        Record file-level size metrics.
        
        Args:
            input_file: Path to input file
            output_file: Path to output file
            lines_processed: Number of lines processed
        """
        try:
            input_size = os.path.getsize(input_file)
            output_size = os.path.getsize(output_file) if os.path.exists(output_file) else 0
            
            file_entry = {
                'input_file': input_file,
                'output_file': output_file,
                'input_size_bytes': input_size,
                'output_size_bytes': output_size,
                'size_difference_bytes': output_size - input_size,
                'size_ratio': output_size / input_size if input_size > 0 else 1.0,
                'lines_processed': lines_processed,
                'timestamp': time.time()
            }
            self.file_size_data.append(file_entry)
            
        except OSError as e:
            print(f"Warning: Could not get file size metrics for {input_file}: {e}")
    
    def get_timing_statistics(self) -> Dict[str, Any]:
        """
        Calculate timing statistics from streaming data.
        
        Returns:
            Dictionary with timing statistics
        """
        if not self.timing_stats:
            return {}
            
        stats = {}
        total_operations = 0
        total_time = 0.0
        
        # Get statistics for each operation
        for operation, streaming_stats in self.timing_stats.items():
            operation_stats = streaming_stats.get_statistics()
            if operation_stats:
                stats[operation] = operation_stats
                total_operations += operation_stats['count']
                total_time += operation_stats['total_seconds']
        
        # Overall statistics
        if total_operations > 0:
            stats['overall'] = {
                'total_operations': total_operations,
                'total_time_seconds': total_time,
                'average_time_per_operation': total_time / total_operations
            }
            
        return stats
    
    def get_space_statistics(self) -> Dict[str, Any]:
        """
        Calculate space complexity statistics from streaming data.
        
        Returns:
            Dictionary with space statistics
        """
        stats = {}
        
        # Line-level stats from streaming data
        if self.line_level_stats['total_lines'] > 0:
            total_lines = self.line_level_stats['total_lines']
            total_increase = self.line_level_stats['total_size_increase_bytes']
            ratio_sum = self.line_level_stats['size_ratio_sum']
            max_increase = self.line_level_stats['max_size_increase_bytes']
            min_increase = self.line_level_stats['min_size_increase_bytes']
            
            # Handle edge case where no measurements were taken
            if max_increase == float('-inf'):
                max_increase = 0
            if min_increase == float('inf'):
                min_increase = 0
            
            stats['line_level'] = {
                'total_lines': total_lines,
                'total_size_increase_bytes': total_increase,
                'average_size_increase_bytes': total_increase / total_lines,
                'average_size_ratio': ratio_sum / total_lines,
                'max_size_increase_bytes': max_increase,
                'min_size_increase_bytes': min_increase
            }
        
        # PII-level stats from streaming data
        if self.pii_level_stats:
            pii_stats = {}
            for pii_type, pii_data in self.pii_level_stats.items():
                if pii_data['count'] > 0:
                    pii_stats[pii_type] = {
                        'count': pii_data['count'],
                        'average_size_increase_bytes': pii_data['size_increase_sum'] / pii_data['count'],
                        'average_size_ratio': pii_data['size_ratio_sum'] / pii_data['count'],
                        'total_size_increase_bytes': pii_data['total_size_increase_bytes']
                    }
            
            if pii_stats:
                stats['pii_level'] = pii_stats
        
        return stats
    
    def get_file_statistics(self) -> Dict[str, Any]:
        """
        Calculate file-level statistics.
        
        Returns:
            Dictionary with file-level statistics
        """
        if not self.file_size_data:
            return {}
        
        total_input_size = sum(entry['input_size_bytes'] for entry in self.file_size_data)
        total_output_size = sum(entry['output_size_bytes'] for entry in self.file_size_data)
        total_lines = sum(entry['lines_processed'] for entry in self.file_size_data)
        
        return {
            'total_files_processed': len(self.file_size_data),
            'total_input_size_bytes': total_input_size,
            'total_output_size_bytes': total_output_size,
            'total_size_increase_bytes': total_output_size - total_input_size,
            'overall_size_ratio': total_output_size / total_input_size if total_input_size > 0 else 1.0,
            'total_lines_processed': total_lines,
            'files': self.file_size_data
        }
    
    def export_metrics(self, output_dir: str) -> None:
        """
        Export all metrics to JSON files.
        
        Args:
            output_dir: Directory to save metrics files
        """
        os.makedirs(output_dir, exist_ok=True)
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        
        # Export timing data
        timing_file = os.path.join(output_dir, f'{self.measurement_type}_timing_metrics_{timestamp}.json')
        with open(timing_file, 'w') as f:
            export_data = {
                'measurement_type': self.measurement_type,
                'timestamp': timestamp,
                'timing_statistics': self.get_timing_statistics()
            }
            
            # Only include raw data reference in test mode
            if self.test_mode:
                export_data['raw_data_file'] = f'raw/{self.measurement_type}_raw_timing_{timestamp}.jsonl'
            
            json.dump(export_data, f, indent=2)
        
        # Export space data
        space_file = os.path.join(output_dir, f'{self.measurement_type}_space_metrics_{timestamp}.json')
        with open(space_file, 'w') as f:
            export_data = {
                'measurement_type': self.measurement_type,
                'timestamp': timestamp,
                'space_statistics': self.get_space_statistics()
            }
            
            # Only include raw data reference in test mode
            if self.test_mode:
                export_data['raw_data_file'] = f'raw/{self.measurement_type}_raw_space_{timestamp}.jsonl'
            
            json.dump(export_data, f, indent=2)
        
        # Export file data
        file_file = os.path.join(output_dir, f'{self.measurement_type}_file_metrics_{timestamp}.json')
        with open(file_file, 'w') as f:
            json.dump({
                'measurement_type': self.measurement_type,
                'timestamp': timestamp,
                'file_statistics': self.get_file_statistics()
            }, f, indent=2)
        
        print(f"\n=== Performance Metrics Exported ===")
        print(f"Timing metrics: {timing_file}")
        print(f"Space metrics: {space_file}")
        print(f"File metrics: {file_file}")
        if self.test_mode:
            print(f"Raw data files created in: {output_dir}/raw/")
        print("=====================================\n")
    
    def print_summary(self) -> None:
        """Print a summary of performance metrics to console."""
        print(f"\n=== {self.measurement_type.upper()} PERFORMANCE SUMMARY ===")
        
        # Timing summary
        timing_stats = self.get_timing_statistics()
        if timing_stats:
            print("\nTIMING STATISTICS:")
            if 'overall' in timing_stats:
                overall = timing_stats['overall']
                print(f"  Total operations: {overall['total_operations']}")
                print(f"  Total time: {overall['total_time_seconds']:.4f} seconds")
                print(f"  Average time per operation: {overall['average_time_per_operation']:.6f} seconds")
            
            for operation, stats in timing_stats.items():
                if operation != 'overall':
                    print(f"  {operation}:")
                    print(f"    Count: {stats['count']}")
                    print(f"    Average: {stats['average_seconds']:.6f}s")
                    print(f"    Min: {stats['min_seconds']:.6f}s")
                    print(f"    Max: {stats['max_seconds']:.6f}s")
        
        # Space summary
        space_stats = self.get_space_statistics()
        if space_stats:
            print("\nSPACE STATISTICS:")
            if 'line_level' in space_stats:
                line_stats = space_stats['line_level']
                print(f"  Lines processed: {line_stats['total_lines']}")
                print(f"  Total size increase: {line_stats['total_size_increase_bytes']} bytes")
                print(f"  Average size increase per line: {line_stats['average_size_increase_bytes']:.2f} bytes")
                print(f"  Average size ratio: {line_stats['average_size_ratio']:.4f}")
            
            if 'pii_level' in space_stats:
                print("  PII-level metrics:")
                for pii_type, pii_stats in space_stats['pii_level'].items():
                    print(f"    {pii_type}: {pii_stats['count']} instances, avg increase: {pii_stats['average_size_increase_bytes']:.2f} bytes")
        
        # File summary
        file_stats = self.get_file_statistics()
        if file_stats:
            print("\nFILE STATISTICS:")
            print(f"  Files processed: {file_stats['total_files_processed']}")
            print(f"  Total input size: {file_stats['total_input_size_bytes']} bytes")
            print(f"  Total output size: {file_stats['total_output_size_bytes']} bytes")
            print(f"  Overall size ratio: {file_stats['overall_size_ratio']:.4f}")
        
        print("=" * 50)
