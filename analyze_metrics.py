#!/usr/bin/env python3
"""
Simple performance metrics summary utility.
Reads JSON metrics files and computes overall averages for timing, space, and file measurements.
"""

import json
import os
from pathlib import Path
from typing import Dict, Any, Optional
import argparse


def format_bytes(bytes_value: int) -> str:
    """Convert bytes to human-readable format."""
    if bytes_value == 0:
        return "0 bytes"
    
    abs_bytes = abs(bytes_value)
    sign = "-" if bytes_value < 0 else ""
    
    if abs_bytes < 1024:
        return f"{sign}{abs_bytes} bytes"
    elif abs_bytes < 1024 * 1024:
        return f"{sign}{abs_bytes/1024:.2f} KB"
    elif abs_bytes < 1024 * 1024 * 1024:
        return f"{sign}{abs_bytes/(1024*1024):.2f} MB"
    else:
        return f"{sign}{abs_bytes/(1024*1024*1024):.2f} GB"


def load_latest_metrics(metrics_dir: str) -> Dict[str, Dict]:
    """Load the latest client and server metrics files."""
    metrics_path = Path(metrics_dir)
    
    if not metrics_path.exists():
        print(f"Metrics directory {metrics_dir} does not exist")
        return {"client": {}, "server": {}}
    
    metrics = {"client": {}, "server": {}}
    
    # Load client metrics files
    client_timing_files = list(metrics_path.glob("client_timing_metrics_*.json"))
    client_space_files = list(metrics_path.glob("client_space_metrics_*.json"))
    client_file_files = list(metrics_path.glob("client_file_metrics_*.json"))
    
    if client_timing_files:
        latest_client_timing = max(client_timing_files, key=lambda x: x.stat().st_mtime)
        print(f"Loading client timing metrics: {latest_client_timing.name}")
        with open(latest_client_timing) as f:
            metrics["client"]["timing_statistics"] = json.load(f).get("timing_statistics", {})
    
    if client_space_files:
        latest_client_space = max(client_space_files, key=lambda x: x.stat().st_mtime)
        print(f"Loading client space metrics: {latest_client_space.name}")
        with open(latest_client_space) as f:
            metrics["client"]["space_statistics"] = json.load(f).get("space_statistics", {})
    
    if client_file_files:
        latest_client_file = max(client_file_files, key=lambda x: x.stat().st_mtime)
        print(f"Loading client file metrics: {latest_client_file.name}")
        with open(latest_client_file) as f:
            metrics["client"]["file_statistics"] = json.load(f).get("file_statistics", {})
    
    # Load server metrics files
    server_timing_files = list(metrics_path.glob("server_timing_metrics_*.json"))
    server_space_files = list(metrics_path.glob("server_space_metrics_*.json"))
    server_file_files = list(metrics_path.glob("server_file_metrics_*.json"))
    
    if server_timing_files:
        latest_server_timing = max(server_timing_files, key=lambda x: x.stat().st_mtime)
        print(f"Loading server timing metrics: {latest_server_timing.name}")
        with open(latest_server_timing) as f:
            metrics["server"]["timing_statistics"] = json.load(f).get("timing_statistics", {})
    
    if server_space_files:
        latest_server_space = max(server_space_files, key=lambda x: x.stat().st_mtime)
        print(f"Loading server space metrics: {latest_server_space.name}")
        with open(latest_server_space) as f:
            metrics["server"]["space_statistics"] = json.load(f).get("space_statistics", {})
    
    if server_file_files:
        latest_server_file = max(server_file_files, key=lambda x: x.stat().st_mtime)
        print(f"Loading server file metrics: {latest_server_file.name}")
        with open(latest_server_file) as f:
            metrics["server"]["file_statistics"] = json.load(f).get("file_statistics", {})
    
    return metrics


def summarize_timing_metrics(metrics: Dict[str, Any], side: str) -> None:
    """Print timing metrics summary."""
    if 'timing_statistics' not in metrics:
        print(f"  No timing statistics available for {side}")
        return
    
    timing_stats = metrics['timing_statistics']
    
    # Print all timing statistics
    for operation, stats in sorted(timing_stats.items()):
        if operation == 'overall':
            print(f"  Overall Performance:")
            print(f"    Total operations: {stats['total_operations']:,}")
            print(f"    Total time: {stats['total_time_seconds']:.4f}s")
            print(f"    Average time per operation: {stats['average_time_per_operation']:.6f}s")
        else:
            print(f"  {operation.replace('_', ' ').title()}:")
            print(f"    Count: {stats['count']:,}")
            print(f"    Total seconds: {stats['total_seconds']:.6f}s")
            print(f"    Average seconds: {stats['average_seconds']:.6f}s")
            print(f"    Min seconds: {stats['min_seconds']:.6f}s")
            print(f"    Max seconds: {stats['max_seconds']:.6f}s")
            print(f"    Median seconds: {stats['median_seconds']:.6f}s")


def summarize_space_metrics(metrics: Dict[str, Any], side: str) -> None:
    """Print space metrics summary."""
    if 'space_statistics' not in metrics:
        print(f"  No space statistics available for {side}")
        return
    
    space_stats = metrics['space_statistics']
    
    # Line-level statistics
    if 'line_level' in space_stats:
        line_stats = space_stats['line_level']
        print(f"  Line-level Statistics:")
        print(f"    Total lines: {line_stats['total_lines']:,}")
        print(f"    Total size increase bytes: {line_stats['total_size_increase_bytes']:,} ({format_bytes(line_stats['total_size_increase_bytes'])})")
        print(f"    Average size increase bytes: {line_stats['average_size_increase_bytes']:.6f}")
        print(f"    Average size ratio: {line_stats['average_size_ratio']:.6f}")
        print(f"    Max size increase bytes: {line_stats['max_size_increase_bytes']} ({format_bytes(line_stats['max_size_increase_bytes'])})")
        print(f"    Min size increase bytes: {line_stats['min_size_increase_bytes']} ({format_bytes(line_stats['min_size_increase_bytes'])})")
    
    # PII-level statistics
    if 'pii_level' in space_stats:
        print(f"  PII-level Statistics:")
        total_pii = sum(stats['count'] for stats in space_stats['pii_level'].values())
        print(f"    Total PII instances: {total_pii:,}")
        
        for pii_type, pii_stats in sorted(space_stats['pii_level'].items()):
            print(f"    {pii_type.title()}:")
            print(f"      Count: {pii_stats['count']:,}")
            print(f"      Average size increase bytes: {pii_stats['average_size_increase_bytes']:.6f}")
            print(f"      Average size ratio: {pii_stats['average_size_ratio']:.6f}")
            print(f"      Total size increase bytes: {pii_stats['total_size_increase_bytes']:,} ({format_bytes(pii_stats['total_size_increase_bytes'])})")


def summarize_file_metrics(metrics: Dict[str, Any], side: str) -> None:
    """Print file metrics summary."""
    if 'file_statistics' not in metrics:
        print(f"  No file statistics available for {side}")
        return
    
    file_stats = metrics['file_statistics']
    print(f"  File Statistics:")
    print(f"    Total files processed: {file_stats['total_files_processed']}")
    print(f"    Total input size bytes: {file_stats['total_input_size_bytes']:,} ({format_bytes(file_stats['total_input_size_bytes'])})")
    print(f"    Total output size bytes: {file_stats['total_output_size_bytes']:,} ({format_bytes(file_stats['total_output_size_bytes'])})")
    print(f"    Total size increase bytes: {file_stats['total_size_increase_bytes']:,} ({format_bytes(file_stats['total_size_increase_bytes'])})")
    print(f"    Overall size ratio: {file_stats['overall_size_ratio']:.6f}")
    print(f"    Total lines processed: {file_stats['total_lines_processed']:,}")
    
    # Individual file details
    if 'files' in file_stats and file_stats['files']:
        print(f"  Individual Files:")
        for i, file_info in enumerate(file_stats['files'], 1):
            print(f"    File {i}:")
            print(f"      Input file: {file_info['input_file']}")
            print(f"      Output file: {file_info['output_file']}")
            print(f"      Input size bytes: {file_info['input_size_bytes']:,} ({format_bytes(file_info['input_size_bytes'])})")
            print(f"      Output size bytes: {file_info['output_size_bytes']:,} ({format_bytes(file_info['output_size_bytes'])})")
            print(f"      Size difference bytes: {file_info['size_difference_bytes']:,} ({format_bytes(file_info['size_difference_bytes'])})")
            print(f"      Size ratio: {file_info['size_ratio']:.6f}")
            print(f"      Lines processed: {file_info['lines_processed']:,}")
            print(f"      Timestamp: {file_info['timestamp']}")


def generate_summary_report(metrics: Dict[str, Dict], output_file: str) -> None:
    """Generate a comprehensive summary report file."""
    
    with open(output_file, 'w') as f:
        f.write("Performance Metrics Summary Report\n")
        f.write("=" * 40 + "\n\n")
        
        # Client summary
        if metrics["client"]:
            f.write("CLIENT METRICS SUMMARY\n")
            f.write("-" * 25 + "\n\n")
            
            # Timing statistics
            if 'timing_statistics' in metrics["client"]:
                f.write("TIMING STATISTICS:\n")
                timing_stats = metrics["client"]['timing_statistics']
                
                for operation, stats in sorted(timing_stats.items()):
                    if operation == 'overall':
                        f.write(f"Overall Performance:\n")
                        f.write(f"  Total operations: {stats['total_operations']:,}\n")
                        f.write(f"  Total time: {stats['total_time_seconds']:.6f}s\n")
                        f.write(f"  Average time per operation: {stats['average_time_per_operation']:.6f}s\n\n")
                    else:
                        f.write(f"{operation.replace('_', ' ').title()}:\n")
                        f.write(f"  Count: {stats['count']:,}\n")
                        f.write(f"  Total seconds: {stats['total_seconds']:.6f}s\n")
                        f.write(f"  Average seconds: {stats['average_seconds']:.6f}s\n")
                        f.write(f"  Min seconds: {stats['min_seconds']:.6f}s\n")
                        f.write(f"  Max seconds: {stats['max_seconds']:.6f}s\n")
                        f.write(f"  Median seconds: {stats['median_seconds']:.6f}s\n\n")
            
            # Space statistics
            if 'space_statistics' in metrics["client"]:
                f.write("SPACE STATISTICS:\n")
                space_stats = metrics["client"]['space_statistics']
                
                if 'line_level' in space_stats:
                    line_stats = space_stats['line_level']
                    f.write(f"Line-level Statistics:\n")
                    f.write(f"  Total lines: {line_stats['total_lines']:,}\n")
                    f.write(f"  Total size increase bytes: {line_stats['total_size_increase_bytes']:,} ({format_bytes(line_stats['total_size_increase_bytes'])})\n")
                    f.write(f"  Average size increase bytes: {line_stats['average_size_increase_bytes']:.6f}\n")
                    f.write(f"  Average size ratio: {line_stats['average_size_ratio']:.6f}\n")
                    f.write(f"  Max size increase bytes: {line_stats['max_size_increase_bytes']} ({format_bytes(line_stats['max_size_increase_bytes'])})\n")
                    f.write(f"  Min size increase bytes: {line_stats['min_size_increase_bytes']} ({format_bytes(line_stats['min_size_increase_bytes'])})\n\n")
                
                if 'pii_level' in space_stats:
                    f.write(f"PII-level Statistics:\n")
                    total_pii = sum(stats['count'] for stats in space_stats['pii_level'].values())
                    f.write(f"  Total PII instances: {total_pii:,}\n\n")
                    
                    for pii_type, pii_stats in sorted(space_stats['pii_level'].items()):
                        f.write(f"  {pii_type.title()}:\n")
                        f.write(f"    Count: {pii_stats['count']:,}\n")
                        f.write(f"    Average size increase bytes: {pii_stats['average_size_increase_bytes']:.6f}\n")
                        f.write(f"    Average size ratio: {pii_stats['average_size_ratio']:.6f}\n")
                        f.write(f"    Total size increase bytes: {pii_stats['total_size_increase_bytes']:,} ({format_bytes(pii_stats['total_size_increase_bytes'])})\n\n")
            
            # File statistics
            if 'file_statistics' in metrics["client"]:
                f.write("FILE STATISTICS:\n")
                file_stats = metrics["client"]['file_statistics']
                f.write(f"  Total files processed: {file_stats['total_files_processed']}\n")
                f.write(f"  Total input size bytes: {file_stats['total_input_size_bytes']:,} ({format_bytes(file_stats['total_input_size_bytes'])})\n")
                f.write(f"  Total output size bytes: {file_stats['total_output_size_bytes']:,} ({format_bytes(file_stats['total_output_size_bytes'])})\n")
                f.write(f"  Total size increase bytes: {file_stats['total_size_increase_bytes']:,} ({format_bytes(file_stats['total_size_increase_bytes'])})\n")
                f.write(f"  Overall size ratio: {file_stats['overall_size_ratio']:.6f}\n")
                f.write(f"  Total lines processed: {file_stats['total_lines_processed']:,}\n\n")
                
                if 'files' in file_stats and file_stats['files']:
                    f.write(f"Individual Files:\n")
                    for i, file_info in enumerate(file_stats['files'], 1):
                        f.write(f"  File {i}:\n")
                        f.write(f"    Input file: {file_info['input_file']}\n")
                        f.write(f"    Output file: {file_info['output_file']}\n")
                        f.write(f"    Input size bytes: {file_info['input_size_bytes']:,} ({format_bytes(file_info['input_size_bytes'])})\n")
                        f.write(f"    Output size bytes: {file_info['output_size_bytes']:,} ({format_bytes(file_info['output_size_bytes'])})\n")
                        f.write(f"    Size difference bytes: {file_info['size_difference_bytes']:,} ({format_bytes(file_info['size_difference_bytes'])})\n")
                        f.write(f"    Size ratio: {file_info['size_ratio']:.6f}\n")
                        f.write(f"    Lines processed: {file_info['lines_processed']:,}\n")
                        f.write(f"    Timestamp: {file_info['timestamp']}\n\n")
            
            f.write("\n")
        
        # Server summary
        if metrics["server"]:
            f.write("SERVER METRICS SUMMARY\n")
            f.write("-" * 25 + "\n\n")
            
            # Timing statistics
            if 'timing_statistics' in metrics["server"]:
                f.write("TIMING STATISTICS:\n")
                timing_stats = metrics["server"]['timing_statistics']
                
                for operation, stats in sorted(timing_stats.items()):
                    if operation == 'overall':
                        f.write(f"Overall Performance:\n")
                        f.write(f"  Total operations: {stats['total_operations']:,}\n")
                        f.write(f"  Total time: {stats['total_time_seconds']:.6f}s\n")
                        f.write(f"  Average time per operation: {stats['average_time_per_operation']:.6f}s\n\n")
                    else:
                        f.write(f"{operation.replace('_', ' ').title()}:\n")
                        f.write(f"  Count: {stats['count']:,}\n")
                        f.write(f"  Total seconds: {stats['total_seconds']:.6f}s\n")
                        f.write(f"  Average seconds: {stats['average_seconds']:.6f}s\n")
                        f.write(f"  Min seconds: {stats['min_seconds']:.6f}s\n")
                        f.write(f"  Max seconds: {stats['max_seconds']:.6f}s\n")
                        f.write(f"  Median seconds: {stats['median_seconds']:.6f}s\n\n")
            
            # File statistics
            if 'file_statistics' in metrics["server"]:
                f.write("FILE STATISTICS:\n")
                file_stats = metrics["server"]['file_statistics']
                f.write(f"  Total files processed: {file_stats['total_files_processed']}\n")
                f.write(f"  Total input size bytes: {file_stats['total_input_size_bytes']:,} ({format_bytes(file_stats['total_input_size_bytes'])})\n")
                f.write(f"  Total output size bytes: {file_stats['total_output_size_bytes']:,} ({format_bytes(file_stats['total_output_size_bytes'])})\n")
                f.write(f"  Total size increase bytes: {file_stats['total_size_increase_bytes']:,} ({format_bytes(file_stats['total_size_increase_bytes'])})\n")
                f.write(f"  Overall size ratio: {file_stats['overall_size_ratio']:.6f}\n")
                f.write(f"  Total lines processed: {file_stats['total_lines_processed']:,}\n\n")
                
                if 'files' in file_stats and file_stats['files']:
                    f.write(f"Individual Files:\n")
                    for i, file_info in enumerate(file_stats['files'], 1):
                        f.write(f"  File {i}:\n")
                        f.write(f"    Input file: {file_info['input_file']}\n")
                        f.write(f"    Output file: {file_info['output_file']}\n")
                        f.write(f"    Input size bytes: {file_info['input_size_bytes']:,} ({format_bytes(file_info['input_size_bytes'])})\n")
                        f.write(f"    Output size bytes: {file_info['output_size_bytes']:,} ({format_bytes(file_info['output_size_bytes'])})\n")
                        f.write(f"    Size difference bytes: {file_info['size_difference_bytes']:,} ({format_bytes(file_info['size_difference_bytes'])})\n")
                        f.write(f"    Size ratio: {file_info['size_ratio']:.6f}\n")
                        f.write(f"    Lines processed: {file_info['lines_processed']:,}\n")
                        f.write(f"    Timestamp: {file_info['timestamp']}\n\n")


def compare_client_server_file_sizes(client_logs_dir: str, server_logs_dir: str, output_file: str) -> None:
    """Compare file sizes between client/logs/ (pre-encryption) and server/decrypted_logs/ (post-decryption)."""
    client_logs = {}
    server_logs = {}
    # Collect client log file sizes
    for root, _, files in os.walk(client_logs_dir):
        for file in files:
            if file.endswith('.log'):
                rel_path = os.path.relpath(os.path.join(root, file), client_logs_dir)
                client_logs[rel_path] = os.path.getsize(os.path.join(root, file))
    # Collect server log file sizes
    for root, _, files in os.walk(server_logs_dir):
        for file in files:
            if file.endswith('.log'):
                rel_path = os.path.relpath(os.path.join(root, file), server_logs_dir)
                server_logs[rel_path] = os.path.getsize(os.path.join(root, file))
    # Prepare output
    lines = []
    lines.append("\n=== Client vs Server File Size Comparison ===")
    lines.append(f"{'File':<50} {'Client Size':>15} {'Server Size':>15} {'Diff':>15} {'Ratio':>10}")
    lines.append("-" * 100)
    all_files = set(client_logs.keys()) | set(server_logs.keys())
    for rel_path in sorted(all_files):
        c_size = client_logs.get(rel_path, 0)
        s_size = server_logs.get(rel_path, 0)
        diff = s_size - c_size
        ratio = (s_size / c_size) if c_size > 0 else 0.0
        lines.append(f"{rel_path:<50} {c_size:>15,} {s_size:>15,} {diff:>15,} {ratio:>10.4f}")
    lines.append("-" * 100)
    total_client = sum(client_logs.values())
    total_server = sum(server_logs.values())
    total_diff = total_server - total_client
    total_ratio = (total_server / total_client) if total_client > 0 else 0.0
    lines.append(f"{'TOTAL':<50} {total_client:>15,} {total_server:>15,} {total_diff:>15,} {total_ratio:>10.4f}")
    lines.append("===========================================\n")
    output = '\n'.join(lines)
    if output_file:
        with open(output_file, 'a') as f:
            f.write(output + '\n')
    else:
        print(output)


def compare_pii_caches(client_cache_path: str, server_cache_path: str, output_file: Optional[str]) -> None:
    """Compare client and server PII caches to validate successful decryption (hash-only comparison)."""
    with open(client_cache_path, 'r') as f:
        client_cache = json.load(f)
    with open(server_cache_path, 'r') as f:
        server_cache = json.load(f)
    lines = []
    lines.append("\n=== Client vs Server PII Cache Hash Comparison ===")
    all_categories = set(client_cache.keys()) | set(server_cache.keys())
    total_client = 0
    total_server = 0
    total_matched = 0
    for category in sorted(all_categories):
        client_entries = client_cache.get(category, [])
        server_entries = server_cache.get(category, [])
        # Extract hash keys from client (list of dicts)
        client_hashes = set()
        for d in client_entries:
            if isinstance(d, dict):
                client_hashes.update(d.keys())
        # Extract hash keys from server (list of dicts or list of hashes)
        server_hashes = set()
        for d in server_entries:
            if isinstance(d, dict):
                server_hashes.update(d.keys())
            elif isinstance(d, str):
                server_hashes.add(d)
        matched = client_hashes & server_hashes
        lines.append(f"Category: {category}")
        lines.append(f"  Client hashes: {len(client_hashes)}")
        lines.append(f"  Server hashes: {len(server_hashes)}")
        lines.append(f"  Matched hashes: {len(matched)}")
        for h in sorted(matched):
            lines.append(f"    [OK] {h}")
        unmatched_client = client_hashes - server_hashes
        for h in sorted(unmatched_client):
            lines.append(f"    [MISSING ON SERVER] {h}")
        unmatched_server = server_hashes - client_hashes
        for h in sorted(unmatched_server):
            lines.append(f"    [EXTRA ON SERVER] {h}")
        total_client += len(client_hashes)
        total_server += len(server_hashes)
        total_matched += len(matched)
    lines.append(f"\nTotal client hashes: {total_client}")
    lines.append(f"Total server hashes: {total_server}")
    lines.append(f"Total matched: {total_matched}")
    lines.append("===========================================\n")
    output = '\n'.join(lines)
    if output_file:
        with open(output_file, 'a') as f:
            f.write(output + '\n')
    else:
        print(output)


def main():
    """Main function."""
    parser = argparse.ArgumentParser(description='Analyze privacy filter performance metrics')
    parser.add_argument('--metrics-dir', default='exported_data/metrics',
                       help='Directory containing metrics files')
    parser.add_argument('--output-file', default='exported_data/analysis/metrics_summary.txt',
                       help='Output file for summary report')
    parser.add_argument('--report', action='store_true',
                       help='Generate summary report file')
    
    args = parser.parse_args()
    
    # Load metrics
    metrics = load_latest_metrics(args.metrics_dir)
    
    # Print console summary
    print("\n" + "=" * 50)
    print("PERFORMANCE METRICS SUMMARY")
    print("=" * 50)
    
    # Client metrics
    if metrics["client"]:
        print("\nCLIENT METRICS:")
        print("Timing Metrics:")
        summarize_timing_metrics(metrics["client"], "client")
        print("\nSpace Metrics:")
        summarize_space_metrics(metrics["client"], "client")
        print("\nFile Metrics:")
        summarize_file_metrics(metrics["client"], "client")
    else:
        print("\nNo client metrics found.")
    
    # Server metrics
    if metrics["server"]:
        print("\nSERVER METRICS:")
        print("Timing Metrics:")
        summarize_timing_metrics(metrics["server"], "server")
        print("\nFile Metrics:")
        summarize_file_metrics(metrics["server"], "server")
    else:
        print("\nNo server metrics found.")
    
    # Generate report file if requested
    if args.report:
        output_dir = os.path.dirname(args.output_file)
        if output_dir and not os.path.exists(output_dir):
            os.makedirs(output_dir, exist_ok=True)
        generate_summary_report(metrics, args.output_file)
        
        # Client vs Server file size comparison
        compare_client_server_file_sizes("client/logs", "server/decrypted_logs", args.output_file)
        
        # Client vs Server PII cache comparison
        compare_pii_caches("client/pii_cache.json", "server/pii_cache.json", args.output_file)
        
        print(f"\nSummary report saved to: {args.output_file}")


if __name__ == "__main__":
    main()
