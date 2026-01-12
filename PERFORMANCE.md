# Performance Measurements

This document describes the performance measurement system implemented in the privacy filter framework.

## Overview

The system tracks both **time complexity** and **space complexity** metrics during log processing on both client and server sides.

## Time Complexity Measurements

### Client Side
- **PII Detection Time**: Time to find PII patterns in each log line
- **Date Extraction Time**: Time to extract timestamp from log lines
- **Key Derivation Time**: Time to derive encryption keys using the ratchet
- **Encryption Time**: Time to encrypt PII values
- **Total Line Processing Time**: Overall time per log line

### Server Side
- **PII Extraction Time**: Time to extract encrypted PII from log lines
- **Date Extraction Time**: Time to extract timestamp from log lines
- **Key Derivation Time**: Time to derive decryption keys using the ratchet
- **Decryption Time**: Time to decrypt PII values
- **Total Line Processing Time**: Overall time per log line

## Space Complexity Measurements

### File-Level Metrics
- **Input vs Output File Sizes**: Comparison of original and processed file sizes
- **Overall Size Ratio**: Factor by which files grow due to encryption

### Line-Level Metrics
- **Per-Line Size Changes**: Character count changes for each processed line
- **Average Size Increase**: Mean size increase per line

### PII-Level Metrics
- **Per-PII Size Changes**: Size change for each PII value transformation
- **Size Changes by PII Type**: Average size changes grouped by PII type (email, phone, etc.)

## Usage

### Running with Measurements

The measurement system is automatically enabled. No configuration needed.

**Client:**
```bash
# Test mode (stores raw data for detailed analysis)
TEST=true python client/main.py

# Production mode (stores only computed statistics)
python client/main.py
```

**Server:**
```bash
# Test mode (stores raw data for detailed analysis)
TEST=true python server/main.py

# Production mode (stores only computed statistics)
python server/main.py
```

### Viewing Results

Performance metrics are automatically:
1. **Printed to console** during execution
2. **Exported to JSON files** in `exported_data/metrics/`

### Data Storage

- **Test Mode:**
  - Raw timing data is stored in `exported_data/metrics/raw/<measurement_type>_raw_timing_TIMESTAMP.jsonl`
  - Raw space data is stored in `exported_data/metrics/raw/<measurement_type>_raw_space_TIMESTAMP.jsonl`
  - Each entry includes detailed per-line or per-operation metrics.

- **Production Mode:**
  - Only aggregated statistics are stored in JSON files.

### Analyzing Results

Use the analysis utility to view comprehensive performance statistics:

```bash
# Basic console output with human-readable byte formats
python analyze_metrics.py

# Generate detailed report file with human-readable byte formats
python analyze_metrics.py --report

# Specify custom directories
python analyze_metrics.py --metrics-dir exported_data/metrics --output-file custom_summary.txt
```

The analysis tool automatically displays byte values in human-readable formats (KB, MB, GB) alongside the raw byte counts for better readability.

## Output Files

### Metrics Files
- `client_timing_metrics_TIMESTAMP.json`: Client timing data
- `client_space_metrics_TIMESTAMP.json`: Client space data  
- `client_file_metrics_TIMESTAMP.json`: Client file-level data
- `server_timing_metrics_TIMESTAMP.json`: Server timing data
- `server_space_metrics_TIMESTAMP.json`: Server space data
- `server_file_metrics_TIMESTAMP.json`: Server file-level data

## Metrics Schema

### Timing Metrics
```json
{
  "measurement_type": "client|server",
  "timestamp": "YYYYMMDD_HHMMSS",
  "raw_timing_data": [
    {
      "operation": "pii_detection",
      "line_number": 123,
      "duration_seconds": 0.000045,
      "timestamp": 1673876543.21,
      "pii_type": "email" // optional
    }
  ],
  "timing_statistics": {
    "pii_detection": {
      "count": 1000,
      "total_seconds": 0.045,
      "average_seconds": 0.000045,
      "min_seconds": 0.000023,
      "max_seconds": 0.000089
    }
  }
}
```

### Space Metrics
```json
{
  "measurement_type": "client|server", 
  "timestamp": "YYYYMMDD_HHMMSS",
  "raw_space_data": [
    {
      "line_number": 123,
      "original_size_bytes": 87,
      "processed_size_bytes": 145,
      "size_difference_bytes": 58,
      "size_ratio": 1.67,
      "pii_type": "email",
      "pii_count": 1
    }
  ],
  "space_statistics": {
    "line_level": {
      "total_lines": 1000,
      "total_size_increase_bytes": 5800,
      "average_size_increase_bytes": 5.8,
      "average_size_ratio": 1.15
    },
    "pii_level": {
      "email": {
        "count": 50,
        "average_size_increase_bytes": 45.2,
        "average_size_ratio": 2.1
      }
    }
  }
}
```
