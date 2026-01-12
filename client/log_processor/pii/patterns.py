"""PII detection and matching patterns."""

import re
from typing import Dict, Pattern

# Regex patterns for different types of PII
PII_PATTERNS: Dict[str, Pattern] = {
    # Contact and Device Information
    'phone': re.compile(r'\b(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b'),
    'email': re.compile(r'\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b'),
    'sms': re.compile(r'(?i)sms[:=]\s*[\'\"]?(\+?\d{10,15})[\'\"]?'),
    
    # Device Identifiers
    'imei': re.compile(r'(?i)imei[:=]?\s*\b\d{15}\b'),
    'android_id': re.compile(r'(?i)android[_-]?id[:=]?\s*\b[a-f0-9]{16}\b'),
    
    # Network Identifiers
    'mac': re.compile(r'\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b'),
    'bssid': re.compile(r'(?i)bssid[=:]\s*(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b'),
    # 'ssid': re.compile(r'(?i)ssid[=:]\s*([^\s\"]{1,32})'),
    'ip_address': re.compile(
        r'\b('
        r'(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.'
        r'(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.'
        r'(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.'
        r'(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)'
        r')\b'
    ),
    
    # Location Information
    # 'coordinate': re.compile(
    #     r'\b-?(?:90(?:\.0+)?|[1-8]?\d(?:\.\d+)?),\s*-?(?:180(?:\.0+)?|1[0-7]\d(?:\.\d+)?|[1-9]?\d(?:\.\d+)?)\b'
    # ),  # Latitude,Longitude with valid ranges
    
    # Bluetooth
    'bt_payload': re.compile(r'(?i)(?:payload|data)[=:]\s*([0-9A-Fa-f]{2}[:-]?){3,}'),  # Bluetooth payloads
    'bt_device': re.compile(r'(?i)(?:device|bt)[=:]\s*"([^"]{1,64})"'),  # Bluetooth device names
    
    # Additional Network Info
    'hostname': re.compile(r'\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+local\b'),
    'url': re.compile(
        r'\b(?:(?:https?|ftp)://)'
        r'(?:\S+(?::\S*)?@)?'
        r'(?:'
            r'(?P<private_ip>'
                r'(?:(?:10|127)\.\d{1,3}\.\d{1,3}\.\d{1,3})|'
                r'(?:(?:169\.254|192\.168)\.\d{1,3}\.\d{1,3})|'
                r'(?:172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})'
            r')|'
            r'(?P<public_ip>'
                r'(?:[1-9]\d?|1\d\d|2[01]\d|22[0-3])'
                r'(?:\.(?:1?\d{1,2}|2[0-4]\d|25[0-5])){3}'
            r')|'
            r'(?P<hostname>'
                r'(?:[a-zA-Z0-9-]{1,63}\.)+'
                r'(?:[a-zA-Z]{2,63})'
            r')'
        r')'
        r'(?::\d{2,5})?'
        r'(?:/\S*)?'
    )
}
