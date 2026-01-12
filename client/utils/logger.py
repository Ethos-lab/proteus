"""Centralized logging configuration for the privacy filter application."""

import logging
import os
from datetime import datetime
from typing import Optional
from pathlib import Path

from dotenv import load_dotenv

# Global logger instance
logger: Optional[logging.Logger] = None

# Load environment variables from .env file
env_path = Path(__file__).resolve().parent.parent.parent / '.env'
if env_path.exists():
    load_dotenv(dotenv_path=env_path)
else:
    print(f"Warning: No .env file found at {env_path}")
    print("Using default environment variables")

debug_mode = os.getenv('DEBUG', 'false').lower() == 'true'


def setup_logger(log_file: str = "client/privacy_filter.log", debug: bool = debug_mode) -> logging.Logger:
    """
    Set up the application logger with both file and console handlers.
    Overwrites the log file on each run.
    
    Args:
        log_file: Path to the log file
        debug: Whether to enable debug logging
        
    Returns:
        logging.Logger: Configured logger instance
    """
    global logger
    
    # Reset logger if it exists
    if logger is not None:
        for handler in logger.handlers[:]:
            logger.removeHandler(handler)
    
    # Create logger
    logger = logging.getLogger('privacy_filter')
    
    # Set the level
    logger.setLevel(logging.DEBUG if debug else logging.INFO)
    
    # Create logger
    logger = logging.getLogger('privacy_filter')
    logger.setLevel(logging.DEBUG if debug else logging.INFO)
    
    # Create formatters
    file_formatter = logging.Formatter(
        #'%(asctime)s - %(levelname)s - %(message)s'
        '%(levelname)s: %(message)s'
    )
    console_formatter = logging.Formatter(
        '%(levelname)s: %(message)s'
    )
    
    # File handler
    file_handler = logging.FileHandler(log_file, mode='w', encoding='utf-8')
    file_handler.setLevel(logging.DEBUG)
    file_handler.setFormatter(file_formatter)
    
    # Console handler
    console_handler = ColoredStreamHandler()
    console_handler.setLevel(logging.INFO)
    console_handler.setFormatter(console_formatter)
    
    # Add handlers
    logger.addHandler(file_handler)
    logger.addHandler(console_handler)
    
    return logger


class ColoredStreamHandler(logging.StreamHandler):
    """Custom stream handler with colored output for different log levels."""
    
    colors = {
        logging.DEBUG: '\033[0;36m',  # Cyan
        logging.INFO: '\033[0;32m',   # Green
        logging.WARNING: '\033[0;33m', # Yellow
        logging.ERROR: '\033[0;31m',   # Red
        logging.CRITICAL: '\033[0;35m' # Purple
    }
    reset = '\033[0m'
    
    def emit(self, record):
        """Emit a colored record."""
        try:
            message = self.format(record)
            color = self.colors.get(record.levelno, self.reset)
            self.stream.write(f'{color}{message}{self.reset}\n')
            self.flush()
        except Exception:
            self.handleError(record)
