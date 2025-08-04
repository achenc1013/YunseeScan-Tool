"""
YunseeScan Tools - Core Code Package

This package contains the core functionality of YunseeScan Tools,
including configuration management, logging, exceptions, and utilities.
"""

__version__ = "1.0.0"
__author__ = "YunseeScan Team"
__description__ = "Multi-stage Web Security Scanner"

from .core.config import Config
from .core.logger import Logger
from .core.exceptions import YunseeScanException

__all__ = [
    "Config",
    "Logger", 
    "YunseeScanException"
] 