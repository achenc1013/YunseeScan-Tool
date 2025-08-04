"""
YunseeScan Tools - Logging System

This module provides a unified logging system for YunseeScan Tools.
"""

import logging
import logging.handlers
import os
import sys
from pathlib import Path
from typing import Optional, Dict, Any
from datetime import datetime

from .exceptions import ConfigurationError


class Logger:
    """
    Unified logging system for YunseeScan Tools.
    
    This class provides a centralized logging interface with support for
    multiple log levels, file rotation, and console output.
    """
    
    def __init__(self, name: str = "YunseeScan", config=None):
        """
        Initialize the logger.
        
        Args:
            name: Logger name
            config: Configuration object
        """
        self.name = name
        self.config = config
        self.logger = logging.getLogger(name)
        self._setup_logger()
    
    def _setup_logger(self):
        """Setup the logger with handlers and formatters."""
        # Clear existing handlers
        self.logger.handlers.clear()
        
        # Set log level
        log_level = self._get_log_level()
        self.logger.setLevel(log_level)
        
        # Create formatter
        formatter = self._create_formatter()
        
        # Add console handler
        console_handler = self._create_console_handler(formatter)
        self.logger.addHandler(console_handler)
        
        # Add file handler if configured
        if self.config and self.config.is_output_enabled():
            file_handler = self._create_file_handler(formatter)
            if file_handler:
                self.logger.addHandler(file_handler)
        
        # Prevent propagation to root logger
        self.logger.propagate = False
    
    def _get_log_level(self) -> int:
        """Get the log level from configuration or default."""
        if self.config:
            level_str = self.config.get_log_level().upper()
        else:
            level_str = "INFO"
        
        level_map = {
            "DEBUG": logging.DEBUG,
            "INFO": logging.INFO,
            "WARNING": logging.WARNING,
            "ERROR": logging.ERROR,
            "CRITICAL": logging.CRITICAL
        }
        
        return level_map.get(level_str, logging.INFO)
    
    def _create_formatter(self) -> logging.Formatter:
        """Create a log formatter."""
        if self.config:
            format_str = self.config.get("logging.format", 
                "%(asctime)s - %(name)s - %(levelname)s - %(message)s")
        else:
            format_str = "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
        
        return logging.Formatter(format_str)
    
    def _create_console_handler(self, formatter: logging.Formatter) -> logging.StreamHandler:
        """Create a console handler."""
        handler = logging.StreamHandler(sys.stdout)
        handler.setFormatter(formatter)
        return handler
    
    def _create_file_handler(self, formatter: logging.Formatter) -> Optional[logging.Handler]:
        """Create a file handler with rotation."""
        try:
            if not self.config:
                return None
            
            log_file = self.config.get_log_file()
            if not log_file:
                return None
            
            # Ensure log directory exists
            log_path = Path(log_file)
            log_path.parent.mkdir(parents=True, exist_ok=True)
            
            # Get rotation settings
            max_size = self._parse_size(self.config.get("logging.max_size", "10MB"))
            backup_count = self.config.get("logging.backup_count", 5)
            
            # Create rotating file handler
            handler = logging.handlers.RotatingFileHandler(
                log_file,
                maxBytes=max_size,
                backupCount=backup_count,
                encoding='utf-8'
            )
            handler.setFormatter(formatter)
            return handler
            
        except Exception as e:
            # If file logging fails, log to console only
            print(f"Warning: Failed to setup file logging: {e}")
            return None
    
    def _parse_size(self, size_str: str) -> int:
        """Parse size string to bytes."""
        size_str = size_str.upper()
        if size_str.endswith('KB'):
            return int(size_str[:-2]) * 1024
        elif size_str.endswith('MB'):
            return int(size_str[:-2]) * 1024 * 1024
        elif size_str.endswith('GB'):
            return int(size_str[:-2]) * 1024 * 1024 * 1024
        else:
            return int(size_str)
    
    def debug(self, message: str, **kwargs):
        """Log a debug message."""
        self.logger.debug(self._format_message(message, **kwargs))
    
    def info(self, message: str, **kwargs):
        """Log an info message."""
        self.logger.info(self._format_message(message, **kwargs))
    
    def warning(self, message: str, **kwargs):
        """Log a warning message."""
        self.logger.warning(self._format_message(message, **kwargs))
    
    def error(self, message: str, **kwargs):
        """Log an error message."""
        self.logger.error(self._format_message(message, **kwargs))
    
    def critical(self, message: str, **kwargs):
        """Log a critical message."""
        self.logger.critical(self._format_message(message, **kwargs))
    
    def _format_message(self, message: str, **kwargs) -> str:
        """Format message with additional context."""
        if kwargs:
            context = " ".join([f"{k}={v}" for k, v in kwargs.items()])
            return f"{message} [{context}]"
        return message
    
    def log_scan_start(self, target: str, mode: str):
        """Log scan start information."""
        self.info(f"Starting {mode} scan for target: {target}")
    
    def log_scan_complete(self, target: str, mode: str, duration: float):
        """Log scan completion information."""
        self.info(f"Completed {mode} scan for {target} in {duration:.2f} seconds")
    
    def log_vulnerability_found(self, vuln_type: str, url: str, details: str = ""):
        """Log discovered vulnerability."""
        message = f"Vulnerability found: {vuln_type} at {url}"
        if details:
            message += f" - {details}"
        self.warning(message)
    
    def log_error(self, error: Exception, context: str = ""):
        """Log an error with context."""
        message = f"Error in {context}: {str(error)}" if context else str(error)
        self.error(message)
    
    def log_config_loaded(self, config_files: list):
        """Log configuration loading."""
        files_str = ", ".join([Path(f).name for f in config_files])
        self.info(f"Configuration loaded from: {files_str}")
    
    def log_plugin_loaded(self, plugin_name: str):
        """Log plugin loading."""
        self.debug(f"Plugin loaded: {plugin_name}")
    
    def log_request(self, method: str, url: str, status_code: int, duration: float):
        """Log HTTP request information."""
        self.debug(f"{method} {url} - {status_code} ({duration:.3f}s)")
    
    def log_progress(self, current: int, total: int, description: str = ""):
        """Log progress information."""
        percentage = (current / total) * 100 if total > 0 else 0
        message = f"Progress: {current}/{total} ({percentage:.1f}%)"
        if description:
            message += f" - {description}"
        self.info(message)
    
    def set_level(self, level: str):
        """Set the log level."""
        level_map = {
            "DEBUG": logging.DEBUG,
            "INFO": logging.INFO,
            "WARNING": logging.WARNING,
            "ERROR": logging.ERROR,
            "CRITICAL": logging.CRITICAL
        }
        
        if level.upper() in level_map:
            self.logger.setLevel(level_map[level.upper()])
    
    def get_logger(self) -> logging.Logger:
        """Get the underlying logging.Logger instance."""
        return self.logger
    
    def __str__(self) -> str:
        """String representation of the logger."""
        return f"Logger(name='{self.name}', level={self.logger.level})"


# Global logger instance
_logger_instance = None


def get_logger(name: str = "YunseeScan", config=None) -> Logger:
    """
    Get a logger instance.
    
    Args:
        name: Logger name
        config: Configuration object
        
    Returns:
        Logger instance
    """
    global _logger_instance
    if _logger_instance is None:
        _logger_instance = Logger(name, config)
    return _logger_instance


def setup_logging(config=None) -> Logger:
    """
    Setup logging with configuration.
    
    Args:
        config: Configuration object
        
    Returns:
        Logger instance
    """
    return get_logger(config=config)


# Convenience functions for quick logging
def debug(message: str, **kwargs):
    """Log a debug message."""
    get_logger().debug(message, **kwargs)


def info(message: str, **kwargs):
    """Log an info message."""
    get_logger().info(message, **kwargs)


def warning(message: str, **kwargs):
    """Log a warning message."""
    get_logger().warning(message, **kwargs)


def error(message: str, **kwargs):
    """Log an error message."""
    get_logger().error(message, **kwargs)


def critical(message: str, **kwargs):
    """Log a critical message."""
    get_logger().critical(message, **kwargs) 