"""
YunseeScan Tools - Configuration Management

This module handles configuration loading, validation, and management.
"""

import os
import yaml
from typing import Dict, Any, Optional, Union
from pathlib import Path

from .exceptions import ConfigurationError


class Config:
    """
    Configuration management class for YunseeScan Tools.
    
    This class handles loading, validating, and accessing configuration
    from YAML files and environment variables.
    """
    
    def __init__(self, config_dir: str = "config"):
        """
        Initialize the configuration manager.
        
        Args:
            config_dir: Directory containing configuration files
        """
        self.config_dir = Path(config_dir)
        self._config = {}
        self._loaded_files = set()
        
        # Default configuration
        self._defaults = {
            "scan": {
                "mode": "standard",
                "threads": 10,
                "timeout": 30,
                "max_retries": 3,
                "max_pages": 1000,
                "max_depth": 5,
                "crawl_delay": 1.0
            },
            "network": {
                "user_agent": "YunseeScan/1.0 (Security Scanner)",
                "proxy": None,
                "verify_ssl": True,
                "follow_redirects": True,
                "max_redirects": 5
            },
            "output": {
                "enabled": True,
                "directory": "output",
                "format": "html",
                "save_logs": True,
                "save_data": True
            },
            "logging": {
                "level": "INFO",
                "file": "output/logs/yunseescan.log",
                "max_size": "10MB",
                "backup_count": 5,
                "format": "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
            }
        }
        
        # Load configuration files
        self._load_config_files()
    
    def _load_config_files(self):
        """Load all configuration files from the config directory."""
        if not self.config_dir.exists():
            raise ConfigurationError(f"Configuration directory not found: {self.config_dir}")
        
        # Load main settings
        settings_file = self.config_dir / "settings.yaml"
        if settings_file.exists():
            self._load_yaml_file(settings_file, "settings")
        
        # Load payloads configuration
        payloads_file = self.config_dir / "payloads.yaml"
        if payloads_file.exists():
            self._load_yaml_file(payloads_file, "payloads")
        
        # Load plugins configuration
        plugins_file = self.config_dir / "plugins.yaml"
        if plugins_file.exists():
            self._load_yaml_file(plugins_file, "plugins")
        
        # Merge with defaults
        self._merge_defaults()
    
    def _load_yaml_file(self, file_path: Path, section: str):
        """
        Load a YAML configuration file.
        
        Args:
            file_path: Path to the YAML file
            section: Section name to store the configuration under
        """
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                config_data = yaml.safe_load(f)
                if config_data:
                    self._config[section] = config_data
                    self._loaded_files.add(str(file_path))
        except yaml.YAMLError as e:
            raise ConfigurationError(f"Error parsing YAML file {file_path}: {e}")
        except Exception as e:
            raise ConfigurationError(f"Error loading configuration file {file_path}: {e}")
    
    def _merge_defaults(self):
        """Merge loaded configuration with default values."""
        for section, defaults in self._defaults.items():
            if section not in self._config:
                self._config[section] = {}
            
            if isinstance(defaults, dict):
                for key, value in defaults.items():
                    if key not in self._config[section]:
                        self._config[section][key] = value
    
    def get(self, key: str, default: Any = None) -> Any:
        """
        Get a configuration value using dot notation.
        
        Args:
            key: Configuration key in dot notation (e.g., 'scan.mode')
            default: Default value if key not found
            
        Returns:
            Configuration value or default
        """
        keys = key.split('.')
        value = self._config
        
        try:
            for k in keys:
                value = value[k]
            return value
        except (KeyError, TypeError):
            return default
    
    def set(self, key: str, value: Any):
        """
        Set a configuration value using dot notation.
        
        Args:
            key: Configuration key in dot notation (e.g., 'scan.mode')
            value: Value to set
        """
        keys = key.split('.')
        config = self._config
        
        # Navigate to the parent of the target key
        for k in keys[:-1]:
            if k not in config:
                config[k] = {}
            config = config[k]
        
        # Set the value
        config[keys[-1]] = value
    
    def get_section(self, section: str) -> Dict[str, Any]:
        """
        Get an entire configuration section.
        
        Args:
            section: Section name
            
        Returns:
            Configuration section as dictionary
        """
        return self._config.get(section, {})
    
    def has_section(self, section: str) -> bool:
        """
        Check if a configuration section exists.
        
        Args:
            section: Section name
            
        Returns:
            True if section exists, False otherwise
        """
        return section in self._config
    
    def reload(self):
        """Reload all configuration files."""
        self._config = {}
        self._loaded_files.clear()
        self._load_config_files()
    
    def validate(self) -> bool:
        """
        Validate the current configuration.
        
        Returns:
            True if configuration is valid, False otherwise
        """
        try:
            # Validate scan configuration
            scan_config = self.get_section("scan")
            if not isinstance(scan_config.get("threads"), int) or scan_config["threads"] <= 0:
                raise ConfigurationError("Invalid scan.threads value")
            
            if not isinstance(scan_config.get("timeout"), (int, float)) or scan_config["timeout"] <= 0:
                raise ConfigurationError("Invalid scan.timeout value")
            
            # Validate network configuration
            network_config = self.get_section("network")
            if not isinstance(network_config.get("verify_ssl"), bool):
                raise ConfigurationError("Invalid network.verify_ssl value")
            
            # Validate output configuration
            output_config = self.get_section("output")
            if not isinstance(output_config.get("enabled"), bool):
                raise ConfigurationError("Invalid output.enabled value")
            
            return True
            
        except Exception as e:
            raise ConfigurationError(f"Configuration validation failed: {e}")
    
    def get_scan_mode(self) -> str:
        """Get the current scan mode."""
        return self.get("scan.mode", "standard")
    
    def get_threads(self) -> int:
        """Get the number of threads for scanning."""
        return self.get("scan.threads", 10)
    
    def get_timeout(self) -> int:
        """Get the timeout value for requests."""
        return self.get("scan.timeout", 30)
    
    def get_user_agent(self) -> str:
        """Get the user agent string."""
        return self.get("network.user_agent", "YunseeScan/1.0 (Security Scanner)")
    
    def get_output_dir(self) -> str:
        """Get the output directory."""
        return self.get("output.directory", "output")
    
    def get_output_format(self) -> str:
        """Get the output format."""
        return self.get("output.format", "html")
    
    def get_log_level(self) -> str:
        """Get the log level."""
        return self.get("logging.level", "INFO")
    
    def get_log_file(self) -> str:
        """Get the log file path."""
        return self.get("logging.file", "output/logs/yunseescan.log")
    
    def is_output_enabled(self) -> bool:
        """Check if output is enabled."""
        return self.get("output.enabled", True)
    
    def get_loaded_files(self) -> set:
        """Get the set of loaded configuration files."""
        return self._loaded_files.copy()
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert configuration to dictionary."""
        return self._config.copy()
    
    def __str__(self) -> str:
        """String representation of the configuration."""
        return f"Config(loaded_files={len(self._loaded_files)}, sections={list(self._config.keys())})"
    
    def __repr__(self) -> str:
        """Detailed string representation of the configuration."""
        return f"Config(config_dir='{self.config_dir}', loaded_files={self._loaded_files})"


# Global configuration instance
_config_instance = None


def get_config() -> Config:
    """
    Get the global configuration instance.
    
    Returns:
        Global configuration instance
    """
    global _config_instance
    if _config_instance is None:
        _config_instance = Config()
    return _config_instance


def reload_config():
    """Reload the global configuration."""
    global _config_instance
    if _config_instance is not None:
        _config_instance.reload() 