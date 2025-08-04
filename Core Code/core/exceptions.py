"""
YunseeScan Tools - Custom Exceptions

This module defines custom exceptions used throughout the YunseeScan Tools project.
"""


class YunseeScanException(Exception):
    """Base exception class for YunseeScan Tools."""
    
    def __init__(self, message: str, error_code: str = None):
        self.message = message
        self.error_code = error_code
        super().__init__(self.message)


class ConfigurationError(YunseeScanException):
    """Raised when there is an error in configuration."""
    
    def __init__(self, message: str, config_file: str = None):
        self.config_file = config_file
        super().__init__(message, "CONFIG_ERROR")


class NetworkError(YunseeScanException):
    """Raised when there is a network-related error."""
    
    def __init__(self, message: str, url: str = None, status_code: int = None):
        self.url = url
        self.status_code = status_code
        super().__init__(message, "NETWORK_ERROR")


class AuthenticationError(YunseeScanException):
    """Raised when authentication fails."""
    
    def __init__(self, message: str, auth_type: str = None):
        self.auth_type = auth_type
        super().__init__(message, "AUTH_ERROR")


class ValidationError(YunseeScanException):
    """Raised when input validation fails."""
    
    def __init__(self, message: str, field: str = None):
        self.field = field
        super().__init__(message, "VALIDATION_ERROR")


class DatabaseError(YunseeScanException):
    """Raised when there is a database-related error."""
    
    def __init__(self, message: str, operation: str = None):
        self.operation = operation
        super().__init__(message, "DATABASE_ERROR")


class FileError(YunseeScanException):
    """Raised when there is a file-related error."""
    
    def __init__(self, message: str, file_path: str = None, operation: str = None):
        self.file_path = file_path
        self.operation = operation
        super().__init__(message, "FILE_ERROR")


class PluginError(YunseeScanException):
    """Raised when there is a plugin-related error."""
    
    def __init__(self, message: str, plugin_name: str = None):
        self.plugin_name = plugin_name
        super().__init__(message, "PLUGIN_ERROR")


class ScanError(YunseeScanException):
    """Raised when there is a scan-related error."""
    
    def __init__(self, message: str, scan_type: str = None, target: str = None):
        self.scan_type = scan_type
        self.target = target
        super().__init__(message, "SCAN_ERROR")


class ReportError(YunseeScanException):
    """Raised when there is a report generation error."""
    
    def __init__(self, message: str, report_type: str = None):
        self.report_type = report_type
        super().__init__(message, "REPORT_ERROR")


class TimeoutError(YunseeScanException):
    """Raised when an operation times out."""
    
    def __init__(self, message: str, timeout: float = None):
        self.timeout = timeout
        super().__init__(message, "TIMEOUT_ERROR")


class RateLimitError(YunseeScanException):
    """Raised when rate limiting is encountered."""
    
    def __init__(self, message: str, retry_after: int = None):
        self.retry_after = retry_after
        super().__init__(message, "RATE_LIMIT_ERROR")


class WAFError(YunseeScanException):
    """Raised when WAF (Web Application Firewall) blocks the request."""
    
    def __init__(self, message: str, waf_type: str = None):
        self.waf_type = waf_type
        super().__init__(message, "WAF_ERROR")


class PayloadError(YunseeScanException):
    """Raised when there is an error with payload generation or execution."""
    
    def __init__(self, message: str, payload_type: str = None):
        self.payload_type = payload_type
        super().__init__(message, "PAYLOAD_ERROR")


# Exception mapping for easy error handling
EXCEPTION_MAP = {
    "CONFIG_ERROR": ConfigurationError,
    "NETWORK_ERROR": NetworkError,
    "AUTH_ERROR": AuthenticationError,
    "VALIDATION_ERROR": ValidationError,
    "DATABASE_ERROR": DatabaseError,
    "FILE_ERROR": FileError,
    "PLUGIN_ERROR": PluginError,
    "SCAN_ERROR": ScanError,
    "REPORT_ERROR": ReportError,
    "TIMEOUT_ERROR": TimeoutError,
    "RATE_LIMIT_ERROR": RateLimitError,
    "WAF_ERROR": WAFError,
    "PAYLOAD_ERROR": PayloadError,
}


def create_exception(error_code: str, message: str, **kwargs):
    """
    Create an exception instance based on error code.
    
    Args:
        error_code: The error code to identify the exception type
        message: The error message
        **kwargs: Additional arguments for the specific exception
        
    Returns:
        An instance of the appropriate exception class
    """
    exception_class = EXCEPTION_MAP.get(error_code, YunseeScanException)
    return exception_class(message, **kwargs) 