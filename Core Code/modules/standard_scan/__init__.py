"""
YunseeScan Tools - Standard Scan Modules

This package contains modules for standard vulnerability scan phase:
- Web crawler for comprehensive page discovery
- Input point detection for finding attack vectors
- Vulnerability scanner for identifying security issues
- Dynamic form sniffer for enhanced form analysis
- JavaScript sensitive information detector
- CVE detector for known vulnerability identification
"""

from .crawler import WebCrawler
from .input_detector import InputDetector
from .vuln_scanner import VulnerabilityScanner
from .dynamic_form_sniffer import DynamicFormSniffer
from .js_sensitive_detector import JSSensitiveDetector
from .cve_detector import CVEDetector

__all__ = [
    "WebCrawler",
    "InputDetector",
    "VulnerabilityScanner",
    "DynamicFormSniffer",
    "JSSensitiveDetector",
    "CVEDetector"
]