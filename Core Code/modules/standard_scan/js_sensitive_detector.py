"""
JavaScript Sensitive Information Detector - Standard Scan Phase

Advanced JavaScript analysis module that detects sensitive information
in JavaScript files, including passwords, API keys, database connections,
tokens, and other confidential data.
"""

import asyncio
import time
import re
import json
import base64
import math
import hashlib
from typing import Any, Dict, List, Set, Optional, Tuple
from urllib.parse import urljoin, urlparse
from collections import Counter

# Third-party imports
import aiohttp
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TimeElapsedColumn

# Import local modules
try:
    from core.logger import get_logger
    from core.exceptions import YunseeScanException
    from utils.http_client import HTTPClient
    from utils.url_parser import URLParser
except ImportError:
    # Fallback for direct execution
    import logging
    get_logger = lambda: logging.getLogger(__name__)


class JSSensitiveDetector:
    """
    JavaScript sensitive information detector.
    
    Features:
    - Password and credential detection
    - API key and token extraction
    - Database connection string analysis
    - Hardcoded secrets detection
    - Configuration data extraction
    - URL and endpoint discovery
    - Email address extraction
    - Phone number detection
    - Social security and ID number detection
    - Credit card number detection
    """
    
    def __init__(self, config: Any, logger: Any, http_client: Any):
        self.config = config
        self.logger = logger
        self.http_client = http_client
        self.url_parser = URLParser()
        
        # Configuration
        self.max_file_size = self.config.get("js_detector.max_file_size", 5 * 1024 * 1024)  # 5MB
        self.analyze_minified = self.config.get("js_detector.analyze_minified", True)
        self.extract_comments = self.config.get("js_detector.extract_comments", True)
        self.decode_strings = self.config.get("js_detector.decode_strings", True)
        
        # Detection results
        self.sensitive_findings: List[Dict[str, Any]] = []
        self.analyzed_files: List[Dict[str, Any]] = []
        self.extracted_secrets: List[Dict[str, Any]] = []
        self.api_endpoints: List[str] = []
        self.configuration_data: List[Dict[str, Any]] = []
        
        # Statistics
        self.stats = {
            "files_analyzed": 0,
            "files_skipped": 0,
            "sensitive_findings": 0,
            "api_keys_found": 0,
            "passwords_found": 0,
            "tokens_found": 0,
            "database_strings_found": 0,
            "emails_found": 0,
            "urls_found": 0,
            "errors": 0
        }
        
        # Load detection patterns
        self._load_detection_patterns()

        # Load enhanced filtering data
        self._load_enhanced_filters()
    
    def _load_detection_patterns(self):
        """Load patterns for detecting sensitive information."""
        
        # Password patterns
        self.password_patterns = [
            r'password\s*[:=]\s*["\']([^"\']{4,})["\']',
            r'passwd\s*[:=]\s*["\']([^"\']{4,})["\']',
            r'pwd\s*[:=]\s*["\']([^"\']{4,})["\']',
            r'pass\s*[:=]\s*["\']([^"\']{4,})["\']',
            r'secret\s*[:=]\s*["\']([^"\']{8,})["\']',
            r'key\s*[:=]\s*["\']([^"\']{8,})["\']'
        ]
        
        # API key patterns
        self.api_key_patterns = [
            r'api[_-]?key\s*[:=]\s*["\']([A-Za-z0-9\-_]{16,})["\']',
            r'apikey\s*[:=]\s*["\']([A-Za-z0-9\-_]{16,})["\']',
            r'secret[_-]?key\s*[:=]\s*["\']([A-Za-z0-9\-_]{16,})["\']',
            r'access[_-]?key\s*[:=]\s*["\']([A-Za-z0-9\-_]{16,})["\']',
            r'private[_-]?key\s*[:=]\s*["\']([A-Za-z0-9\-_]{16,})["\']',
            # AWS keys
            r'AKIA[0-9A-Z]{16}',
            # Google API keys
            r'AIza[0-9A-Za-z\-_]{35}',
            # GitHub tokens
            r'ghp_[0-9A-Za-z]{36}',
            r'github_pat_[0-9A-Za-z_]{82}',
            # Slack tokens
            r'xox[baprs]-[0-9A-Za-z\-]{10,48}',
            # JWT tokens
            r'eyJ[A-Za-z0-9\-_=]+\.eyJ[A-Za-z0-9\-_=]+\.[A-Za-z0-9\-_.+/=]*'
        ]
        
        # Database connection patterns
        self.database_patterns = [
            r'mongodb://[^"\'\s]+',
            r'mysql://[^"\'\s]+',
            r'postgresql://[^"\'\s]+',
            r'redis://[^"\'\s]+',
            r'sqlite://[^"\'\s]+',
            r'oracle://[^"\'\s]+',
            r'mssql://[^"\'\s]+',
            r'db[_-]?host\s*[:=]\s*["\']([^"\']+)["\']',
            r'db[_-]?user\s*[:=]\s*["\']([^"\']+)["\']',
            r'db[_-]?pass\s*[:=]\s*["\']([^"\']+)["\']',
            r'database[_-]?url\s*[:=]\s*["\']([^"\']+)["\']',
            r'connection[_-]?string\s*[:=]\s*["\']([^"\']+)["\']'
        ]
        
        # Token patterns
        self.token_patterns = [
            r'token\s*[:=]\s*["\']([A-Za-z0-9\-_]{16,})["\']',
            r'auth[_-]?token\s*[:=]\s*["\']([A-Za-z0-9\-_]{16,})["\']',
            r'access[_-]?token\s*[:=]\s*["\']([A-Za-z0-9\-_]{16,})["\']',
            r'refresh[_-]?token\s*[:=]\s*["\']([A-Za-z0-9\-_]{16,})["\']',
            r'bearer\s+([A-Za-z0-9\-_]{16,})',
            r'authorization\s*[:=]\s*["\']([^"\']{16,})["\']'
        ]
        
        # Email patterns
        self.email_patterns = [
            r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'
        ]
        
        # URL patterns
        self.url_patterns = [
            r'https?://[^\s"\'<>]+',
            r'ftp://[^\s"\'<>]+',
            r'ws://[^\s"\'<>]+',
            r'wss://[^\s"\'<>]+'
        ]
        
        # Phone number patterns
        self.phone_patterns = [
            r'\+?1?[-.\s]?\(?[0-9]{3}\)?[-.\s]?[0-9]{3}[-.\s]?[0-9]{4}',
            r'\+?[0-9]{1,4}[-.\s]?[0-9]{1,4}[-.\s]?[0-9]{1,4}[-.\s]?[0-9]{1,9}'
        ]
        
        # Credit card patterns
        self.credit_card_patterns = [
            r'\b4[0-9]{12}(?:[0-9]{3})?\b',  # Visa
            r'\b5[1-5][0-9]{14}\b',          # MasterCard
            r'\b3[47][0-9]{13}\b',           # American Express
            r'\b6(?:011|5[0-9]{2})[0-9]{12}\b'  # Discover
        ]
        
        # Social Security Number patterns
        self.ssn_patterns = [
            r'\b[0-9]{3}-[0-9]{2}-[0-9]{4}\b',
            r'\b[0-9]{9}\b'
        ]
        
        # Configuration patterns
        self.config_patterns = [
            r'config\s*[:=]\s*\{([^}]+)\}',
            r'settings\s*[:=]\s*\{([^}]+)\}',
            r'options\s*[:=]\s*\{([^}]+)\}',
            r'env\s*[:=]\s*\{([^}]+)\}',
            r'process\.env\.([A-Z_]+)',
            r'window\.([A-Z_]+)\s*=',
            r'global\.([A-Z_]+)\s*='
        ]
    
    async def analyze_js_files(self, js_files: List[str], show_progress: bool = True) -> Dict[str, Any]:
        """
        Analyze JavaScript files for sensitive information.
        
        Args:
            js_files: List of JavaScript file URLs
            show_progress: Whether to show progress
            
        Returns:
            Analysis results dictionary
        """
        start_time = time.time()
        
        try:
            self.logger.info(f"Starting JavaScript sensitive information analysis for {len(js_files)} files")

            # Don't reset state here - let the caller decide when to reset
            # This allows for incremental analysis

            if not js_files:
                return self._generate_results(time.time() - start_time)
            
            if show_progress:
                with Progress(
                    SpinnerColumn(),
                    TextColumn("[progress.description]{task.description}"),
                    BarColumn(),
                    TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
                    TimeElapsedColumn(),
                    refresh_per_second=4,  # Reduce refresh rate to prevent screen flashing
                    transient=True  # Remove progress bar when complete
                ) as progress:
                    task = progress.add_task("Analyzing JS files...", total=len(js_files))

                    for js_url in js_files:
                        await self._analyze_single_js_file(js_url)
                        progress.update(task, advance=1)
            else:
                for js_url in js_files:
                    await self._analyze_single_js_file(js_url)
            
            duration = time.time() - start_time
            
            self.logger.info(f"JavaScript analysis completed in {duration:.2f}s")
            self.logger.info(f"Found {self.stats['sensitive_findings']} sensitive findings")
            
            return self._generate_results(duration)
            
        except Exception as e:
            self.logger.error(f"JavaScript analysis failed: {e}")
            return {
                "status": "failed",
                "error": str(e),
                "duration": time.time() - start_time
            }
    
    def _reset_state(self):
        """Reset analysis state."""
        self.sensitive_findings.clear()
        self.analyzed_files.clear()
        self.extracted_secrets.clear()
        self.api_endpoints.clear()
        self.configuration_data.clear()
        
        for key in self.stats:
            self.stats[key] = 0
    
    async def _analyze_single_js_file(self, js_url: str):
        """
        Analyze a single JavaScript file or inline script.

        Args:
            js_url: JavaScript file URL or inline script identifier
        """
        try:
            # Check if this is an inline script
            if '#inline-script-' in js_url:
                # This is an inline script, get content from crawler's inline_scripts
                content = await self._get_inline_script_content(js_url)
                if not content:
                    self.stats["files_skipped"] += 1
                    self.logger.debug(f"Skipping empty inline script: {js_url}")
                    return
            else:
                # Fetch external JavaScript file
                response = await self.http_client.async_get(js_url, timeout=30)

                if response.get('status_code') != 200:
                    self.stats["files_skipped"] += 1
                    self.logger.debug(f"Skipping JS file {js_url}: HTTP {response.get('status_code')}")
                    return

                content = response.get('content', '')
                if not content:
                    self.stats["files_skipped"] += 1
                    self.logger.debug(f"Skipping empty JS file: {js_url}")
                    return
            
            # Check file size
            if len(content) > self.max_file_size:
                self.logger.debug(f"Skipping large JS file: {js_url} ({len(content)} bytes)")
                self.stats["files_skipped"] += 1
                return
            
            # Check if file is minified
            is_minified = self._is_minified(content)
            
            if is_minified and not self.analyze_minified:
                self.logger.debug(f"Skipping minified JS file: {js_url}")
                self.stats["files_skipped"] += 1
                return
            
            # Analyze the content
            file_analysis = {
                "url": js_url,
                "size": len(content),
                "is_minified": is_minified,
                "findings": [],
                "analysis_time": time.time()
            }
            
            # Extract and analyze different types of sensitive information
            file_analysis["findings"].extend(await self._detect_passwords(content, js_url))
            file_analysis["findings"].extend(await self._detect_api_keys(content, js_url))
            file_analysis["findings"].extend(await self._detect_database_info(content, js_url))
            file_analysis["findings"].extend(await self._detect_tokens(content, js_url))
            file_analysis["findings"].extend(await self._detect_emails(content, js_url))
            file_analysis["findings"].extend(await self._detect_urls(content, js_url))
            file_analysis["findings"].extend(await self._detect_phone_numbers(content, js_url))
            file_analysis["findings"].extend(await self._detect_credit_cards(content, js_url))
            file_analysis["findings"].extend(await self._detect_ssn(content, js_url))
            file_analysis["findings"].extend(await self._detect_configuration_data(content, js_url))
            
            # Extract comments if enabled
            if self.extract_comments:
                file_analysis["comments"] = self._extract_comments(content)
            
            # Decode strings if enabled
            if self.decode_strings:
                file_analysis["decoded_strings"] = self._decode_strings(content)
            
            self.analyzed_files.append(file_analysis)
            self.sensitive_findings.extend(file_analysis["findings"])
            self.stats["files_analyzed"] += 1
            self.stats["sensitive_findings"] += len(file_analysis["findings"])
            
        except Exception as e:
            self.logger.debug(f"Error analyzing JS file {js_url}: {e}")
            self.stats["errors"] += 1
    
    def _is_minified(self, content: str) -> bool:
        """Check if JavaScript content is minified."""
        lines = content.split('\n')
        
        # Heuristics for minified detection
        if len(lines) < 10:  # Very few lines
            return True
        
        # Check average line length
        avg_line_length = sum(len(line) for line in lines) / len(lines)
        if avg_line_length > 200:  # Very long lines
            return True
        
        # Check for lack of whitespace
        whitespace_ratio = sum(1 for char in content if char.isspace()) / len(content)
        if whitespace_ratio < 0.1:  # Less than 10% whitespace
            return True
        
        return False

    async def _detect_passwords(self, content: str, js_url: str) -> List[Dict[str, Any]]:
        """Detect password-related sensitive information."""
        findings = []

        for pattern in self.password_patterns:
            matches = re.finditer(pattern, content, re.IGNORECASE)
            for match in matches:
                password_value = match.group(1) if match.groups() else match.group(0)

                # Enhanced false positive detection
                if self._is_enhanced_false_positive(password_value, "password"):
                    continue

                # Enhanced context analysis
                context_analysis = self._analyze_context_environment(content, match.start(), match.end())

                # Enhanced confidence calculation
                confidence_level, confidence_score = self._enhanced_confidence_calculation(
                    password_value, pattern, context_analysis, "Password"
                )

                # Skip very low confidence findings
                if confidence_level == "Very Low":
                    continue

                findings.append({
                    "type": "Password/Secret",
                    "severity": self._determine_severity(confidence_level, context_analysis),
                    "value": password_value,
                    "pattern": pattern,
                    "context": self._get_context(content, match.start(), match.end()),
                    "line_number": self._get_line_number(content, match.start()),
                    "file_url": js_url,
                    "confidence": confidence_level,
                    "confidence_score": confidence_score,
                    "entropy": self._calculate_entropy(password_value),
                    "context_analysis": context_analysis
                })

                self.stats["passwords_found"] += 1

        return findings

    async def _detect_api_keys(self, content: str, js_url: str) -> List[Dict[str, Any]]:
        """Detect API keys and similar tokens."""
        findings = []

        for pattern in self.api_key_patterns:
            matches = re.finditer(pattern, content, re.IGNORECASE)
            for match in matches:
                api_key = match.group(1) if match.groups() else match.group(0)

                # Enhanced false positive detection
                if self._is_enhanced_false_positive(api_key, "api_key"):
                    continue

                # Enhanced context analysis
                context_analysis = self._analyze_context_environment(content, match.start(), match.end())

                # Enhanced confidence calculation
                confidence_level, confidence_score = self._enhanced_confidence_calculation(
                    api_key, pattern, context_analysis, "API Key"
                )

                # Skip very low confidence findings
                if confidence_level == "Very Low":
                    continue

                findings.append({
                    "type": "API Key",
                    "severity": self._determine_severity(confidence_level, context_analysis),
                    "value": api_key,
                    "pattern": pattern,
                    "context": self._get_context(content, match.start(), match.end()),
                    "line_number": self._get_line_number(content, match.start()),
                    "file_url": js_url,
                    "confidence": confidence_level,
                    "confidence_score": confidence_score,
                    "entropy": self._calculate_entropy(api_key),
                    "context_analysis": context_analysis
                })

                self.stats["api_keys_found"] += 1

        return findings

    async def _detect_database_info(self, content: str, js_url: str) -> List[Dict[str, Any]]:
        """Detect database connection strings and credentials."""
        findings = []

        for pattern in self.database_patterns:
            matches = re.finditer(pattern, content, re.IGNORECASE)
            for match in matches:
                db_info = match.group(1) if match.groups() else match.group(0)

                findings.append({
                    "type": "Database Information",
                    "severity": "High",
                    "value": db_info,
                    "pattern": pattern,
                    "context": self._get_context(content, match.start(), match.end()),
                    "line_number": self._get_line_number(content, match.start()),
                    "file_url": js_url,
                    "confidence": "High"
                })

                self.stats["database_strings_found"] += 1

        return findings

    async def _detect_tokens(self, content: str, js_url: str) -> List[Dict[str, Any]]:
        """Detect authentication tokens."""
        findings = []

        for pattern in self.token_patterns:
            matches = re.finditer(pattern, content, re.IGNORECASE)
            for match in matches:
                token = match.group(1) if match.groups() else match.group(0)

                # Enhanced false positive detection
                if self._is_enhanced_false_positive(token, "token"):
                    continue

                # Enhanced context analysis
                context_analysis = self._analyze_context_environment(content, match.start(), match.end())

                # Enhanced confidence calculation
                confidence_level, confidence_score = self._enhanced_confidence_calculation(
                    token, pattern, context_analysis, "Token"
                )

                # Skip very low confidence findings
                if confidence_level == "Very Low":
                    continue

                findings.append({
                    "type": "Authentication Token",
                    "severity": self._determine_severity(confidence_level, context_analysis),
                    "value": token,
                    "pattern": pattern,
                    "context": self._get_context(content, match.start(), match.end()),
                    "line_number": self._get_line_number(content, match.start()),
                    "file_url": js_url,
                    "confidence": confidence_level,
                    "confidence_score": confidence_score,
                    "entropy": self._calculate_entropy(token),
                    "context_analysis": context_analysis
                })

                self.stats["tokens_found"] += 1

        return findings

    async def _detect_emails(self, content: str, js_url: str) -> List[Dict[str, Any]]:
        """Detect email addresses."""
        findings = []

        for pattern in self.email_patterns:
            matches = re.finditer(pattern, content)
            for match in matches:
                email = match.group(0)

                # Skip common false positives
                if self._is_false_positive_email(email):
                    continue

                findings.append({
                    "type": "Email Address",
                    "severity": "Medium",
                    "value": email,
                    "pattern": pattern,
                    "context": self._get_context(content, match.start(), match.end()),
                    "line_number": self._get_line_number(content, match.start()),
                    "file_url": js_url,
                    "confidence": "High"
                })

                self.stats["emails_found"] += 1

        return findings

    async def _detect_urls(self, content: str, js_url: str) -> List[Dict[str, Any]]:
        """Detect URLs and endpoints."""
        findings = []

        for pattern in self.url_patterns:
            matches = re.finditer(pattern, content)
            for match in matches:
                url = match.group(0)

                # Skip common false positives and same-domain URLs
                if self._is_false_positive_url(url, js_url):
                    continue

                # Add to API endpoints if it looks like an API
                if self._is_api_endpoint(url):
                    self.api_endpoints.append(url)

                findings.append({
                    "type": "URL/Endpoint",
                    "severity": "Low",
                    "value": url,
                    "pattern": pattern,
                    "context": self._get_context(content, match.start(), match.end()),
                    "line_number": self._get_line_number(content, match.start()),
                    "file_url": js_url,
                    "confidence": "Medium"
                })

                self.stats["urls_found"] += 1

        return findings

    async def _detect_phone_numbers(self, content: str, js_url: str) -> List[Dict[str, Any]]:
        """Detect phone numbers."""
        findings = []

        for pattern in self.phone_patterns:
            matches = re.finditer(pattern, content)
            for match in matches:
                phone = match.group(0)

                # Basic validation
                digits = re.sub(r'[^\d]', '', phone)
                if len(digits) < 10 or len(digits) > 15:
                    continue

                findings.append({
                    "type": "Phone Number",
                    "severity": "Medium",
                    "value": phone,
                    "pattern": pattern,
                    "context": self._get_context(content, match.start(), match.end()),
                    "line_number": self._get_line_number(content, match.start()),
                    "file_url": js_url,
                    "confidence": "Medium"
                })

        return findings

    async def _detect_credit_cards(self, content: str, js_url: str) -> List[Dict[str, Any]]:
        """Detect credit card numbers."""
        findings = []

        for pattern in self.credit_card_patterns:
            matches = re.finditer(pattern, content)
            for match in matches:
                cc_number = match.group(0)

                # Basic Luhn algorithm check
                if not self._luhn_check(cc_number):
                    continue

                findings.append({
                    "type": "Credit Card Number",
                    "severity": "Critical",
                    "value": cc_number,
                    "pattern": pattern,
                    "context": self._get_context(content, match.start(), match.end()),
                    "line_number": self._get_line_number(content, match.start()),
                    "file_url": js_url,
                    "confidence": "High"
                })

        return findings

    async def _detect_ssn(self, content: str, js_url: str) -> List[Dict[str, Any]]:
        """Detect Social Security Numbers."""
        findings = []

        for pattern in self.ssn_patterns:
            matches = re.finditer(pattern, content)
            for match in matches:
                ssn = match.group(0)

                # Basic validation
                if not self._is_valid_ssn(ssn):
                    continue

                findings.append({
                    "type": "Social Security Number",
                    "severity": "Critical",
                    "value": ssn,
                    "pattern": pattern,
                    "context": self._get_context(content, match.start(), match.end()),
                    "line_number": self._get_line_number(content, match.start()),
                    "file_url": js_url,
                    "confidence": "High"
                })

        return findings

    async def _detect_configuration_data(self, content: str, js_url: str) -> List[Dict[str, Any]]:
        """Detect configuration data and environment variables."""
        findings = []

        for pattern in self.config_patterns:
            matches = re.finditer(pattern, content, re.IGNORECASE)
            for match in matches:
                config_data = match.group(1) if match.groups() else match.group(0)

                # Store in configuration data
                self.configuration_data.append({
                    "type": "Configuration",
                    "value": config_data,
                    "file_url": js_url,
                    "line_number": self._get_line_number(content, match.start())
                })

                # Check if configuration contains sensitive data
                if self._contains_sensitive_config(config_data):
                    findings.append({
                        "type": "Sensitive Configuration",
                        "severity": "Medium",
                        "value": config_data,
                        "pattern": pattern,
                        "context": self._get_context(content, match.start(), match.end()),
                        "line_number": self._get_line_number(content, match.start()),
                        "file_url": js_url,
                        "confidence": "Medium"
                    })

        return findings

    def _get_context(self, content: str, start: int, end: int, context_size: int = 50) -> str:
        """Get context around a match."""
        context_start = max(0, start - context_size)
        context_end = min(len(content), end + context_size)
        return content[context_start:context_end]

    def _get_line_number(self, content: str, position: int) -> int:
        """Get line number for a position in content."""
        return content[:position].count('\n') + 1

    def _is_false_positive_password(self, password: str) -> bool:
        """Check if password is likely a false positive."""
        false_positives = [
            "password", "passwd", "pass", "secret", "key", "test", "example",
            "placeholder", "default", "admin", "user", "demo", "sample",
            "123456", "password123", "admin123", "test123"
        ]
        return password.lower() in false_positives or len(password) < 4

    def _is_false_positive_api_key(self, api_key: str) -> bool:
        """Check if API key is likely a false positive."""
        false_positives = [
            "your_api_key", "api_key_here", "your_key_here", "example_key",
            "test_key", "demo_key", "placeholder", "xxxxxxxx", "12345678"
        ]
        return (api_key.lower() in false_positives or
                len(set(api_key)) < 4 or  # Too few unique characters
                api_key.isdigit())  # All digits

    def _is_false_positive_token(self, token: str) -> bool:
        """Check if token is likely a false positive."""
        false_positives = [
            "your_token", "token_here", "example_token", "test_token",
            "demo_token", "placeholder", "xxxxxxxx"
        ]
        return token.lower() in false_positives or len(token) < 8

    def _is_false_positive_email(self, email: str) -> bool:
        """Check if email is likely a false positive."""
        false_positives = [
            "example@example.com", "test@test.com", "user@domain.com",
            "admin@admin.com", "demo@demo.com", "placeholder@placeholder.com"
        ]
        return email.lower() in false_positives

    def _is_false_positive_url(self, url: str, js_url: str) -> bool:
        """Check if URL is likely a false positive."""
        # Skip same-domain URLs
        try:
            url_domain = urlparse(url).netloc
            js_domain = urlparse(js_url).netloc
            if url_domain == js_domain:
                return True
        except:
            pass

        false_positives = [
            "http://example.com", "https://example.com", "http://localhost",
            "https://localhost", "http://test.com", "https://test.com"
        ]
        return url.lower() in false_positives

    def _is_api_endpoint(self, url: str) -> bool:
        """Check if URL looks like an API endpoint."""
        api_indicators = ["/api/", "/rest/", "/graphql", "/v1/", "/v2/", "/v3/"]
        return any(indicator in url.lower() for indicator in api_indicators)

    def _luhn_check(self, card_number: str) -> bool:
        """Perform Luhn algorithm check for credit card validation."""
        digits = [int(d) for d in card_number if d.isdigit()]
        if len(digits) < 13:
            return False

        checksum = 0
        for i, digit in enumerate(reversed(digits)):
            if i % 2 == 1:
                digit *= 2
                if digit > 9:
                    digit -= 9
            checksum += digit

        return checksum % 10 == 0

    def _is_valid_ssn(self, ssn: str) -> bool:
        """Basic SSN validation."""
        digits = re.sub(r'[^\d]', '', ssn)
        if len(digits) != 9:
            return False

        # Check for invalid patterns
        invalid_patterns = [
            "000000000", "111111111", "222222222", "333333333",
            "444444444", "555555555", "666666666", "777777777",
            "888888888", "999999999", "123456789"
        ]
        return digits not in invalid_patterns

    def _contains_sensitive_config(self, config_data: str) -> bool:
        """Check if configuration data contains sensitive information."""
        sensitive_keywords = [
            "password", "secret", "key", "token", "api", "auth",
            "credential", "private", "secure", "confidential"
        ]
        return any(keyword in config_data.lower() for keyword in sensitive_keywords)

    def _calculate_password_confidence(self, password: str) -> str:
        """Calculate confidence level for password detection."""
        if len(password) > 12 and any(c.isupper() for c in password) and any(c.islower() for c in password):
            return "High"
        elif len(password) > 8:
            return "Medium"
        else:
            return "Low"

    def _calculate_api_key_confidence(self, api_key: str, pattern: str) -> str:
        """Calculate confidence level for API key detection."""
        # AWS, Google, GitHub patterns are high confidence
        if any(service in pattern for service in ["AKIA", "AIza", "ghp_"]):
            return "High"
        elif len(api_key) > 32:
            return "High"
        elif len(api_key) > 16:
            return "Medium"
        else:
            return "Low"

    def _calculate_token_confidence(self, token: str) -> str:
        """Calculate confidence level for token detection."""
        if len(token) > 32:
            return "High"
        elif len(token) > 16:
            return "Medium"
        else:
            return "Low"

    def _extract_comments(self, content: str) -> List[str]:
        """Extract comments from JavaScript content."""
        comments = []

        # Single-line comments
        single_line_pattern = r'//.*$'
        matches = re.finditer(single_line_pattern, content, re.MULTILINE)
        for match in matches:
            comment = match.group(0).strip()
            if len(comment) > 5:
                comments.append(comment)

        # Multi-line comments
        multi_line_pattern = r'/\*.*?\*/'
        matches = re.finditer(multi_line_pattern, content, re.DOTALL)
        for match in matches:
            comment = match.group(0).strip()
            if len(comment) > 10:
                comments.append(comment)

        return comments[:20]  # Limit to 20 comments

    def _decode_strings(self, content: str) -> List[Dict[str, str]]:
        """Decode encoded strings in JavaScript content."""
        decoded_strings = []

        # Base64 patterns
        base64_pattern = r'["\']([A-Za-z0-9+/]{20,}={0,2})["\']'
        matches = re.finditer(base64_pattern, content)

        for match in matches:
            encoded = match.group(1)
            try:
                # Try to decode as base64
                decoded = base64.b64decode(encoded).decode('utf-8', errors='ignore')
                if decoded and len(decoded) > 3:
                    decoded_strings.append({
                        "type": "base64",
                        "encoded": encoded,
                        "decoded": decoded
                    })
            except:
                continue

        return decoded_strings[:10]  # Limit to 10 decoded strings

    async def _get_inline_script_content(self, inline_script_url: str) -> str:
        """
        Get content of inline script from crawler data.

        Args:
            inline_script_url: Inline script identifier URL

        Returns:
            Script content or empty string if not found
        """
        try:
            # Try to get inline script content from crawler
            # This requires coordination with the crawler module
            # For now, we'll try to extract from the URL pattern

            # Extract base URL from inline script identifier
            base_url = inline_script_url.split('#inline-script-')[0]

            # Fetch the page and extract inline scripts
            response = await self.http_client.async_get(base_url, timeout=30)
            if response.get('status_code') != 200:
                return ""

            content = response.get('content', '')
            if not content:
                return ""

            # Parse HTML and extract inline scripts
            from bs4 import BeautifulSoup
            soup = BeautifulSoup(content, 'html.parser')

            # Get script index from URL
            script_index = int(inline_script_url.split('#inline-script-')[1])

            # Find all inline scripts
            inline_scripts = []
            for script in soup.find_all('script'):
                if not script.get('src') and script.string:
                    script_content = script.string.strip()
                    if script_content and len(script_content) > 50:
                        inline_scripts.append(script_content)

            # Return the requested script by index
            if 0 <= script_index < len(inline_scripts):
                return inline_scripts[script_index]

        except Exception as e:
            self.logger.debug(f"Failed to get inline script content: {e}")

        return ""

    async def scan(self, target: str, js_files: List[str] = None, show_progress: bool = True) -> Dict[str, Any]:
        """
        Main scan method for JavaScript sensitive information detection.

        Args:
            target: Target URL
            js_files: List of JavaScript file URLs (optional)
            show_progress: Whether to show progress

        Returns:
            Scan results dictionary
        """
        start_time = time.time()

        try:
            self.logger.info(f"Starting JavaScript sensitive information scan for {target}")

            # Reset state for fresh scan
            self._reset_state()

            # If no JS files provided, try to discover inline scripts from target page
            if not js_files:
                self.logger.info("No JS files provided, analyzing target page for inline scripts")
                js_files = await self._discover_inline_scripts(target)

                if not js_files:
                    self.logger.info("No JavaScript content found for analysis")
                    return self._generate_results(time.time() - start_time)

            # Analyze the provided JS files (external and inline)
            return await self.analyze_js_files(js_files, show_progress)

        except Exception as e:
            self.logger.error(f"JavaScript sensitive information scan failed: {e}")
            return {
                "target": target,
                "scan_duration": time.time() - start_time,
                "status": "failed",
                "error": str(e),
                "results": {}
            }

    async def _discover_inline_scripts(self, target: str) -> List[str]:
        """
        Discover inline scripts from target page.

        Args:
            target: Target URL

        Returns:
            List of inline script identifiers
        """
        try:
            response = await self.http_client.async_get(target, timeout=30)
            if response.get('status_code') != 200:
                return []

            content = response.get('content', '')
            if not content:
                return []

            # Parse HTML and extract inline scripts
            from bs4 import BeautifulSoup
            soup = BeautifulSoup(content, 'html.parser')

            inline_scripts = []
            script_index = 0

            for script in soup.find_all('script'):
                if not script.get('src') and script.string:
                    script_content = script.string.strip()
                    if script_content and len(script_content) > 50:  # Only analyze substantial scripts
                        inline_script_id = f"{target}#inline-script-{script_index}"
                        inline_scripts.append(inline_script_id)
                        script_index += 1

            if inline_scripts:
                self.logger.info(f"Found {len(inline_scripts)} inline scripts to analyze")

            return inline_scripts

        except Exception as e:
            self.logger.debug(f"Failed to discover inline scripts: {e}")
            return []

    def _generate_results(self, duration: float) -> Dict[str, Any]:
        """Generate comprehensive analysis results."""
        # Categorize findings by type
        findings_by_type = {}
        for finding in self.sensitive_findings:
            finding_type = finding.get("type", "Unknown")
            if finding_type not in findings_by_type:
                findings_by_type[finding_type] = []
            findings_by_type[finding_type].append(finding)

        # Calculate severity distribution
        severity_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
        for finding in self.sensitive_findings:
            severity = finding.get("severity", "Low")
            severity_counts[severity] = severity_counts.get(severity, 0) + 1

        # Generate risk assessment
        risk_assessment = self._calculate_risk_assessment()

        results = {
            "status": "completed",
            "duration": duration,
            "statistics": self.stats,
            "results": {
                "sensitive_findings": self.sensitive_findings,
                "analyzed_files": self.analyzed_files,
                "api_endpoints": list(set(self.api_endpoints)),
                "configuration_data": self.configuration_data,
                "findings_by_type": findings_by_type
            },
            "analysis": {
                "severity_distribution": severity_counts,
                "risk_assessment": risk_assessment,
                "recommendations": self._generate_recommendations()
            },
            "summary": {
                "files_analyzed": self.stats["files_analyzed"],
                "total_findings": len(self.sensitive_findings),
                "critical_findings": severity_counts["Critical"],
                "high_findings": severity_counts["High"],
                "api_endpoints_found": len(set(self.api_endpoints)),
                "overall_risk": risk_assessment.get("overall_risk", "Low")
            }
        }

        return results

    def _calculate_risk_assessment(self) -> Dict[str, Any]:
        """Calculate overall risk assessment."""
        if not self.sensitive_findings:
            return {"overall_risk": "Low", "risk_score": 0}

        # Calculate risk score
        risk_score = 0
        for finding in self.sensitive_findings:
            severity = finding.get("severity", "Low")
            if severity == "Critical":
                risk_score += 10
            elif severity == "High":
                risk_score += 7
            elif severity == "Medium":
                risk_score += 4
            elif severity == "Low":
                risk_score += 1

        # Determine overall risk
        if risk_score >= 50:
            overall_risk = "Critical"
        elif risk_score >= 30:
            overall_risk = "High"
        elif risk_score >= 15:
            overall_risk = "Medium"
        else:
            overall_risk = "Low"

        return {
            "overall_risk": overall_risk,
            "risk_score": risk_score,
            "total_findings": len(self.sensitive_findings)
        }

    def _generate_recommendations(self) -> List[str]:
        """Generate security recommendations."""
        recommendations = []

        if self.stats["api_keys_found"] > 0:
            recommendations.append("Remove hardcoded API keys and use environment variables")

        if self.stats["passwords_found"] > 0:
            recommendations.append("Remove hardcoded passwords and credentials")

        if self.stats["database_strings_found"] > 0:
            recommendations.append("Remove database connection strings from client-side code")

        if self.stats["tokens_found"] > 0:
            recommendations.append("Remove authentication tokens from JavaScript files")

        if len(self.api_endpoints) > 0:
            recommendations.append("Review exposed API endpoints for security")

        if not recommendations:
            recommendations.append("Continue regular security reviews of JavaScript code")

        return recommendations

    def _load_enhanced_filters(self):
        """Load enhanced filtering data for improved accuracy."""
        # Known test/example domains and values
        self.test_domains = {
            'example.com', 'test.com', 'localhost', '127.0.0.1', 'demo.com',
            'sample.com', 'placeholder.com', 'your-domain.com', 'yourdomain.com'
        }

        # Common test/placeholder values
        self.test_values = {
            'test', 'example', 'placeholder', 'demo', 'sample', 'your_key',
            'your_token', 'your_secret', 'api_key_here', 'token_here',
            'secret_here', 'password_here', 'key_here', 'xxx', 'yyy', 'zzz'
        }

        # Known development/testing patterns
        self.dev_patterns = [
            r'test[_-]?key', r'demo[_-]?key', r'sample[_-]?key',
            r'example[_-]?key', r'placeholder[_-]?key', r'fake[_-]?key',
            r'mock[_-]?key', r'dummy[_-]?key'
        ]

        # High-entropy threshold for real secrets
        self.min_entropy_threshold = 3.5

        # Minimum length for various secret types
        self.min_lengths = {
            'api_key': 16,
            'token': 20,
            'password': 6,
            'secret': 8
        }

    def _calculate_entropy(self, text: str) -> float:
        """
        Calculate Shannon entropy of a string to determine randomness.

        Args:
            text: String to analyze

        Returns:
            Entropy value (higher = more random)
        """
        if not text:
            return 0.0

        # Count character frequencies
        char_counts = Counter(text)
        text_length = len(text)

        # Calculate Shannon entropy
        entropy = 0.0
        for count in char_counts.values():
            probability = count / text_length
            if probability > 0:
                entropy -= probability * math.log2(probability)

        return entropy

    def _analyze_context_environment(self, content: str, match_start: int, match_end: int) -> Dict[str, Any]:
        """
        Analyze the context environment around a potential sensitive finding.

        Args:
            content: Full content
            match_start: Start position of match
            match_end: End position of match

        Returns:
            Context analysis results
        """
        # Get extended context (200 chars before and after)
        context_start = max(0, match_start - 200)
        context_end = min(len(content), match_end + 200)
        context = content[context_start:context_end].lower()

        analysis = {
            'is_in_comment': False,
            'is_in_test_code': False,
            'is_in_config': False,
            'is_hardcoded': True,
            'context_indicators': []
        }

        # Check if in comment
        comment_patterns = ['/*', '*/', '//', '<!--', '-->', '#']
        if any(pattern in context for pattern in comment_patterns):
            analysis['is_in_comment'] = True
            analysis['context_indicators'].append('comment')

        # Check if in test code
        test_indicators = [
            'test', 'spec', 'mock', 'stub', 'fixture', 'example',
            'demo', 'sample', 'placeholder', 'fake', 'dummy'
        ]
        if any(indicator in context for indicator in test_indicators):
            analysis['is_in_test_code'] = True
            analysis['context_indicators'].append('test_code')

        # Check if in configuration
        config_indicators = [
            'config', 'settings', 'options', 'env', 'environment',
            'process.env', 'getenv', 'config.get'
        ]
        if any(indicator in context for indicator in config_indicators):
            analysis['is_in_config'] = True
            analysis['context_indicators'].append('configuration')

        # Check if dynamically loaded (less likely to be hardcoded)
        dynamic_indicators = [
            'process.env', 'getenv', 'config.get', 'localStorage.getItem',
            'sessionStorage.getItem', 'fetch(', 'ajax(', 'request('
        ]
        if any(indicator in context for indicator in dynamic_indicators):
            analysis['is_hardcoded'] = False
            analysis['context_indicators'].append('dynamic_loading')

        return analysis

    def _enhanced_confidence_calculation(self, value: str, pattern: str, context_analysis: Dict[str, Any],
                                       finding_type: str) -> Tuple[str, float]:
        """
        Enhanced confidence calculation using multiple factors.

        Args:
            value: The detected value
            pattern: The regex pattern used
            context_analysis: Context analysis results
            finding_type: Type of finding (password, api_key, etc.)

        Returns:
            Tuple of (confidence_level, confidence_score)
        """
        confidence_score = 0.0

        # Base score for pattern match
        confidence_score += 20

        # Entropy analysis
        entropy = self._calculate_entropy(value)
        if entropy >= 4.5:
            confidence_score += 40  # Very high entropy
        elif entropy >= 3.5:
            confidence_score += 30  # High entropy
        elif entropy >= 2.5:
            confidence_score += 20  # Medium entropy
        else:
            confidence_score -= 20  # Low entropy (likely not real)

        # Length analysis
        min_length = self.min_lengths.get(finding_type.lower().replace(' ', '_'), 8)
        if len(value) >= min_length * 2:
            confidence_score += 20
        elif len(value) >= min_length:
            confidence_score += 10
        else:
            confidence_score -= 15

        # Character complexity
        has_upper = any(c.isupper() for c in value)
        has_lower = any(c.islower() for c in value)
        has_digit = any(c.isdigit() for c in value)
        has_special = any(c in '!@#$%^&*()_+-=[]{}|;:,.<>?' for c in value)

        complexity_score = sum([has_upper, has_lower, has_digit, has_special])
        confidence_score += complexity_score * 5

        # Context analysis penalties/bonuses
        if context_analysis['is_in_comment']:
            confidence_score -= 25
        if context_analysis['is_in_test_code']:
            confidence_score -= 30
        if not context_analysis['is_hardcoded']:
            confidence_score -= 15  # Dynamic loading is less concerning
        if context_analysis['is_in_config'] and context_analysis['is_hardcoded']:
            confidence_score += 15  # Hardcoded config is concerning

        # Check against known test values
        value_lower = value.lower()
        if any(test_val in value_lower for test_val in self.test_values):
            confidence_score -= 40

        # Check against development patterns
        if any(re.search(pattern, value_lower) for pattern in self.dev_patterns):
            confidence_score -= 35

        # Pattern-specific adjustments
        if finding_type.lower() == 'api key':
            # AWS, Google, GitHub patterns are high confidence
            if any(service in pattern for service in ['AKIA', 'AIza', 'ghp_', 'github_pat_']):
                confidence_score += 30
            # Generic api_key patterns need more validation
            elif 'api' in pattern.lower():
                confidence_score += 10

        # Convert to confidence level
        if confidence_score >= 80:
            return "Very High", confidence_score
        elif confidence_score >= 60:
            return "High", confidence_score
        elif confidence_score >= 40:
            return "Medium", confidence_score
        elif confidence_score >= 20:
            return "Low", confidence_score
        else:
            return "Very Low", confidence_score

    def _is_enhanced_false_positive(self, value: str, finding_type: str) -> bool:
        """
        Enhanced false positive detection using multiple criteria.

        Args:
            value: The detected value
            finding_type: Type of finding

        Returns:
            True if likely false positive
        """
        value_lower = value.lower()

        # Check against known test values
        if any(test_val in value_lower for test_val in self.test_values):
            return True

        # Check against development patterns
        if any(re.search(pattern, value_lower) for pattern in self.dev_patterns):
            return True

        # Length checks
        min_length = self.min_lengths.get(finding_type, 6)
        if len(value) < min_length:
            return True

        # Entropy check - very low entropy indicates non-random data
        entropy = self._calculate_entropy(value)
        if entropy < 2.0:
            return True

        # Pattern-specific checks
        if finding_type == "api_key":
            # All same character
            if len(set(value)) < 4:
                return True
            # All digits
            if value.isdigit():
                return True
            # Common placeholder patterns
            placeholder_patterns = ['x+', '0+', '1+', 'a+', 'test', 'key']
            if any(re.match(f'^{pattern}$', value_lower) for pattern in placeholder_patterns):
                return True

        elif finding_type == "password":
            # Common weak passwords
            weak_passwords = [
                'password', 'passwd', 'pass', '123456', 'admin', 'user',
                'test', 'demo', 'guest', 'root', 'default'
            ]
            if value_lower in weak_passwords:
                return True

        return False

    def _determine_severity(self, confidence_level: str, context_analysis: Dict[str, Any]) -> str:
        """
        Determine severity based on confidence and context.

        Args:
            confidence_level: Confidence level
            context_analysis: Context analysis results

        Returns:
            Severity level
        """
        base_severity = {
            "Very High": "Critical",
            "High": "High",
            "Medium": "Medium",
            "Low": "Low",
            "Very Low": "Info"
        }.get(confidence_level, "Low")

        # Adjust based on context
        if context_analysis['is_in_test_code']:
            # Downgrade severity for test code
            severity_map = {"Critical": "Medium", "High": "Low", "Medium": "Low", "Low": "Info"}
            return severity_map.get(base_severity, "Info")

        if context_analysis['is_in_comment']:
            # Downgrade severity for comments
            severity_map = {"Critical": "High", "High": "Medium", "Medium": "Low", "Low": "Info"}
            return severity_map.get(base_severity, "Info")

        if not context_analysis['is_hardcoded']:
            # Slightly downgrade for dynamic loading
            severity_map = {"Critical": "High", "High": "High", "Medium": "Medium", "Low": "Low"}
            return severity_map.get(base_severity, "Low")

        return base_severity
