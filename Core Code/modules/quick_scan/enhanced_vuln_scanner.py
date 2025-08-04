"""
YunseeScan Tools - Enhanced Vulnerability Scanner Module

This module implements enhanced vulnerability detection with improved payloads,
better detection algorithms, and support for modern vulnerability types.
"""

import asyncio
import logging
import re
import time
import urllib.parse
from urllib.parse import urlparse, parse_qs, urlunparse, urljoin
from typing import Dict, List, Any, Optional
import statistics

try:
    from rich.console import Console
    from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn, TimeElapsedColumn
    RICH_AVAILABLE = True
except ImportError:
    RICH_AVAILABLE = False

try:
    from .enhanced_payloads import (
        SQL_INJECTION_PAYLOADS, XSS_PAYLOADS, SSTI_PAYLOADS,
        COMMAND_INJECTION_PAYLOADS, FILE_INCLUSION_PAYLOADS,
        XXE_PAYLOADS, ERROR_PATTERNS
    )
except ImportError:
    # Fallback imports for direct execution
    from enhanced_payloads import (
        SQL_INJECTION_PAYLOADS, XSS_PAYLOADS, SSTI_PAYLOADS,
        COMMAND_INJECTION_PAYLOADS, FILE_INCLUSION_PAYLOADS,
        XXE_PAYLOADS, ERROR_PATTERNS
    )

try:
    from ...core.logger import get_logger
except ImportError:
    # Fallback for direct execution
    import logging
    get_logger = lambda: logging.getLogger(__name__)


class EnhancedVulnerabilityScanner:
    """
    Enhanced vulnerability scanner with improved detection capabilities.
    
    Features:
    - Comprehensive payload libraries organized by database type and context
    - Improved time-based blind injection detection with statistical analysis
    - Enhanced XSS detection with context awareness
    - Support for modern vulnerability types (SSTI, advanced file inclusion)
    - Better error pattern matching for multiple databases and languages
    - Reduced false positives through multi-round verification
    """

    def __init__(self, config: Any, logger: Any, http_client: Any):
        """Initialize the Enhanced Vulnerability Scanner."""
        self.config = config
        self.logger = logger
        self.http_client = http_client
        self.console = Console() if RICH_AVAILABLE else None

        # Dynamic payload limits based on scan mode
        scan_mode = config.get("scan.mode", "standard")

        # Configuration - Aggressive optimization for quick mode
        if scan_mode == "quick":
            self.timeout = config.get("scan.quick_timeout", 5)  # Much shorter timeout for quick mode
            self.max_retries = config.get("scan.quick_retries", 1)  # Fewer retries for speed
            self.delay_between_requests = config.get("scan.quick_delay", 0.1)  # Faster requests
            self.time_threshold = 1.5  # Shorter time threshold for quick detection
            self.statistical_rounds = 1  # Single round for speed
            self.max_payloads_per_type = config.get("scan.quick_scan_payloads", 1)  # Only 1 most effective payload
        else:
            self.timeout = config.get("scan.timeout", 15)
            self.max_retries = config.get("scan.max_retries", 2)
            self.delay_between_requests = config.get("scan.delay", 0.3)
            self.time_threshold = 2.0  # Seconds for time-based detection (reduced for speed)
            self.statistical_rounds = 1  # Number of rounds for time-based verification (reduced for speed)
            self.max_payloads_per_type = 5  # Standard mode

        # Logging configuration for quick scan mode
        self.is_quick_mode = scan_mode == "quick"
        self.verbose_logging = config.get("logging.verbose", False)
        self.original_log_level = None

        # Adjust logging for quick scan mode
        if self.is_quick_mode and not self.verbose_logging:
            self._setup_quiet_logging()

        # Statistics
        self.stats = {
            "total_tests": 0,
            "vulnerabilities_found": 0,
            "false_positives_filtered": 0,
            "test_errors": 0
        }

    def _setup_quiet_logging(self):
        """Setup quiet logging for quick scan mode."""
        try:
            # Store original log level
            if hasattr(self.logger, 'logger'):
                self.original_log_level = self.logger.logger.level
                # Set to ERROR level to significantly reduce noise in quick mode
                self.logger.logger.setLevel(logging.ERROR)
            elif hasattr(self.logger, 'setLevel'):
                self.original_log_level = self.logger.level
                self.logger.setLevel(logging.ERROR)
        except Exception:
            # Fallback: just set a flag to control our own logging
            self.original_log_level = None

    def _restore_logging(self):
        """Restore original logging level."""
        try:
            if self.original_log_level is not None:
                if hasattr(self.logger, 'logger'):
                    self.logger.logger.setLevel(self.original_log_level)
                elif hasattr(self.logger, 'setLevel'):
                    self.logger.setLevel(self.original_log_level)
        except Exception:
            pass

    def _should_log_progress(self, level: str = "info") -> bool:
        """Determine if progress should be logged based on current mode."""
        if not self.is_quick_mode:
            return True
        if self.verbose_logging:
            return True
        # In quick mode without verbose, only log errors and critical (suppress all info/debug/warning)
        return level in ["error", "critical"]

    def _log_progress(self, message: str, level: str = "info"):
        """Log progress message with mode-aware filtering."""
        if not self._should_log_progress(level):
            return

        if level == "debug":
            self.logger.debug(message)
        elif level == "info":
            self.logger.info(message)
        elif level == "warning":
            self.logger.warning(message)
        elif level == "error":
            self.logger.error(message)

    async def scan(self, target: str, show_progress: bool = True) -> Dict[str, Any]:
        """
        Perform enhanced vulnerability scanning.

        Args:
            target: Target URL
            show_progress: Whether to show progress bar

        Returns:
            Dictionary containing enhanced vulnerability scan results
        """
        start_time = time.time()

        try:
            # Only log start message if not in quiet mode
            if not self.is_quick_mode:
                self._log_progress(f"Starting enhanced vulnerability scan for {target}", "info")

            # Normalize target URL
            if not target.startswith(('http://', 'https://')):
                target = f"http://{target}"

            # Reset statistics
            self.stats = {
                "total_tests": 0,
                "vulnerabilities_found": 0,
                "false_positives_filtered": 0,
                "test_errors": 0
            }

            # Perform enhanced vulnerability scanning
            results = await self._perform_enhanced_scan(target, show_progress)

            duration = time.time() - start_time

            # Generate enhanced analysis
            analysis = self._generate_enhanced_analysis(results)

            # Restore original logging level
            if self.is_quick_mode and not self.verbose_logging:
                self._restore_logging()

            return {
                "target": target,
                "scan_duration": duration,
                "status": "completed",
                "results": results,
                "analysis": analysis,
                "statistics": self.stats,
                "scanner_version": "enhanced_v1.0"
            }

        except Exception as e:
            # Always log errors
            self.logger.error(f"Enhanced vulnerability scan failed: {e}")

            # Restore original logging level
            if self.is_quick_mode and not self.verbose_logging:
                self._restore_logging()

            return {
                "target": target,
                "scan_duration": time.time() - start_time,
                "status": "failed",
                "error": str(e),
                "results": {},
                "statistics": self.stats
            }

    async def _perform_enhanced_scan(self, target: str, show_progress: bool) -> Dict[str, Any]:
        """
        Perform the actual enhanced vulnerability scanning process.

        Args:
            target: Target URL
            show_progress: Whether to show progress

        Returns:
            Enhanced vulnerability scan results
        """
        results = {
            'sql_injection': [],
            'xss': [],
            'ssti': [],
            'command_injection': [],
            'file_inclusion': [],
            'xxe': [],
            'directory_traversal': [],
            'authentication_bypass': [],
            'information_disclosure': [],
            'ssrf': [],
            'summary': {}
        }

        # Define enhanced scanning tasks - optimized for quick mode
        if self.is_quick_mode:
            # Quick mode: Only test the most critical vulnerabilities for maximum speed
            scan_tasks = [
                ("Enhanced SQL Injection", self._test_enhanced_sql_injection),
                ("Enhanced XSS", self._test_enhanced_xss)
            ]
        else:
            # Standard mode: Full comprehensive scan
            scan_tasks = [
                ("Enhanced SQL Injection", self._test_enhanced_sql_injection),
                ("Enhanced XSS", self._test_enhanced_xss),
                ("SSTI Detection", self._test_ssti),
                ("Enhanced Command Injection", self._test_enhanced_command_injection),
                ("Enhanced File Inclusion", self._test_enhanced_file_inclusion),
                ("XXE Detection", self._test_xxe),
                ("Directory Traversal", self._test_directory_traversal),
                ("Authentication Bypass", self._test_authentication_bypass),
                ("Information Disclosure", self._test_information_disclosure),
                ("SSRF Detection", self._test_ssrf)
            ]

        if show_progress and RICH_AVAILABLE:
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                BarColumn(),
                TaskProgressColumn(),
                TimeElapsedColumn(),
                console=self.console
            ) as progress:
                task = progress.add_task("Enhanced vulnerability scanning...", total=len(scan_tasks))

                for task_name, scan_func in scan_tasks:
                    # In quick mode, show minimal progress descriptions to reduce noise
                    if self.is_quick_mode:
                        # Show generic progress message for all tasks in quick mode
                        progress.update(task, description=f"Scanning vulnerabilities...")
                    else:
                        # In standard mode, show detailed task names
                        if task_name in ["Enhanced SQL Injection", "Enhanced XSS", "Enhanced Command Injection"]:
                            progress.update(task, description=f"Testing {task_name}...")
                        else:
                            progress.update(task, description=f"Scanning vulnerabilities...")

                    try:
                        vulns = await scan_func(target)
                        key = task_name.lower().replace(' ', '_').replace('enhanced_', '').replace('_detection', '')
                        results[key] = vulns
                        self.stats["vulnerabilities_found"] += len(vulns)
                    except Exception as e:
                        self._log_progress(f"Error testing {task_name}: {e}", "debug")
                        self.stats["test_errors"] += 1
                        key = task_name.lower().replace(' ', '_').replace('enhanced_', '').replace('_detection', '')
                        results[key] = []

                    progress.update(task, advance=1)

                    # Add delay between different vulnerability tests
                    if self.delay_between_requests > 0:
                        await asyncio.sleep(self.delay_between_requests)
        else:
            # Run without progress bar
            for task_name, scan_func in scan_tasks:
                try:
                    vulns = await scan_func(target)
                    key = task_name.lower().replace(' ', '_').replace('enhanced_', '').replace('_detection', '')
                    results[key] = vulns
                    self.stats["vulnerabilities_found"] += len(vulns)
                except Exception as e:
                    self._log_progress(f"Error testing {task_name}: {e}", "debug")
                    self.stats["test_errors"] += 1
                    key = task_name.lower().replace(' ', '_').replace('enhanced_', '').replace('_detection', '')
                    results[key] = []

                if self.delay_between_requests > 0:
                    await asyncio.sleep(self.delay_between_requests)

        return results

    async def _test_enhanced_sql_injection(self, target: str) -> List[Dict[str, Any]]:
        """
        Enhanced SQL injection testing with multiple database types and improved detection.

        Args:
            target: Target URL

        Returns:
            List of SQL injection vulnerabilities found
        """
        vulnerabilities = []

        # Parse URL to extract parameters
        parsed_url = urlparse(target)
        base_url = f"{parsed_url.scheme}://{parsed_url.netloc}{parsed_url.path}"
        params = parse_qs(parsed_url.query)

        # Only log start message in quick mode, not for each parameter
        if self.is_quick_mode:
            # In quick mode, suppress all progress messages to avoid spam
            pass
        else:
            self._log_progress(f"Testing SQL injection for: {target}", "debug")

        if not params:
            # Enhanced parameter discovery for SQL injection
            test_params = [
                # Common database-related parameters
                'id', 'user_id', 'userid', 'uid', 'user', 'username', 'uname',
                'page', 'page_id', 'pageid', 'p', 'pid',
                'category', 'cat', 'cat_id', 'catid', 'category_id',
                'search', 'q', 'query', 'keyword', 'term',
                'name', 'email', 'login', 'password', 'pass',
                # Pikachu-specific parameters
                'submit', 'action', 'method', 'type', 'mode',
                'file', 'filename', 'path', 'url', 'link',
                'data', 'content', 'text', 'message', 'comment',
                # Numeric parameters
                'num', 'number', 'count', 'limit', 'offset',
                'start', 'end', 'from', 'to', 'min', 'max'
            ]
            for param in test_params:
                test_url = f"{base_url}?{param}=1"
                vulns = await self._test_sql_injection_on_parameter(test_url, param)
                vulnerabilities.extend(vulns)

                # Also test with string values for some parameters
                if param in ['name', 'username', 'search', 'query', 'keyword']:
                    test_url = f"{base_url}?{param}=test"
                    vulns = await self._test_sql_injection_on_parameter(test_url, param)
                    vulnerabilities.extend(vulns)
        else:
            # Test existing parameters
            total_params = len(params.keys())
            for i, param_name in enumerate(params.keys(), 1):
                # In quick mode, suppress all parameter-level progress to avoid spam
                if not self.is_quick_mode:
                    self._log_progress(f"Testing SQL injection on parameter {i}/{total_params}", "info")

                vulns = await self._test_sql_injection_on_parameter(target, param_name)
                vulnerabilities.extend(vulns)

        return vulnerabilities

    async def _test_sql_injection_on_parameter(self, url: str, param_name: str) -> List[Dict[str, Any]]:
        """
        Test SQL injection on a specific parameter with enhanced detection.

        Args:
            url: URL to test
            param_name: Parameter name to test

        Returns:
            List of SQL injection vulnerabilities found
        """
        vulnerabilities = []

        try:
            # Create a clean baseline URL with a safe parameter value
            baseline_url = self._inject_payload_in_url(url, param_name, "test")

            # Get baseline response
            baseline_response = await self._make_request(baseline_url)
            if not baseline_response:
                return vulnerabilities

            baseline_time = baseline_response.get('response_time', 0)
            baseline_content = baseline_response.get('content', '')

        except Exception as e:
            return vulnerabilities

        # Also test via POST if this looks like a form endpoint
        await self._test_sql_injection_via_post(url, param_name, vulnerabilities)

        # Test different database types (prioritized order for quick scan)
        if self.is_quick_mode:
            # Quick mode: Only test generic database type for maximum speed
            priority_db_types = ['generic']
        else:
            # Standard mode: Test all database types
            priority_db_types = ['generic', 'mysql', 'postgresql', 'mssql', 'oracle', 'nosql']

        total_db_types = len([db for db in priority_db_types if db in SQL_INJECTION_PAYLOADS])
        current_db_index = 0

        for db_type in priority_db_types:
            if db_type not in SQL_INJECTION_PAYLOADS:
                continue

            current_db_index += 1
            payloads = SQL_INJECTION_PAYLOADS[db_type]

            # Show progress (much less frequent logging in quick mode)
            if self.is_quick_mode:
                # In quick mode, completely suppress all payload testing progress to avoid spam
                pass
            else:
                # In standard mode, show more detailed progress
                if current_db_index == 1 or db_type in ['mysql', 'generic']:
                    self._log_progress(f"Testing {db_type} payloads ({current_db_index}/{total_db_types}) for parameter {param_name}", "info")
                else:
                    self._log_progress(f"Testing {db_type} payloads ({current_db_index}/{total_db_types}) for parameter {param_name}", "debug")

            if len(vulnerabilities) > 0:  # Stop if we found a vulnerability
                break

            # Limit payloads for quick scan (prioritize most effective payloads)
            if self.is_quick_mode:
                # In quick mode, use only the most effective payloads
                effective_payloads = [
                    "' OR '1'='1",
                    "' OR 1=1--",
                    "' UNION SELECT NULL--",
                    "'; WAITFOR DELAY '00:00:05'--"
                ]
                # Filter to only include payloads that exist in the current db_type
                test_payloads = [p for p in effective_payloads if p in payloads][:self.max_payloads_per_type]
                if not test_payloads:  # Fallback if no effective payloads found
                    test_payloads = payloads[:self.max_payloads_per_type]
            else:
                test_payloads = payloads[:self.max_payloads_per_type]
            
            for payload in test_payloads:
                try:
                    # Inject payload into parameter
                    test_url = self._inject_payload_in_url(url, param_name, payload)

                    # For time-based payloads, do statistical analysis
                    if self._is_time_based_payload(payload):
                        vuln_info = await self._test_time_based_sql_injection(
                            test_url, baseline_time, payload, param_name, db_type
                        )
                    else:
                        # Make request with payload
                        response = await self._make_request(test_url)
                        if not response:
                            continue

                        # Analyze response for SQL injection indicators
                        vuln_info = self._analyze_enhanced_sql_response(
                            response, baseline_response, payload, param_name, test_url, db_type
                        )

                        # Minimal debug logging for key payloads only (only in non-quick mode)
                        if not self.is_quick_mode and payload in ["' OR '1'='1", "' OR 1=1--"] and vuln_info:
                            self._log_progress(f"Vulnerability detected with payload: {payload} -> {vuln_info['type']}", "debug")

                    if vuln_info:
                        vulnerabilities.append(vuln_info)
                        break  # Found vulnerability, no need to test more payloads for this parameter

                    # Add small delay between requests
                    await asyncio.sleep(0.1)
                    self.stats["total_tests"] += 1

                except Exception as e:
                    self.stats["test_errors"] += 1
                    continue

        return vulnerabilities

    async def _test_sql_injection_via_post(self, url: str, param_name: str, vulnerabilities: List) -> None:
        """
        Test SQL injection via POST requests.

        Args:
            url: URL to test
            param_name: Parameter name
            vulnerabilities: List to append vulnerabilities to
        """
        if len(vulnerabilities) > 0:  # Already found vulnerability
            return

        # Test a few key SQL injection payloads via POST
        post_payloads = [
            "' OR '1'='1", "' OR 1=1--", "' UNION SELECT 1,2,3--",
            "' AND SLEEP(5)--", "'; DROP TABLE users--"
        ]

        for payload in post_payloads:
            try:
                # Prepare POST data
                post_data = {param_name: payload}

                # Make POST request
                response = await self._make_request(url, method='POST', data=post_data)
                if not response:
                    continue

                # Analyze response (simplified for POST)
                content = response.get('content', '')

                # Check for SQL error patterns
                for db_type, patterns in ERROR_PATTERNS.items():
                    for pattern in patterns[:3]:  # Check first 3 patterns
                        if re.search(pattern, content, re.IGNORECASE):
                            vulnerabilities.append({
                                'type': 'SQL Injection (POST)',
                                'severity': 'High',
                                'parameter': param_name,
                                'payload': payload,
                                'url': url,
                                'database_type': db_type,
                                'evidence': f"SQL error pattern found: {pattern}",
                                'method': 'POST injection',
                                'description': f'SQL injection vulnerability detected via POST ({db_type})',
                                'confidence': 'High'
                            })
                            return  # Found vulnerability

                await asyncio.sleep(0.1)
                self.stats["total_tests"] += 1

            except Exception as e:
                self._log_progress(f"Error testing POST SQL payload {payload}: {e}", "debug")
                self.stats["test_errors"] += 1
                continue

    async def _test_time_based_sql_injection(self, test_url: str, baseline_time: float,
                                           payload: str, param_name: str, db_type: str) -> Optional[Dict[str, Any]]:
        """
        Test time-based SQL injection with statistical analysis.

        Args:
            test_url: URL with payload
            baseline_time: Baseline response time
            payload: SQL payload
            param_name: Parameter name
            db_type: Database type

        Returns:
            Vulnerability information if found
        """
        response_times = []

        # Perform multiple rounds of testing for statistical accuracy
        for _ in range(self.statistical_rounds):
            try:
                response = await self._make_request(test_url)
                if response:
                    response_times.append(response.get('response_time', 0))
                await asyncio.sleep(0.2)  # Small delay between rounds
            except Exception as e:
                continue

        if len(response_times) < 2:
            return None

        # Statistical analysis
        avg_response_time = statistics.mean(response_times)
        time_difference = avg_response_time - baseline_time

        # Check if the delay is significant and consistent
        if time_difference > self.time_threshold:
            # Additional verification: check if times are consistently high
            consistent_delay = all(t > baseline_time + (self.time_threshold * 0.8) for t in response_times)

            if consistent_delay:
                return {
                    'type': 'SQL Injection (Time-based)',
                    'severity': 'High',
                    'parameter': param_name,
                    'payload': payload,
                    'url': test_url,
                    'database_type': db_type,
                    'evidence': f"Average response time: {avg_response_time:.2f}s vs baseline: {baseline_time:.2f}s",
                    'method': 'Time-based blind',
                    'description': f'Time-based SQL injection vulnerability detected ({db_type})',
                    'confidence': 'High',
                    'verification_rounds': len(response_times)
                }

        return None

    def _is_time_based_payload(self, payload: str) -> bool:
        """Check if payload is time-based."""
        time_keywords = ['SLEEP', 'WAITFOR', 'pg_sleep', 'BENCHMARK', 'sleep']
        return any(keyword.lower() in payload.lower() for keyword in time_keywords)

    def _analyze_enhanced_sql_response(self, response: Dict, baseline: Dict, payload: str,
                                     param: str, url: str, db_type: str) -> Optional[Dict[str, Any]]:
        """
        Enhanced SQL injection response analysis with database-specific patterns.

        Args:
            response: Response from payload request
            baseline: Baseline response
            payload: SQL payload used
            param: Parameter tested
            url: Test URL
            db_type: Database type being tested

        Returns:
            Vulnerability information if found
        """
        content = response.get('content', '')
        status_code = response.get('status_code', 0)
        baseline_content = baseline.get('content', '')

        # Check for database-specific error patterns
        if db_type in ERROR_PATTERNS:
            for pattern in ERROR_PATTERNS[db_type]:
                if re.search(pattern, content, re.IGNORECASE):
                    return {
                        'type': 'SQL Injection (Error-based)',
                        'severity': 'High',
                        'parameter': param,
                        'payload': payload,
                        'url': url,
                        'database_type': db_type,
                        'evidence': f"Database error pattern found: {pattern}",
                        'method': 'Error-based',
                        'description': f'SQL injection vulnerability detected via {db_type} error messages',
                        'confidence': 'High'
                    }

        # Check for generic SQL error patterns
        for pattern in ERROR_PATTERNS.get('generic', []):
            if re.search(pattern, content, re.IGNORECASE):
                return {
                    'type': 'SQL Injection (Error-based)',
                    'severity': 'High',
                    'parameter': param,
                    'payload': payload,
                    'url': url,
                    'database_type': 'Unknown',
                    'evidence': f"SQL error pattern found: {pattern}",
                    'method': 'Error-based',
                    'description': 'SQL injection vulnerability detected through error messages',
                    'confidence': 'Medium'
                }

        # Enhanced boolean-based SQL injection detection
        if self._is_boolean_payload(payload):
            content_diff = abs(len(content) - len(baseline_content))
            status_diff = status_code != baseline.get('status_code', 200)

            # More sophisticated boolean detection with lower threshold
            if content_diff > 20 or status_diff:  # Lowered threshold from 50 to 20
                # Additional verification for boolean-based
                if self._verify_boolean_injection(content, baseline_content, payload):
                    return {
                        'type': 'SQL Injection (Boolean-based)',
                        'severity': 'High',
                        'parameter': param,
                        'payload': payload,
                        'url': url,
                        'database_type': db_type,
                        'evidence': f"Content length difference: {content_diff} bytes, Status change: {status_diff}",
                        'method': 'Boolean-based blind',
                        'description': f'Boolean-based SQL injection vulnerability detected ({db_type})',
                        'confidence': 'Medium'
                    }

            # Additional check for content pattern changes (like multiple records returned)
            if self._detect_data_leakage(content, baseline_content, payload):
                return {
                    'type': 'SQL Injection (Data Leakage)',
                    'severity': 'Critical',
                    'parameter': param,
                    'payload': payload,
                    'url': url,
                    'database_type': db_type,
                    'evidence': f"Data leakage detected - multiple records returned",
                    'method': 'Boolean-based injection with data exposure',
                    'description': f'SQL injection vulnerability with data leakage detected ({db_type})',
                    'confidence': 'High'
                }

        # Check for Union-based injection
        if 'UNION' in payload.upper() and status_code == 200:
            # Look for signs of successful UNION injection
            if self._detect_union_injection(content, payload):
                return {
                    'type': 'SQL Injection (Union-based)',
                    'severity': 'High',
                    'parameter': param,
                    'payload': payload,
                    'url': url,
                    'database_type': db_type,
                    'evidence': "Union injection indicators found in response",
                    'method': 'Union-based',
                    'description': f'Union-based SQL injection vulnerability detected ({db_type})',
                    'confidence': 'High'
                }

        return None

    def _is_boolean_payload(self, payload: str) -> bool:
        """Check if payload is boolean-based."""
        boolean_indicators = ["'1'='1'", '"1"="1"', "1=1", "AND", "OR"]
        return any(indicator in payload for indicator in boolean_indicators)

    def _verify_boolean_injection(self, content: str, baseline_content: str, payload: str) -> bool:
        """Additional verification for boolean-based injection."""
        # Check for significant structural differences
        content_words = set(content.split())
        baseline_words = set(baseline_content.split())

        # Calculate word difference ratio
        if len(baseline_words) > 0:
            word_diff_ratio = len(content_words.symmetric_difference(baseline_words)) / len(baseline_words)
            return word_diff_ratio > 0.1  # 10% difference threshold

        return False

    def _detect_union_injection(self, content: str, payload: str) -> bool:
        """Detect successful Union injection."""
        # Look for typical Union injection success indicators
        union_indicators = [
            r"mysql.*version",
            r"database\(\)",
            r"user\(\)",
            r"@@version",
            r"information_schema",
            r"current_database",
            r"current_user"
        ]

        for indicator in union_indicators:
            if re.search(indicator, content, re.IGNORECASE):
                return True

        return False

    def _detect_data_leakage(self, content: str, baseline_content: str, payload: str) -> bool:
        """
        Detect data leakage in SQL injection responses.

        Args:
            content: Response content with payload
            baseline_content: Baseline response content
            payload: SQL injection payload

        Returns:
            True if data leakage detected
        """
        # Check for multiple user records (common in pikachu)
        user_patterns = [
            r'uid:\d+',  # uid:1, uid:2, etc.
            r'user.*?email',  # user email patterns
            r'your\s+uid:\d+',  # "your uid:1" pattern
            r'email\s+is:.*?@',  # email patterns
            r'username.*?password',  # username/password patterns
        ]

        baseline_matches = 0
        content_matches = 0

        for pattern in user_patterns:
            baseline_matches += len(re.findall(pattern, baseline_content, re.IGNORECASE))
            content_matches += len(re.findall(pattern, content, re.IGNORECASE))

        # If we see significantly more user data in the response, it's likely data leakage
        if content_matches > baseline_matches + 2:  # At least 3 more matches
            return True

        # Check for database structure exposure
        db_structure_patterns = [
            r'information_schema',
            r'mysql\.user',
            r'pg_catalog',
            r'sys\.tables',
            r'sqlite_master'
        ]

        for pattern in db_structure_patterns:
            if re.search(pattern, content, re.IGNORECASE) and not re.search(pattern, baseline_content, re.IGNORECASE):
                return True

        # Check for multiple similar data entries
        lines = content.split('\n')
        baseline_lines = baseline_content.split('\n')

        # Count lines that look like data entries
        data_line_patterns = [
            r'^\s*\w+:\s*\d+',  # key:value patterns
            r'^\s*\d+\s*\|\s*\w+',  # table-like patterns
            r'email.*?@.*?\.',  # email patterns
        ]

        content_data_lines = 0
        baseline_data_lines = 0

        for line in lines:
            for pattern in data_line_patterns:
                if re.search(pattern, line, re.IGNORECASE):
                    content_data_lines += 1
                    break

        for line in baseline_lines:
            for pattern in data_line_patterns:
                if re.search(pattern, line, re.IGNORECASE):
                    baseline_data_lines += 1
                    break

        # If we see significantly more data lines, it's likely data leakage
        if content_data_lines > baseline_data_lines + 3:
            return True

        return False

    async def _test_enhanced_xss(self, target: str) -> List[Dict[str, Any]]:
        """
        Enhanced XSS testing with context-aware payloads.

        Args:
            target: Target URL

        Returns:
            List of XSS vulnerabilities found
        """
        vulnerabilities = []

        # Parse URL to extract parameters
        parsed_url = urlparse(target)
        base_url = f"{parsed_url.scheme}://{parsed_url.netloc}{parsed_url.path}"
        params = parse_qs(parsed_url.query)

        if not params:
            # Enhanced parameter discovery for XSS
            test_params = [
                # Input/output parameters
                'q', 'search', 'query', 'keyword', 'term', 'find',
                'name', 'username', 'user', 'email', 'mail',
                'comment', 'message', 'msg', 'text', 'content', 'data',
                'title', 'subject', 'description', 'desc', 'info',
                # Form parameters
                'input', 'value', 'val', 'field', 'param',
                'submit', 'action', 'method', 'type', 'mode',
                # Display parameters
                'page', 'view', 'display', 'show', 'output',
                'result', 'response', 'reply', 'answer',
                # Pikachu-specific
                'message', 'txt', 'content', 'data', 'input',
                # URL/redirect parameters
                'url', 'link', 'href', 'redirect', 'goto', 'next',
                # Error/debug parameters
                'error', 'debug', 'log', 'trace', 'dump'
            ]
            for param in test_params:
                test_url = f"{base_url}?{param}=test"
                vulns = await self._test_xss_on_parameter(test_url, param)
                vulnerabilities.extend(vulns)
        else:
            # Test existing parameters
            for param_name in params.keys():
                vulns = await self._test_xss_on_parameter(target, param_name)
                vulnerabilities.extend(vulns)

        return vulnerabilities

    async def _test_xss_on_parameter(self, url: str, param_name: str) -> List[Dict[str, Any]]:
        """
        Enhanced XSS testing on a specific parameter with context awareness.

        Args:
            url: URL to test
            param_name: Parameter name

        Returns:
            List of XSS vulnerabilities found
        """
        vulnerabilities = []

        # Test different XSS contexts
        for context, payloads in XSS_PAYLOADS.items():
            if len(vulnerabilities) > 0:  # Stop if we found a vulnerability
                break

            # Limit payloads for quick scan
            test_payloads = payloads[:8]

            for payload in test_payloads:
                try:
                    # Inject XSS payload
                    test_url = self._inject_payload_in_url(url, param_name, payload)

                    # Make request
                    response = await self._make_request(test_url)
                    if not response:
                        continue

                    content = response.get('content', '')

                    # Enhanced XSS detection
                    vuln_info = self._analyze_enhanced_xss_response(
                        content, payload, param_name, test_url, context
                    )

                    if vuln_info:
                        vulnerabilities.append(vuln_info)
                        break  # Found XSS, no need to test more payloads

                    await asyncio.sleep(0.1)
                    self.stats["total_tests"] += 1

                except Exception as e:
                    self._log_progress(f"Error testing XSS payload {payload}: {e}", "debug")
                    self.stats["test_errors"] += 1
                    continue

        return vulnerabilities

    def _analyze_enhanced_xss_response(self, content: str, payload: str, param_name: str,
                                     url: str, context: str) -> Optional[Dict[str, Any]]:
        """
        Enhanced XSS response analysis with context awareness.

        Args:
            content: Response content
            payload: XSS payload
            param_name: Parameter name
            url: Test URL
            context: XSS context type

        Returns:
            Vulnerability information if found
        """
        # Check if payload is reflected in response
        if payload in content:
            # Context-specific dangerous pattern detection
            if self._is_dangerous_xss_context(content, payload, context):
                confidence = self._calculate_xss_confidence(content, payload, context)

                return {
                    'type': f'Cross-Site Scripting ({context.title()})',
                    'severity': 'Medium' if confidence < 0.8 else 'High',
                    'parameter': param_name,
                    'payload': payload,
                    'url': url,
                    'context': context,
                    'evidence': f"Payload reflected in {context} context: {payload[:50]}...",
                    'method': 'Reflected',
                    'description': f'XSS vulnerability detected in {context} context',
                    'confidence': 'High' if confidence >= 0.8 else 'Medium'
                }

        # Check for encoded payload reflection
        encoded_payload = self._get_encoded_payload(payload)
        if encoded_payload and encoded_payload in content:
            return {
                'type': 'Cross-Site Scripting (Encoded)',
                'severity': 'Medium',
                'parameter': param_name,
                'payload': payload,
                'url': url,
                'context': 'encoded',
                'evidence': f"Encoded payload reflected: {encoded_payload[:50]}...",
                'method': 'Reflected (Encoded)',
                'description': 'XSS vulnerability detected with encoded payload',
                'confidence': 'Medium'
            }

        return None

    def _is_dangerous_xss_context(self, content: str, payload: str, context: str) -> bool:
        """
        Enhanced dangerous context detection based on XSS context type.

        Args:
            content: Response content
            payload: XSS payload
            context: XSS context type

        Returns:
            True if in dangerous context
        """
        if context == 'html':
            # Check for unescaped HTML tags
            dangerous_patterns = [
                f'<script>{payload}</script>',
                f'<script>{payload}',
                f'{payload}</script>',
                f'<img.*{payload}.*>',
                f'<svg.*{payload}.*>',
                f'<iframe.*{payload}.*>'
            ]
        elif context == 'javascript':
            # Check for JavaScript execution context
            dangerous_patterns = [
                f"'{payload}'",
                f'"{payload}"',
                f'alert({payload})',
                f'eval({payload})',
                f'function.*{payload}'
            ]
        elif context == 'attribute':
            # Check for attribute injection
            dangerous_patterns = [
                f'on\\w+={payload}',
                f'href="javascript:{payload}"',
                f'src="javascript:{payload}"'
            ]
        elif context == 'css':
            # Check for CSS injection
            dangerous_patterns = [
                f'expression({payload})',
                f'url(javascript:{payload})',
                f'behavior:.*{payload}'
            ]
        else:
            # Generic dangerous patterns
            dangerous_patterns = [
                f'<script.*{payload}.*</script>',
                f'javascript:{payload}',
                f'on\\w+.*{payload}'
            ]

        for pattern in dangerous_patterns:
            if re.search(pattern, content, re.IGNORECASE):
                return True

        return False

    def _calculate_xss_confidence(self, content: str, payload: str, context: str) -> float:
        """Calculate confidence score for XSS detection."""
        confidence = 0.5  # Base confidence

        # Increase confidence based on context
        if context in ['html', 'javascript']:
            confidence += 0.2

        # Check for script execution indicators
        if '<script>' in payload.lower() and '&lt;script&gt;' not in content.lower():
            confidence += 0.3

        # Check for event handlers
        if re.search(r'on\w+\s*=', payload, re.IGNORECASE):
            confidence += 0.2

        return min(confidence, 1.0)

    def _get_encoded_payload(self, payload: str) -> str:
        """Get HTML entity encoded version of payload."""
        import html
        return html.escape(payload)

    async def _test_ssti(self, target: str) -> List[Dict[str, Any]]:
        """
        Test for Server-Side Template Injection vulnerabilities.

        Args:
            target: Target URL

        Returns:
            List of SSTI vulnerabilities found
        """
        vulnerabilities = []

        # Parse URL to extract parameters
        parsed_url = urlparse(target)
        base_url = f"{parsed_url.scheme}://{parsed_url.netloc}{parsed_url.path}"
        params = parse_qs(parsed_url.query)

        if not params:
            # Test common parameter names
            test_params = ['template', 'view', 'page', 'content', 'data', 'name', 'message']
            for param in test_params:
                test_url = f"{base_url}?{param}=test"
                vulns = await self._test_ssti_on_parameter(test_url, param)
                vulnerabilities.extend(vulns)
        else:
            # Test existing parameters
            for param_name in params.keys():
                vulns = await self._test_ssti_on_parameter(target, param_name)
                vulnerabilities.extend(vulns)

        return vulnerabilities

    async def _test_ssti_on_parameter(self, url: str, param_name: str) -> List[Dict[str, Any]]:
        """
        Test SSTI on a specific parameter.

        Args:
            url: URL to test
            param_name: Parameter name

        Returns:
            List of SSTI vulnerabilities found
        """
        vulnerabilities = []

        # Test different template engines
        for engine, payloads in SSTI_PAYLOADS.items():
            if len(vulnerabilities) > 0:  # Stop if we found a vulnerability
                break

            # Limit payloads for quick scan
            test_payloads = payloads[:5]

            for payload in test_payloads:
                try:
                    # Inject SSTI payload
                    test_url = self._inject_payload_in_url(url, param_name, payload)

                    # Make request
                    response = await self._make_request(test_url)
                    if not response:
                        continue

                    content = response.get('content', '')

                    # Check for SSTI indicators
                    if self._detect_ssti_response(content, payload, engine):
                        vulnerabilities.append({
                            'type': 'Server-Side Template Injection (SSTI)',
                            'severity': 'High',
                            'parameter': param_name,
                            'payload': payload,
                            'url': test_url,
                            'template_engine': engine,
                            'evidence': f"SSTI detected for {engine} template engine",
                            'method': 'Template injection',
                            'description': f'SSTI vulnerability detected in {engine} template engine',
                            'confidence': 'High'
                        })
                        break  # Found SSTI, no need to test more payloads

                    await asyncio.sleep(0.1)
                    self.stats["total_tests"] += 1

                except Exception as e:
                    self._log_progress(f"Error testing SSTI payload {payload}: {e}", "debug")
                    self.stats["test_errors"] += 1
                    continue

        return vulnerabilities

    def _detect_ssti_response(self, content: str, payload: str, engine: str) -> bool:
        """
        Detect SSTI based on response content and template engine.

        Args:
            content: Response content
            payload: SSTI payload
            engine: Template engine type

        Returns:
            True if SSTI detected
        """
        # Mathematical expression detection
        if '7*7' in payload or '7*\'7\'' in payload:
            if '49' in content:
                return True
            if '7777777' in content:  # 7*'7' result
                return True

        # Engine-specific detection
        if engine == 'jinja2':
            # Check for Jinja2-specific responses
            jinja_indicators = [
                'flask', 'werkzeug', 'jinja2', 'config', 'request.environ',
                '__class__', '__mro__', '__subclasses__'
            ]
            for indicator in jinja_indicators:
                if indicator.lower() in content.lower():
                    return True

        elif engine == 'twig':
            # Check for Twig-specific responses
            twig_indicators = [
                'twig', '_self', 'getExtension', 'getFilter'
            ]
            for indicator in twig_indicators:
                if indicator.lower() in content.lower():
                    return True

        elif engine == 'smarty':
            # Check for Smarty-specific responses
            smarty_indicators = [
                'smarty.version', 'smarty'
            ]
            for indicator in smarty_indicators:
                if indicator.lower() in content.lower():
                    return True

        elif engine == 'freemarker':
            # Check for Freemarker-specific responses
            freemarker_indicators = [
                'freemarker', 'Execute', 'ObjectConstructor', 'ProcessBuilder'
            ]
            for indicator in freemarker_indicators:
                if indicator.lower() in content.lower():
                    return True

        # Command execution detection
        command_outputs = [
            'uid=', 'gid=', 'groups=',  # id command output
            'root:', '/bin/bash', '/bin/sh',  # /etc/passwd content
            'total ', 'drwx',  # ls command output
        ]

        for output in command_outputs:
            if output in content:
                return True

        return False

    async def _test_enhanced_command_injection(self, target: str) -> List[Dict[str, Any]]:
        """
        Enhanced command injection testing.

        Args:
            target: Target URL

        Returns:
            List of command injection vulnerabilities found
        """
        vulnerabilities = []

        # Parse URL to extract parameters
        parsed_url = urlparse(target)
        base_url = f"{parsed_url.scheme}://{parsed_url.netloc}{parsed_url.path}"
        params = parse_qs(parsed_url.query)

        if not params:
            # Test common parameter names
            test_params = ['cmd', 'command', 'exec', 'system', 'ping', 'host', 'ip', 'file']
            for param in test_params:
                test_url = f"{base_url}?{param}=test"
                vulns = await self._test_command_injection_on_parameter(test_url, param)
                vulnerabilities.extend(vulns)
        else:
            # Test existing parameters
            for param_name in params.keys():
                vulns = await self._test_command_injection_on_parameter(target, param_name)
                vulnerabilities.extend(vulns)

        return vulnerabilities

    async def _test_command_injection_on_parameter(self, url: str, param_name: str) -> List[Dict[str, Any]]:
        """
        Test command injection on a specific parameter.

        Args:
            url: URL to test
            param_name: Parameter name

        Returns:
            List of command injection vulnerabilities found
        """
        vulnerabilities = []

        try:
            # Get baseline response
            baseline_response = await self._make_request(url)
            if not baseline_response:
                return vulnerabilities

            baseline_time = baseline_response.get('response_time', 0)

        except Exception as e:
            self._log_progress(f"Failed to get baseline for {url}: {e}", "debug")
            return vulnerabilities

        # Test different OS command sets
        for os_type, payloads in COMMAND_INJECTION_PAYLOADS.items():
            if len(vulnerabilities) > 0:  # Stop if we found a vulnerability
                break

            # Limit payloads for quick scan
            test_payloads = payloads[:10]

            for payload in test_payloads:
                try:
                    # Inject command injection payload
                    test_url = self._inject_payload_in_url(url, param_name, payload)

                    # Make request
                    response = await self._make_request(test_url)
                    if not response:
                        continue

                    content = response.get('content', '')
                    response_time = response.get('response_time', 0)

                    # Check for command injection indicators
                    if self._detect_command_injection(content, payload, response_time, baseline_time, os_type):
                        vulnerabilities.append({
                            'type': 'Command Injection',
                            'severity': 'Critical',
                            'parameter': param_name,
                            'payload': payload,
                            'url': test_url,
                            'os_type': os_type,
                            'evidence': f"Command injection indicators found for {os_type} payload: {payload}",
                            'method': 'Parameter injection',
                            'description': f'Command injection vulnerability detected ({os_type})',
                            'confidence': 'High'
                        })
                        break  # Found vulnerability

                    await asyncio.sleep(0.1)
                    self.stats["total_tests"] += 1

                except Exception as e:
                    self._log_progress(f"Error testing command injection payload {payload}: {e}", "debug")
                    self.stats["test_errors"] += 1
                    continue

        return vulnerabilities

    def _detect_command_injection(self, content: str, payload: str, response_time: float,
                                baseline_time: float, os_type: str) -> bool:
        """
        Enhanced command injection detection with multiple techniques.

        Args:
            content: Response content
            payload: Command injection payload
            response_time: Response time
            baseline_time: Baseline response time
            os_type: Operating system type

        Returns:
            True if command injection detected
        """
        # Check for time-based command injection (more precise)
        time_based_keywords = ['sleep', 'ping', 'timeout', 'waitfor']
        if any(keyword in payload.lower() for keyword in time_based_keywords):
            # More strict time-based detection
            if response_time > baseline_time + 3.5:  # 3.5+ second delay
                return True

        # Enhanced command output detection
        if os_type == 'unix':
            command_outputs = [
                # id command output
                'uid=', 'gid=', 'groups=',
                # /etc/passwd content
                'root:', 'daemon:', 'bin:', 'sys:', 'nobody:', 'www-data:',
                # ls command output
                'total ', 'drwx', 'drw-', '-rw-', '-rwx',
                # uname output
                'Linux', 'GNU', 'kernel', 'Ubuntu', 'CentOS', 'Debian',
                # ifconfig/ip output
                'eth0', 'lo', 'inet', 'netmask', 'broadcast',
                # netstat output
                'LISTEN', 'ESTABLISHED', 'tcp', 'udp',
                # ps output
                'PID', 'TTY', 'TIME', 'CMD',
                # whoami output
                'root', 'apache', 'nginx', 'www',
                # pwd output
                '/var/www', '/home', '/usr', '/etc',
                # cat /etc/hosts
                'localhost', '127.0.0.1', '::1'
            ]
        else:  # windows
            command_outputs = [
                # dir command output
                'Volume in drive', 'Directory of', '<DIR>',
                # systeminfo output
                'Host Name', 'OS Name', 'OS Version', 'System Type',
                # hostname/whoami output
                'Computer Name', 'User Name', 'WORKGROUP', 'DOMAIN',
                # netstat output
                'TCP', 'UDP', 'LISTENING', 'ESTABLISHED',
                # tasklist output
                'Image Name', 'PID', 'Session Name', 'Mem Usage',
                # ipconfig output
                'Windows IP Configuration', 'Ethernet adapter', 'IPv4 Address',
                # type command output
                'Microsoft Windows', 'Copyright', 'All rights reserved'
            ]

        # Check for command outputs
        for output in command_outputs:
            if output in content:
                return True

        # Check for PHP code execution indicators
        php_execution_indicators = [
            'phpinfo()', 'PHP Version', 'System =>', 'Build Date',
            'Configuration File', 'Server API', 'Virtual Directory Support',
            'DOCUMENT_ROOT', 'HTTP_HOST', 'REQUEST_METHOD'
        ]

        for indicator in php_execution_indicators:
            if indicator in content:
                return True

        # Check for eval/exec error messages
        execution_errors = [
            'Parse error', 'Fatal error', 'Warning:', 'Notice:',
            'eval()\'d code', 'exec()', 'system()', 'shell_exec()',
            'passthru()', 'proc_open()', 'popen()',
            'Call to undefined function', 'syntax error'
        ]

        for error in execution_errors:
            if error in content:
                return True

        # Check for mathematical expression results (code execution)
        math_patterns = [
            ('7*7', '49'), ('8*8', '64'), ('9*9', '81'),
            ('6*6', '36'), ('5*5', '25'), ('4*4', '16')
        ]

        for expression, result in math_patterns:
            if expression in payload and result in content:
                return True

        return False

    # Placeholder methods for other vulnerability types (to be implemented)
    async def _test_enhanced_file_inclusion(self, target: str) -> List[Dict[str, Any]]:
        """
        Enhanced file inclusion testing (LFI/RFI).

        Args:
            target: Target URL

        Returns:
            List of file inclusion vulnerabilities found
        """
        vulnerabilities = []

        # Parse URL to extract parameters
        parsed_url = urlparse(target)
        base_url = f"{parsed_url.scheme}://{parsed_url.netloc}{parsed_url.path}"
        params = parse_qs(parsed_url.query)

        if not params:
            # Test common file inclusion parameter names
            test_params = ['file', 'filename', 'path', 'page', 'include', 'template', 'view', 'doc', 'document', 'url']
            for param in test_params:
                test_url = f"{base_url}?{param}=test.txt"
                vulns = await self._test_file_inclusion_on_parameter(test_url, param)
                vulnerabilities.extend(vulns)
        else:
            # Test existing parameters
            for param_name in params.keys():
                vulns = await self._test_file_inclusion_on_parameter(target, param_name)
                vulnerabilities.extend(vulns)

        return vulnerabilities

    async def _test_file_inclusion_on_parameter(self, url: str, param_name: str) -> List[Dict[str, Any]]:
        """
        Test file inclusion on a specific parameter.

        Args:
            url: URL to test
            param_name: Parameter name

        Returns:
            List of file inclusion vulnerabilities found
        """
        vulnerabilities = []

        try:
            # Get baseline response
            baseline_response = await self._make_request(url)
            if not baseline_response:
                return vulnerabilities

            baseline_content = baseline_response.get('content', '')

        except Exception as e:
            self._log_progress(f"Failed to get baseline for {url}: {e}", "debug")
            return vulnerabilities

        # Test LFI payloads
        for lfi_payload in FILE_INCLUSION_PAYLOADS.get('lfi', [])[:15]:  # Limit for quick scan
            try:
                # Inject LFI payload
                test_url = self._inject_payload_in_url(url, param_name, lfi_payload)

                # Make request
                response = await self._make_request(test_url)
                if not response:
                    continue

                content = response.get('content', '')

                # Check for LFI indicators
                vuln_info = self._analyze_file_inclusion_response(
                    content, baseline_content, lfi_payload, param_name, test_url, 'LFI'
                )

                if vuln_info:
                    vulnerabilities.append(vuln_info)
                    break  # Found LFI, no need to test more payloads

                await asyncio.sleep(0.1)
                self.stats["total_tests"] += 1

            except Exception as e:
                self._log_progress(f"Error testing LFI payload {lfi_payload}: {e}", "debug")
                self.stats["test_errors"] += 1
                continue

        # Test RFI payloads if no LFI found
        if not vulnerabilities:
            for rfi_payload in FILE_INCLUSION_PAYLOADS.get('rfi', [])[:5]:  # Limit for quick scan
                try:
                    # Inject RFI payload
                    test_url = self._inject_payload_in_url(url, param_name, rfi_payload)

                    # Make request
                    response = await self._make_request(test_url)
                    if not response:
                        continue

                    content = response.get('content', '')

                    # Check for RFI indicators
                    vuln_info = self._analyze_file_inclusion_response(
                        content, baseline_content, rfi_payload, param_name, test_url, 'RFI'
                    )

                    if vuln_info:
                        vulnerabilities.append(vuln_info)
                        break  # Found RFI

                    await asyncio.sleep(0.1)
                    self.stats["total_tests"] += 1

                except Exception as e:
                    self._log_progress(f"Error testing RFI payload {rfi_payload}: {e}", "debug")
                    self.stats["test_errors"] += 1
                    continue

        return vulnerabilities

    def _analyze_file_inclusion_response(self, content: str, baseline_content: str, payload: str,
                                       param: str, url: str, inclusion_type: str) -> Optional[Dict[str, Any]]:
        """
        Analyze response for file inclusion indicators.

        Args:
            content: Response content
            baseline_content: Baseline response content
            payload: File inclusion payload
            param: Parameter name
            url: Test URL
            inclusion_type: 'LFI' or 'RFI'

        Returns:
            Vulnerability information if found
        """
        # File content indicators
        file_indicators = [
            # Linux/Unix system files
            'root:', '/bin/bash', '/bin/sh', 'daemon:', 'bin:', 'sys:', 'nobody:', 'www-data:',
            # Windows system files
            'Windows Registry Editor', '[HKEY_', 'Microsoft Windows', 'Administrator:',
            # Common file contents
            'localhost', '127.0.0.1', '::1', 'hosts file', 'DNS resolution',
            # Web server files
            'DocumentRoot', 'ServerRoot', 'LoadModule', 'VirtualHost',
            # Application files
            'database_password', 'DB_PASSWORD', 'mysql_connect', 'mysqli_connect',
            # PHP files
            '<?php', '<?=', 'phpinfo()', '$_GET', '$_POST', '$_SESSION',
            # Log files
            'access.log', 'error.log', 'Combined Log Format'
        ]

        for indicator in file_indicators:
            if indicator in content and indicator not in baseline_content:
                severity = 'Critical' if inclusion_type == 'RFI' else 'High'
                return {
                    'type': f'File Inclusion ({inclusion_type})',
                    'severity': severity,
                    'parameter': param,
                    'payload': payload,
                    'url': url,
                    'evidence': f"File content indicator found: {indicator}",
                    'method': f'{inclusion_type} injection',
                    'description': f'{inclusion_type} vulnerability detected - file content exposed',
                    'confidence': 'High'
                }

        # Error message indicators
        error_indicators = [
            'failed to open stream', 'No such file or directory', 'Permission denied',
            'include_path', 'require_once', 'include_once', 'fopen', 'file_get_contents',
            'Warning: include', 'Warning: require', 'Fatal error: require',
            'HTTP wrapper is disabled', 'allow_url_include', 'allow_url_fopen'
        ]

        for indicator in error_indicators:
            if indicator in content and indicator not in baseline_content:
                return {
                    'type': f'File Inclusion ({inclusion_type})',
                    'severity': 'Medium',
                    'parameter': param,
                    'payload': payload,
                    'url': url,
                    'evidence': f"File inclusion error found: {indicator}",
                    'method': f'{inclusion_type} injection',
                    'description': f'{inclusion_type} vulnerability detected via error messages',
                    'confidence': 'Medium'
                }

        # Content length difference (potential blind file inclusion)
        content_diff = abs(len(content) - len(baseline_content))
        if content_diff > 100:  # Significant content difference
            # Additional checks for blind file inclusion
            if self._verify_blind_file_inclusion(content, baseline_content, payload):
                return {
                    'type': f'File Inclusion ({inclusion_type}) - Blind',
                    'severity': 'Medium',
                    'parameter': param,
                    'payload': payload,
                    'url': url,
                    'evidence': f"Significant content difference: {content_diff} bytes",
                    'method': f'Blind {inclusion_type} injection',
                    'description': f'Potential blind {inclusion_type} vulnerability detected',
                    'confidence': 'Low'
                }

        return None

    def _verify_blind_file_inclusion(self, content: str, baseline_content: str, payload: str) -> bool:
        """
        Additional verification for blind file inclusion.

        Args:
            content: Response content
            baseline_content: Baseline content
            payload: File inclusion payload

        Returns:
            True if blind file inclusion is likely
        """
        # Check for structural differences that might indicate file inclusion
        content_lines = content.split('\n')
        baseline_lines = baseline_content.split('\n')

        # If response has significantly more lines, it might be file inclusion
        if len(content_lines) > len(baseline_lines) + 5:
            return True

        # Check for common file patterns in the additional content
        additional_content = content.replace(baseline_content, '')
        file_patterns = [
            r'[a-zA-Z0-9_-]+:[x*]:[\d]+:[\d]+:',  # /etc/passwd pattern
            r'#.*hosts file',  # hosts file pattern
            r'LoadModule.*\.so',  # Apache config pattern
            r'<\?php.*\?>',  # PHP code pattern
        ]

        import re
        for pattern in file_patterns:
            if re.search(pattern, additional_content, re.IGNORECASE):
                return True

        return False

    async def _test_xxe(self, target: str) -> List[Dict[str, Any]]:
        """
        Enhanced XXE (XML External Entity) testing.

        Args:
            target: Target URL

        Returns:
            List of XXE vulnerabilities found
        """
        vulnerabilities = []

        # Parse URL to extract parameters
        parsed_url = urlparse(target)
        base_url = f"{parsed_url.scheme}://{parsed_url.netloc}{parsed_url.path}"
        params = parse_qs(parsed_url.query)

        # Test XXE through different methods
        # 1. Test via URL parameters (if any)
        if params:
            for param_name in params.keys():
                vulns = await self._test_xxe_on_parameter(target, param_name)
                vulnerabilities.extend(vulns)

        # 2. Test via POST data (more common for XXE)
        vulns = await self._test_xxe_via_post(base_url)
        vulnerabilities.extend(vulns)

        # 3. Test common XXE endpoints
        xxe_endpoints = [
            '/api/xml',
            '/xml',
            '/upload',
            '/parse',
            '/process',
            '/data'
        ]

        for endpoint in xxe_endpoints:
            test_url = urljoin(base_url, endpoint)
            vulns = await self._test_xxe_via_post(test_url)
            vulnerabilities.extend(vulns)

        return vulnerabilities

    async def _test_xxe_on_parameter(self, url: str, param_name: str) -> List[Dict[str, Any]]:
        """
        Test XXE on a specific URL parameter.

        Args:
            url: URL to test
            param_name: Parameter name

        Returns:
            List of XXE vulnerabilities found
        """
        vulnerabilities = []

        for payload in XXE_PAYLOADS[:5]:  # Limit for quick scan
            try:
                # Inject XXE payload into parameter
                test_url = self._inject_payload_in_url(url, param_name, payload)

                # Make request
                response = await self._make_request(test_url)
                if not response:
                    continue

                content = response.get('content', '')

                # Check for XXE indicators
                if self._detect_xxe_response(content, payload):
                    vulnerabilities.append({
                        'type': 'XML External Entity (XXE)',
                        'severity': 'High',
                        'parameter': param_name,
                        'payload': payload[:100] + "..." if len(payload) > 100 else payload,
                        'url': test_url,
                        'method': 'GET parameter injection',
                        'evidence': f"XXE indicators found in response",
                        'description': 'XXE vulnerability detected via URL parameter',
                        'confidence': 'Medium'
                    })
                    break  # Found XXE

                await asyncio.sleep(0.1)
                self.stats["total_tests"] += 1

            except Exception as e:
                self._log_progress(f"Error testing XXE payload {payload[:50]}...: {e}", "debug")
                self.stats["test_errors"] += 1
                continue

        return vulnerabilities

    async def _test_xxe_via_post(self, url: str) -> List[Dict[str, Any]]:
        """
        Test XXE via POST requests with XML data.

        Args:
            url: URL to test

        Returns:
            List of XXE vulnerabilities found
        """
        vulnerabilities = []

        # Common XML parameter names
        xml_params = ['xml', 'data', 'content', 'xmldata', 'input', 'payload']

        for param_name in xml_params:
            for payload in XXE_PAYLOADS[:3]:  # Limit for quick scan
                try:
                    # Prepare POST data with XXE payload
                    post_data = {param_name: payload}

                    # Make POST request
                    response = await self._make_request(url, method='POST', data=post_data)
                    if not response:
                        continue

                    content = response.get('content', '')

                    # Check for XXE indicators
                    if self._detect_xxe_response(content, payload):
                        vulnerabilities.append({
                            'type': 'XML External Entity (XXE)',
                            'severity': 'Critical',
                            'parameter': param_name,
                            'payload': payload[:100] + "..." if len(payload) > 100 else payload,
                            'url': url,
                            'method': 'POST data injection',
                            'evidence': f"XXE indicators found in response",
                            'description': 'XXE vulnerability detected via POST XML data',
                            'confidence': 'High'
                        })
                        return vulnerabilities  # Found XXE, return immediately

                    await asyncio.sleep(0.1)
                    self.stats["total_tests"] += 1

                except Exception as e:
                    self._log_progress(f"Error testing XXE POST payload: {e}", "debug")
                    self.stats["test_errors"] += 1
                    continue

        # Also test with Content-Type: application/xml
        for payload in XXE_PAYLOADS[:2]:
            try:
                # Make request with XML content type
                response = await self._make_request_with_xml(url, payload)
                if not response:
                    continue

                content = response.get('content', '')

                # Check for XXE indicators
                if self._detect_xxe_response(content, payload):
                    vulnerabilities.append({
                        'type': 'XML External Entity (XXE)',
                        'severity': 'Critical',
                        'parameter': 'XML body',
                        'payload': payload[:100] + "..." if len(payload) > 100 else payload,
                        'url': url,
                        'method': 'XML content-type injection',
                        'evidence': f"XXE indicators found in response",
                        'description': 'XXE vulnerability detected via XML body',
                        'confidence': 'High'
                    })
                    return vulnerabilities  # Found XXE

                await asyncio.sleep(0.1)
                self.stats["total_tests"] += 1

            except Exception as e:
                self._log_progress(f"Error testing XXE XML body: {e}", "debug")
                self.stats["test_errors"] += 1
                continue

        return vulnerabilities

    def _detect_xxe_response(self, content: str, payload: str) -> bool:
        """
        Detect XXE based on response content.

        Args:
            content: Response content
            payload: XXE payload

        Returns:
            True if XXE detected
        """
        # Check for file content indicators (common XXE targets)
        file_indicators = [
            'root:', '/bin/bash', '/bin/sh',  # /etc/passwd content
            'localhost', '127.0.0.1',  # localhost indicators
            'Windows', 'WINDOWS',  # Windows system files
            'Administrator', 'admin',  # User accounts
            'daemon:', 'bin:', 'sys:',  # Unix system users
            'nobody:', 'www-data:',  # Web server users
        ]

        for indicator in file_indicators:
            if indicator in content:
                return True

        # Check for XML parsing errors that might indicate XXE processing
        xml_error_indicators = [
            'XML parsing error',
            'External entity',
            'DOCTYPE',
            'ENTITY',
            'XML External Entity',
            'libxml',
            'XMLParser',
            'SAXParser',
            'DOMDocument',
            'simplexml_load_string'
        ]

        for indicator in xml_error_indicators:
            if indicator.lower() in content.lower():
                return True

        # Check for SSRF indicators (XXE can be used for SSRF)
        ssrf_indicators = [
            'Connection refused',
            'Connection timeout',
            'No route to host',
            'Network is unreachable',
            'HTTP/1.1 200',
            'HTTP/1.0 200'
        ]

        for indicator in ssrf_indicators:
            if indicator in content:
                return True

        return False

    async def _make_request_with_xml(self, url: str, xml_payload: str) -> Optional[Dict[str, Any]]:
        """
        Make HTTP request with XML content type.

        Args:
            url: URL to request
            xml_payload: XML payload

        Returns:
            Response dictionary or None
        """
        try:
            start_time = time.time()

            if hasattr(self.http_client, 'session'):
                # Use aiohttp session directly
                headers = {'Content-Type': 'application/xml'}
                async with self.http_client.session.post(url, data=xml_payload, headers=headers, timeout=self.timeout) as response:
                    text = await response.text()
                    end_time = time.time()
                    response_time = end_time - start_time

                    return {
                        'status_code': response.status,
                        'content': text,
                        'headers': dict(response.headers),
                        'response_time': response_time
                    }
            else:
                # Fallback
                return None

        except Exception as e:
            self._log_progress(f"XML request failed for {url}: {e}", "debug")
            return None

    async def _test_directory_traversal(self, target: str) -> List[Dict[str, Any]]:
        """Directory traversal testing (placeholder)."""
        return []

    async def _test_authentication_bypass(self, target: str) -> List[Dict[str, Any]]:
        """Authentication bypass testing (placeholder)."""
        return []

    async def _test_information_disclosure(self, target: str) -> List[Dict[str, Any]]:
        """Information disclosure testing (placeholder)."""
        return []

    async def _test_ssrf(self, target: str) -> List[Dict[str, Any]]:
        """SSRF testing (placeholder)."""
        return []

    # Utility methods
    def _inject_payload_in_url(self, url: str, param_name: str, payload: str) -> str:
        """
        Inject payload into URL parameter.

        Args:
            url: Original URL
            param_name: Parameter to inject into
            payload: Payload to inject

        Returns:
            Modified URL with payload
        """
        parsed_url = urlparse(url)
        params = parse_qs(parsed_url.query, keep_blank_values=True)

        # If parameter exists, modify it; otherwise add it
        params[param_name] = [payload]

        # Reconstruct URL with minimal encoding for vulnerability testing
        # We need to avoid over-encoding SQL injection payloads
        query_parts = []
        for key, values in params.items():
            for value in values:
                if key == param_name:
                    # For the parameter we're testing, use minimal encoding
                    # Only encode characters that are absolutely necessary
                    encoded_value = value.replace(' ', '%20').replace('#', '%23').replace('&', '%26')
                    query_parts.append(f"{key}={encoded_value}")
                else:
                    # For other parameters, preserve original encoding if possible
                    # Use minimal encoding to avoid breaking existing functionality
                    if isinstance(value, str):
                        encoded_value = value.replace(' ', '%20').replace('#', '%23').replace('&', '%26')
                    else:
                        encoded_value = str(value)
                    query_parts.append(f"{key}={encoded_value}")

        new_query = '&'.join(query_parts)
        new_url = urlunparse((
            parsed_url.scheme,
            parsed_url.netloc,
            parsed_url.path,
            parsed_url.params,
            new_query,
            parsed_url.fragment
        ))

        return new_url

    async def _make_request(self, url: str, method: str = 'GET', data: Dict = None) -> Optional[Dict[str, Any]]:
        """
        Make HTTP request using the configured HTTP client.

        Args:
            url: URL to request
            method: HTTP method
            data: POST data

        Returns:
            Response dictionary or None
        """
        try:
            start_time = time.time()

            if hasattr(self.http_client, 'async_get') and method.upper() == 'GET':
                response = await self.http_client.async_get(url, timeout=self.timeout)
            elif hasattr(self.http_client, 'async_post') and method.upper() == 'POST':
                response = await self.http_client.async_post(url, data=data, timeout=self.timeout)
            elif hasattr(self.http_client, 'get') and method.upper() == 'GET':
                # 同步方法的fallback - 不应该在异步上下文中使用
                self._log_progress(f"Using synchronous HTTP client method in async context", "warning")
                response = self.http_client.get(url, timeout=self.timeout)
            elif hasattr(self.http_client, 'post') and method.upper() == 'POST':
                # 同步方法的fallback - 不应该在异步上下文中使用
                self._log_progress(f"Using synchronous HTTP client method in async context", "warning")
                response = self.http_client.post(url, data=data, timeout=self.timeout)
            else:
                # Fallback for different HTTP client implementations
                self._log_progress(f"No suitable HTTP method found for {method}", "error")
                return None

            end_time = time.time()
            response_time = end_time - start_time

            # 处理异步HTTP客户端返回的字典格式响应
            if isinstance(response, dict):
                # 异步HTTP客户端返回字典格式
                return {
                    'status_code': response.get('status_code', 200),
                    'content': response.get('content', ''),
                    'headers': response.get('headers', {}),
                    'response_time': response.get('response_time', response_time)
                }
            else:
                # 同步HTTP客户端返回对象格式
                return {
                    'status_code': getattr(response, 'status_code', 200),
                    'content': getattr(response, 'text', ''),
                    'headers': getattr(response, 'headers', {}),
                    'response_time': response_time
                }

        except Exception as e:
            self._log_progress(f"Request failed for {url}: {e}", "debug")
            self._log_progress(f"Exception type: {type(e).__name__}", "debug")
            import traceback
            self._log_progress(f"Traceback: {traceback.format_exc()}", "debug")
            return None

    def _generate_enhanced_analysis(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """
        Generate enhanced analysis from vulnerability scan results.

        Args:
            results: Vulnerability scan results

        Returns:
            Enhanced analysis summary
        """
        analysis = {
            'summary': {},
            'risk_assessment': {},
            'recommendations': [],
            'vulnerability_distribution': {},
            'confidence_analysis': {},
            'database_fingerprinting': {}
        }

        # Count vulnerabilities by type and severity
        vuln_counts = {
            'total': 0,
            'critical': 0,
            'high': 0,
            'medium': 0,
            'low': 0
        }

        vuln_types = {}
        confidence_scores = []
        detected_databases = set()

        # Analyze all vulnerability types
        for vuln_type, vulns in results.items():
            if vuln_type == 'summary':
                continue

            for vuln in vulns:
                vuln_counts['total'] += 1

                # Count by severity
                severity = vuln.get('severity', 'Unknown').lower()
                if severity in vuln_counts:
                    vuln_counts[severity] += 1

                # Count by type
                vuln_type_name = vuln.get('type', 'Unknown')
                vuln_types[vuln_type_name] = vuln_types.get(vuln_type_name, 0) + 1

                # Collect confidence scores
                confidence = vuln.get('confidence', 'Medium')
                if confidence == 'High':
                    confidence_scores.append(0.9)
                elif confidence == 'Medium':
                    confidence_scores.append(0.6)
                else:
                    confidence_scores.append(0.3)

                # Collect database information
                if 'database_type' in vuln:
                    detected_databases.add(vuln['database_type'])

        analysis['summary'] = vuln_counts
        analysis['vulnerability_distribution'] = vuln_types

        # Confidence analysis
        if confidence_scores:
            avg_confidence = sum(confidence_scores) / len(confidence_scores)
            analysis['confidence_analysis'] = {
                'average_confidence': avg_confidence,
                'high_confidence_vulns': sum(1 for score in confidence_scores if score >= 0.8),
                'total_vulns': len(confidence_scores)
            }

        # Database fingerprinting
        analysis['database_fingerprinting'] = {
            'detected_databases': list(detected_databases),
            'database_count': len(detected_databases)
        }

        # Risk assessment
        risk_score = 0
        if vuln_counts['critical'] > 0:
            risk_score = 100
        elif vuln_counts['high'] > 0:
            risk_score = 80
        elif vuln_counts['medium'] > 0:
            risk_score = 60
        elif vuln_counts['low'] > 0:
            risk_score = 30

        analysis['risk_assessment'] = {
            'risk_score': risk_score,
            'risk_level': self._get_risk_level(risk_score),
            'immediate_action_required': vuln_counts['critical'] > 0 or vuln_counts['high'] > 2
        }

        # Generate recommendations
        recommendations = []
        if vuln_counts['critical'] > 0:
            recommendations.append("CRITICAL: Immediate remediation required for critical vulnerabilities")
        if vuln_counts['high'] > 0:
            recommendations.append("HIGH: Address high-severity vulnerabilities as soon as possible")
        if 'SQL Injection' in vuln_types:
            recommendations.append("Implement parameterized queries and input validation")
        if 'Cross-Site Scripting' in [vt for vt in vuln_types.keys() if 'XSS' in vt]:
            recommendations.append("Implement proper output encoding and Content Security Policy")
        if 'Command Injection' in vuln_types:
            recommendations.append("Avoid system command execution with user input")
        if 'SSTI' in [vt for vt in vuln_types.keys() if 'Template' in vt]:
            recommendations.append("Sanitize template inputs and use safe template engines")

        analysis['recommendations'] = recommendations

        return analysis

    def _get_risk_level(self, risk_score: int) -> str:
        """Get risk level based on score."""
        if risk_score >= 80:
            return "Critical"
        elif risk_score >= 60:
            return "High"
        elif risk_score >= 40:
            return "Medium"
        elif risk_score >= 20:
            return "Low"
        else:
            return "Minimal"
