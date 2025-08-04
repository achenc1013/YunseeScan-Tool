"""
YunseeScan Tools - Port Detector Module (Quick Scan Phase)

This module implements enhanced port detection for the quick scan phase,
building upon the information gathering port scanner with additional
analysis and risk assessment capabilities.
"""

import asyncio
import socket
import time
import struct
from typing import List, Dict, Any, Optional, Set, Tuple
from urllib.parse import urlparse
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
import ipaddress
import re

# Import rich for progress bars
try:
    from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn, TimeElapsedColumn, TimeRemainingColumn
    from rich.console import Console
    from rich.live import Live
    from rich.panel import Panel
    from rich.text import Text
    RICH_AVAILABLE = True
except ImportError:
    RICH_AVAILABLE = False

# Import local modules
try:
    from core.logger import get_logger
    from core.exceptions import YunseeScanException
    from utils.http_client import HTTPClient
    from utils.url_parser import URLParser
    from modules.info_gathering.port_scanner import PortScanner
except ImportError:
    # Fallback for direct execution
    import logging
    get_logger = lambda: logging.getLogger(__name__)


class PortDetector:
    """
    Enhanced port detection module for quick scan phase.

    This module extends the basic port scanning functionality with:
    - Service version detection
    - Port risk assessment
    - Security analysis
    - Enhanced banner grabbing
    """

    # Service version detection patterns
    SERVICE_PATTERNS = {
        'ssh': [
            r'SSH-(\d+\.\d+)-(.+)',
            r'OpenSSH[_\s](\d+\.\d+)',
        ],
        'http': [
            r'Server:\s*(.+)',
            r'Apache[/\s](\d+\.\d+\.\d+)',
            r'nginx[/\s](\d+\.\d+\.\d+)',
            r'Microsoft-IIS[/\s](\d+\.\d+)',
        ],
        'ftp': [
            r'(\d+\.\d+\.\d+)\s+FTP',
            r'vsftpd\s+(\d+\.\d+\.\d+)',
            r'ProFTPD\s+(\d+\.\d+\.\d+)',
        ],
        'smtp': [
            r'(\d+\.\d+\.\d+)\s+ESMTP',
            r'Postfix\s+(\d+\.\d+\.\d+)',
            r'Sendmail\s+(\d+\.\d+\.\d+)',
        ],
        'mysql': [
            r'(\d+\.\d+\.\d+)-MySQL',
            r'mysql_native_password',
        ],
        'postgresql': [
            r'PostgreSQL\s+(\d+\.\d+)',
        ],
        'redis': [
            r'Redis\s+server\s+v=(\d+\.\d+\.\d+)',
        ],
        'mongodb': [
            r'MongoDB\s+(\d+\.\d+\.\d+)',
        ]
    }

    # Port risk assessment database
    PORT_RISKS = {
        # Critical risk ports
        21: {'risk': 'Critical', 'service': 'FTP', 'reason': 'Unencrypted file transfer, potential for data exposure'},
        22: {'risk': 'High', 'service': 'SSH', 'reason': 'Remote access, brute force target'},
        23: {'risk': 'Critical', 'service': 'Telnet', 'reason': 'Unencrypted remote access'},
        25: {'risk': 'Medium', 'service': 'SMTP', 'reason': 'Email relay, potential for spam/phishing'},
        53: {'risk': 'Medium', 'service': 'DNS', 'reason': 'DNS enumeration, zone transfer'},
        80: {'risk': 'Low', 'service': 'HTTP', 'reason': 'Web service, potential web vulnerabilities'},
        110: {'risk': 'Medium', 'service': 'POP3', 'reason': 'Unencrypted email access'},
        111: {'risk': 'High', 'service': 'RPC', 'reason': 'RPC enumeration, potential privilege escalation'},
        135: {'risk': 'High', 'service': 'RPC', 'reason': 'Windows RPC, potential for exploitation'},
        139: {'risk': 'High', 'service': 'NetBIOS', 'reason': 'SMB enumeration, null sessions'},
        143: {'risk': 'Medium', 'service': 'IMAP', 'reason': 'Unencrypted email access'},
        161: {'risk': 'Medium', 'service': 'SNMP', 'reason': 'SNMP enumeration, information disclosure'},
        389: {'risk': 'Medium', 'service': 'LDAP', 'reason': 'Directory enumeration'},
        443: {'risk': 'Low', 'service': 'HTTPS', 'reason': 'Secure web service'},
        445: {'risk': 'Critical', 'service': 'SMB', 'reason': 'File sharing, potential for lateral movement'},
        993: {'risk': 'Low', 'service': 'IMAPS', 'reason': 'Secure email access'},
        995: {'risk': 'Low', 'service': 'POP3S', 'reason': 'Secure email access'},
        1433: {'risk': 'High', 'service': 'MSSQL', 'reason': 'Database access, potential data exposure'},
        1521: {'risk': 'High', 'service': 'Oracle', 'reason': 'Database access, potential data exposure'},
        3306: {'risk': 'High', 'service': 'MySQL', 'reason': 'Database access, potential data exposure'},
        3389: {'risk': 'Critical', 'service': 'RDP', 'reason': 'Remote desktop access, brute force target'},
        5432: {'risk': 'High', 'service': 'PostgreSQL', 'reason': 'Database access, potential data exposure'},
        5900: {'risk': 'High', 'service': 'VNC', 'reason': 'Remote desktop access, often weak authentication'},
        6379: {'risk': 'High', 'service': 'Redis', 'reason': 'In-memory database, potential data exposure'},
        27017: {'risk': 'High', 'service': 'MongoDB', 'reason': 'NoSQL database, potential data exposure'},
    }

    def __init__(self, config: Any, logger: Any, http_client: Any):
        """Initialize the PortDetector."""
        self.config = config
        self.logger = logger
        self.http_client = http_client
        self.console = Console() if RICH_AVAILABLE else None

        # Initialize the base port scanner
        self.port_scanner = PortScanner(config, logger, http_client)

        # Configuration
        self.timeout = config.get("scan.timeout", 10)
        self.threads = config.get("scan.threads", 50)
        self.max_retries = config.get("scan.max_retries", 2)

    async def scan(self, target: str, ports: str = "top100", show_progress: bool = True) -> Dict[str, Any]:
        """
        Perform enhanced port detection with analysis.

        Args:
            target: Target URL or IP address
            ports: Port specification ("common", "top100", "all", or custom range)
            show_progress: Whether to show progress bar

        Returns:
            Dictionary containing scan results with enhanced analysis
        """
        start_time = time.time()

        try:
            self.logger.info(f"Starting enhanced port detection for {target}")

            # First, run the basic port scan
            basic_results = await self.port_scanner.scan(
                target,
                ports=ports,
                scan_type="tcp",
                show_progress=show_progress
            )

            if basic_results.get("status") != "completed":
                return basic_results

            # Enhance the results with additional analysis
            enhanced_results = await self._enhance_port_results(
                basic_results.get("results", []),
                target,
                show_progress
            )

            duration = time.time() - start_time

            # Generate summary statistics
            summary = self._generate_summary(enhanced_results)

            return {
                "target": target,
                "scan_duration": duration,
                "status": "completed",
                "results": enhanced_results,
                "summary": summary,
                "analysis": self._generate_analysis(enhanced_results)
            }

        except Exception as e:
            self.logger.error(f"Port detection failed: {e}")
            return {
                "target": target,
                "scan_duration": time.time() - start_time,
                "status": "failed",
                "error": str(e),
                "results": []
            }

    async def _enhance_port_results(self, basic_results: List[Dict], target: str, show_progress: bool) -> List[Dict]:
        """
        Enhance basic port scan results with additional analysis.

        Args:
            basic_results: Results from basic port scan
            target: Target being scanned
            show_progress: Whether to show progress

        Returns:
            Enhanced results with version detection and risk assessment
        """
        enhanced_results = []

        if not basic_results:
            return enhanced_results

        if show_progress and RICH_AVAILABLE:
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                BarColumn(),
                TaskProgressColumn(),
                TimeElapsedColumn(),
                console=self.console
            ) as progress:
                task = progress.add_task("Analyzing ports...", total=len(basic_results))

                for port_info in basic_results:
                    enhanced_port = await self._analyze_port(port_info, target)
                    enhanced_results.append(enhanced_port)
                    progress.update(task, advance=1)
        else:
            for port_info in basic_results:
                enhanced_port = await self._analyze_port(port_info, target)
                enhanced_results.append(enhanced_port)

        return enhanced_results

    async def _analyze_port(self, port_info: Dict, target: str) -> Dict:
        """
        Analyze a single port with enhanced detection.

        Args:
            port_info: Basic port information
            target: Target being scanned

        Returns:
            Enhanced port information
        """
        enhanced_info = port_info.copy()
        port = port_info.get("port")

        # Add risk assessment
        risk_info = self.PORT_RISKS.get(port, {
            'risk': 'Info',
            'service': 'Unknown',
            'reason': 'Unknown service on non-standard port'
        })

        enhanced_info.update({
            'risk_level': risk_info['risk'],
            'risk_reason': risk_info['reason'],
            'expected_service': risk_info['service']
        })

        # Enhanced version detection
        banner = port_info.get("banner", "")
        if banner:
            version_info = self._detect_service_version(banner, port)
            enhanced_info.update(version_info)

        # Additional service-specific analysis
        if port in [80, 443, 8080, 8443]:  # HTTP services
            http_info = await self._analyze_http_service(target, port)
            enhanced_info.update(http_info)
        elif port == 22:  # SSH
            ssh_info = self._analyze_ssh_service(banner)
            enhanced_info.update(ssh_info)
        elif port in [21, 990]:  # FTP
            ftp_info = self._analyze_ftp_service(banner)
            enhanced_info.update(ftp_info)
        elif port in [25, 465, 587]:  # SMTP
            smtp_info = self._analyze_smtp_service(banner)
            enhanced_info.update(smtp_info)

        return enhanced_info

    def _detect_service_version(self, banner: str, port: int) -> Dict[str, Any]:
        """
        Detect service version from banner.

        Args:
            banner: Service banner
            port: Port number

        Returns:
            Version information
        """
        version_info = {
            'detected_service': 'Unknown',
            'service_version': 'Unknown',
            'service_product': 'Unknown'
        }

        # Try to match against known patterns
        for service, patterns in self.SERVICE_PATTERNS.items():
            for pattern in patterns:
                match = re.search(pattern, banner, re.IGNORECASE)
                if match:
                    version_info['detected_service'] = service
                    if match.groups():
                        version_info['service_version'] = match.group(1)
                        if len(match.groups()) > 1:
                            version_info['service_product'] = match.group(2)
                    break
            if version_info['detected_service'] != 'Unknown':
                break

        # Additional heuristic detection
        banner_lower = banner.lower()
        if 'apache' in banner_lower:
            version_info['detected_service'] = 'http'
            version_info['service_product'] = 'Apache'
        elif 'nginx' in banner_lower:
            version_info['detected_service'] = 'http'
            version_info['service_product'] = 'Nginx'
        elif 'iis' in banner_lower:
            version_info['detected_service'] = 'http'
            version_info['service_product'] = 'IIS'
        elif 'openssh' in banner_lower:
            version_info['detected_service'] = 'ssh'
            version_info['service_product'] = 'OpenSSH'
        elif 'mysql' in banner_lower:
            version_info['detected_service'] = 'mysql'
            version_info['service_product'] = 'MySQL'
        elif 'postgresql' in banner_lower:
            version_info['detected_service'] = 'postgresql'
            version_info['service_product'] = 'PostgreSQL'

        return version_info

    async def _analyze_http_service(self, target: str, port: int) -> Dict[str, Any]:
        """
        Analyze HTTP service for additional information.

        Args:
            target: Target host
            port: HTTP port

        Returns:
            HTTP service analysis
        """
        http_info = {
            'http_title': 'Unknown',
            'http_server': 'Unknown',
            'http_technologies': [],
            'http_security_headers': {}
        }

        try:
            # Parse target to get hostname
            if target.startswith(('http://', 'https://')):
                parsed = urlparse(target)
                hostname = parsed.hostname
            else:
                hostname = target.replace('http://', '').replace('https://', '').split('/')[0]

            # Construct URL
            protocol = 'https' if port in [443, 8443] else 'http'
            url = f"{protocol}://{hostname}:{port}"

            # Make HTTP request
            response = await self.http_client.get(url, timeout=self.timeout)

            if response:
                # Extract title
                if hasattr(response, 'text'):
                    text = await response.text() if asyncio.iscoroutine(response.text()) else response.text
                    title_match = re.search(r'<title[^>]*>([^<]+)</title>', text, re.IGNORECASE)
                    if title_match:
                        http_info['http_title'] = title_match.group(1).strip()

                # Extract server header
                if hasattr(response, 'headers'):
                    headers = response.headers
                    http_info['http_server'] = headers.get('Server', 'Unknown')

                    # Check security headers
                    security_headers = {
                        'X-Frame-Options': headers.get('X-Frame-Options'),
                        'X-XSS-Protection': headers.get('X-XSS-Protection'),
                        'X-Content-Type-Options': headers.get('X-Content-Type-Options'),
                        'Strict-Transport-Security': headers.get('Strict-Transport-Security'),
                        'Content-Security-Policy': headers.get('Content-Security-Policy')
                    }
                    http_info['http_security_headers'] = {k: v for k, v in security_headers.items() if v}

                    # Detect technologies
                    technologies = []
                    if 'X-Powered-By' in headers:
                        technologies.append(headers['X-Powered-By'])
                    if 'X-AspNet-Version' in headers:
                        technologies.append(f"ASP.NET {headers['X-AspNet-Version']}")

                    http_info['http_technologies'] = technologies

        except Exception as e:
            self.logger.debug(f"HTTP analysis failed for {target}:{port}: {e}")

        return http_info

    def _analyze_ssh_service(self, banner: str) -> Dict[str, Any]:
        """
        Analyze SSH service for security information.

        Args:
            banner: SSH banner

        Returns:
            SSH analysis
        """
        ssh_info = {
            'ssh_version': 'Unknown',
            'ssh_software': 'Unknown',
            'ssh_security_level': 'Unknown'
        }

        if not banner:
            return ssh_info

        # Extract SSH version and software
        ssh_match = re.search(r'SSH-(\d+\.\d+)-(.+)', banner)
        if ssh_match:
            ssh_info['ssh_version'] = ssh_match.group(1)
            ssh_info['ssh_software'] = ssh_match.group(2)

            # Assess security level based on version
            version = ssh_match.group(1)
            if version == '2.0':
                ssh_info['ssh_security_level'] = 'Good'
            elif version == '1.99':
                ssh_info['ssh_security_level'] = 'Acceptable'
            elif version.startswith('1.'):
                ssh_info['ssh_security_level'] = 'Weak'

        return ssh_info

    def _analyze_ftp_service(self, banner: str) -> Dict[str, Any]:
        """
        Analyze FTP service for security information.

        Args:
            banner: FTP banner

        Returns:
            FTP analysis
        """
        ftp_info = {
            'ftp_software': 'Unknown',
            'ftp_version': 'Unknown',
            'ftp_security_notes': []
        }

        if not banner:
            return ftp_info

        banner_lower = banner.lower()

        # Detect FTP software
        if 'vsftpd' in banner_lower:
            ftp_info['ftp_software'] = 'vsftpd'
            version_match = re.search(r'vsftpd\s+(\d+\.\d+\.\d+)', banner_lower)
            if version_match:
                ftp_info['ftp_version'] = version_match.group(1)
        elif 'proftpd' in banner_lower:
            ftp_info['ftp_software'] = 'ProFTPD'
            version_match = re.search(r'proftpd\s+(\d+\.\d+\.\d+)', banner_lower)
            if version_match:
                ftp_info['ftp_version'] = version_match.group(1)
        elif 'filezilla' in banner_lower:
            ftp_info['ftp_software'] = 'FileZilla Server'

        # Security notes
        if 'anonymous' in banner_lower:
            ftp_info['ftp_security_notes'].append('Anonymous access may be enabled')

        return ftp_info

    def _analyze_smtp_service(self, banner: str) -> Dict[str, Any]:
        """
        Analyze SMTP service for security information.

        Args:
            banner: SMTP banner

        Returns:
            SMTP analysis
        """
        smtp_info = {
            'smtp_software': 'Unknown',
            'smtp_version': 'Unknown',
            'smtp_security_notes': []
        }

        if not banner:
            return smtp_info

        banner_lower = banner.lower()

        # Detect SMTP software
        if 'postfix' in banner_lower:
            smtp_info['smtp_software'] = 'Postfix'
        elif 'sendmail' in banner_lower:
            smtp_info['smtp_software'] = 'Sendmail'
        elif 'exim' in banner_lower:
            smtp_info['smtp_software'] = 'Exim'
        elif 'microsoft' in banner_lower:
            smtp_info['smtp_software'] = 'Microsoft Exchange'

        # Security considerations
        if 'esmtp' in banner_lower:
            smtp_info['smtp_security_notes'].append('Extended SMTP supported')

        return smtp_info

    def _generate_summary(self, results: List[Dict]) -> Dict[str, Any]:
        """
        Generate summary statistics from scan results.

        Args:
            results: Enhanced scan results

        Returns:
            Summary statistics
        """
        if not results:
            return {
                'total_ports': 0,
                'open_ports': 0,
                'risk_distribution': {},
                'service_distribution': {},
                'top_risks': []
            }

        # Count risk levels
        risk_counts = {}
        service_counts = {}

        for result in results:
            risk = result.get('risk_level', 'Info')
            service = result.get('detected_service', 'Unknown')

            risk_counts[risk] = risk_counts.get(risk, 0) + 1
            service_counts[service] = service_counts.get(service, 0) + 1

        # Find top risks
        top_risks = []
        for result in results:
            if result.get('risk_level') in ['Critical', 'High']:
                top_risks.append({
                    'port': result.get('port'),
                    'service': result.get('detected_service', result.get('service', 'Unknown')),
                    'risk_level': result.get('risk_level'),
                    'risk_reason': result.get('risk_reason', '')
                })

        return {
            'total_ports': len(results),
            'open_ports': len(results),
            'risk_distribution': risk_counts,
            'service_distribution': service_counts,
            'top_risks': top_risks[:10]  # Top 10 risks
        }

    def _generate_analysis(self, results: List[Dict]) -> Dict[str, Any]:
        """
        Generate security analysis from scan results.

        Args:
            results: Enhanced scan results

        Returns:
            Security analysis
        """
        analysis = {
            'security_score': 100,  # Start with perfect score
            'critical_issues': [],
            'recommendations': [],
            'attack_surface': {},
            'compliance_notes': []
        }

        if not results:
            return analysis

        # Analyze attack surface
        web_ports = []
        database_ports = []
        remote_access_ports = []
        other_ports = []

        for result in results:
            port = result.get('port')
            service = result.get('detected_service', result.get('service', 'Unknown'))

            if port in [80, 443, 8080, 8443]:
                web_ports.append(result)
            elif port in [1433, 1521, 3306, 5432, 6379, 27017]:
                database_ports.append(result)
            elif port in [22, 23, 3389, 5900]:
                remote_access_ports.append(result)
            else:
                other_ports.append(result)

        analysis['attack_surface'] = {
            'web_services': len(web_ports),
            'database_services': len(database_ports),
            'remote_access_services': len(remote_access_ports),
            'other_services': len(other_ports)
        }

        # Analyze critical issues and reduce security score
        for result in results:
            risk_level = result.get('risk_level', 'Info')
            port = result.get('port')
            service = result.get('detected_service', result.get('service', 'Unknown'))

            if risk_level == 'Critical':
                analysis['security_score'] -= 20
                analysis['critical_issues'].append(f"Critical risk service on port {port}: {service}")
            elif risk_level == 'High':
                analysis['security_score'] -= 10
                analysis['critical_issues'].append(f"High risk service on port {port}: {service}")
            elif risk_level == 'Medium':
                analysis['security_score'] -= 5

        # Ensure score doesn't go below 0
        analysis['security_score'] = max(0, analysis['security_score'])

        # Generate recommendations
        if database_ports:
            analysis['recommendations'].append("Database services detected - ensure proper access controls and encryption")

        if remote_access_ports:
            analysis['recommendations'].append("Remote access services detected - implement strong authentication and monitoring")

        if any(r.get('risk_level') == 'Critical' for r in results):
            analysis['recommendations'].append("Critical risk services found - immediate security review recommended")

        # Check for unencrypted services
        unencrypted_services = [r for r in results if r.get('port') in [21, 23, 80, 110, 143]]
        if unencrypted_services:
            analysis['recommendations'].append("Unencrypted services detected - consider implementing SSL/TLS")

        # Compliance considerations
        if any(r.get('port') == 22 for r in results):
            analysis['compliance_notes'].append("SSH access detected - ensure compliance with access control policies")

        if database_ports:
            analysis['compliance_notes'].append("Database services detected - ensure compliance with data protection regulations")

        return analysis

    async def _analyze_http_service(self, target: str, port: int) -> Dict[str, Any]:
        """
        Analyze HTTP service for additional information.

        Args:
            target: Target host
            port: HTTP port

        Returns:
            HTTP service analysis
        """
        http_info = {
            'http_title': 'Unknown',
            'http_server': 'Unknown',
            'http_technologies': [],
            'http_security_headers': {}
        }

        try:
            # Parse target to get hostname
            if target.startswith(('http://', 'https://')):
                parsed = urlparse(target)
                hostname = parsed.hostname
            else:
                hostname = target.replace('http://', '').replace('https://', '').split('/')[0]

            # Construct URL
            protocol = 'https' if port in [443, 8443] else 'http'
            url = f"{protocol}://{hostname}:{port}"

            # Make HTTP request
            response = await self.http_client.get(url, timeout=self.timeout)

            if response:
                # Extract title
                if hasattr(response, 'text'):
                    text = await response.text() if asyncio.iscoroutine(response.text()) else response.text
                    title_match = re.search(r'<title[^>]*>([^<]+)</title>', text, re.IGNORECASE)
                    if title_match:
                        http_info['http_title'] = title_match.group(1).strip()

                # Extract server header
                if hasattr(response, 'headers'):
                    headers = response.headers
                    http_info['http_server'] = headers.get('Server', 'Unknown')

                    # Check security headers
                    security_headers = {
                        'X-Frame-Options': headers.get('X-Frame-Options'),
                        'X-XSS-Protection': headers.get('X-XSS-Protection'),
                        'X-Content-Type-Options': headers.get('X-Content-Type-Options'),
                        'Strict-Transport-Security': headers.get('Strict-Transport-Security'),
                        'Content-Security-Policy': headers.get('Content-Security-Policy')
                    }
                    http_info['http_security_headers'] = {k: v for k, v in security_headers.items() if v}

                    # Detect technologies
                    technologies = []
                    if 'X-Powered-By' in headers:
                        technologies.append(headers['X-Powered-By'])
                    if 'X-AspNet-Version' in headers:
                        technologies.append(f"ASP.NET {headers['X-AspNet-Version']}")

                    http_info['http_technologies'] = technologies

        except Exception as e:
            self.logger.debug(f"HTTP analysis failed for {target}:{port}: {e}")

        return http_info

    def _analyze_ssh_service(self, banner: str) -> Dict[str, Any]:
        """
        Analyze SSH service for security information.

        Args:
            banner: SSH banner

        Returns:
            SSH analysis
        """
        ssh_info = {
            'ssh_version': 'Unknown',
            'ssh_software': 'Unknown',
            'ssh_security_level': 'Unknown'
        }

        if not banner:
            return ssh_info

        # Extract SSH version and software
        ssh_match = re.search(r'SSH-(\d+\.\d+)-(.+)', banner)
        if ssh_match:
            ssh_info['ssh_version'] = ssh_match.group(1)
            ssh_info['ssh_software'] = ssh_match.group(2)

            # Assess security level based on version
            version = ssh_match.group(1)
            if version == '2.0':
                ssh_info['ssh_security_level'] = 'Good'
            elif version == '1.99':
                ssh_info['ssh_security_level'] = 'Acceptable'
            elif version.startswith('1.'):
                ssh_info['ssh_security_level'] = 'Weak'

        return ssh_info

    def _analyze_ftp_service(self, banner: str) -> Dict[str, Any]:
        """
        Analyze FTP service for security information.

        Args:
            banner: FTP banner

        Returns:
            FTP analysis
        """
        ftp_info = {
            'ftp_software': 'Unknown',
            'ftp_version': 'Unknown',
            'ftp_security_notes': []
        }

        if not banner:
            return ftp_info

        banner_lower = banner.lower()

        # Detect FTP software
        if 'vsftpd' in banner_lower:
            ftp_info['ftp_software'] = 'vsftpd'
            version_match = re.search(r'vsftpd\s+(\d+\.\d+\.\d+)', banner_lower)
            if version_match:
                ftp_info['ftp_version'] = version_match.group(1)
        elif 'proftpd' in banner_lower:
            ftp_info['ftp_software'] = 'ProFTPD'
            version_match = re.search(r'proftpd\s+(\d+\.\d+\.\d+)', banner_lower)
            if version_match:
                ftp_info['ftp_version'] = version_match.group(1)
        elif 'filezilla' in banner_lower:
            ftp_info['ftp_software'] = 'FileZilla Server'

        # Security notes
        if 'anonymous' in banner_lower:
            ftp_info['ftp_security_notes'].append('Anonymous access may be enabled')

        return ftp_info

    def _analyze_smtp_service(self, banner: str) -> Dict[str, Any]:
        """
        Analyze SMTP service for security information.

        Args:
            banner: SMTP banner

        Returns:
            SMTP analysis
        """
        smtp_info = {
            'smtp_software': 'Unknown',
            'smtp_version': 'Unknown',
            'smtp_security_notes': []
        }

        if not banner:
            return smtp_info

        banner_lower = banner.lower()

        # Detect SMTP software
        if 'postfix' in banner_lower:
            smtp_info['smtp_software'] = 'Postfix'
        elif 'sendmail' in banner_lower:
            smtp_info['smtp_software'] = 'Sendmail'
        elif 'exim' in banner_lower:
            smtp_info['smtp_software'] = 'Exim'
        elif 'microsoft' in banner_lower:
            smtp_info['smtp_software'] = 'Microsoft Exchange'

        # Security considerations
        if 'esmtp' in banner_lower:
            smtp_info['smtp_security_notes'].append('Extended SMTP supported')

        return smtp_info