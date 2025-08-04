"""
YunseeScan Tools - Port Scanner Module

This module implements port scanning functionality similar to Nmap.
Reference: Nmap port scanning techniques and service detection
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
except ImportError:
    # Fallback for direct execution
    import logging
    get_logger = lambda: logging.getLogger(__name__)


class PortScanner:
    """
    Port scanner inspired by Nmap functionality.
    
    Features:
    - TCP connect scanning
    - Service detection
    - Version detection
    - Common port scanning
    - Custom port ranges
    - Banner grabbing
    """
    
    def __init__(self, config: Any, logger: Any, http_client: HTTPClient):
        """Initialize the port scanner."""
        self.config = config
        self.logger = logger
        self.http_client = http_client
        self.url_parser = URLParser()
        
        # Scanner settings
        self.threads = config.get("scan.threads", 10)
        self.timeout = config.get("scan.timeout", 30)
        self.max_retries = config.get("scan.max_retries", 3)
        
        # Common ports to scan
        self.common_ports = [
            21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 993, 995,
            1723, 3306, 3389, 5900, 8080, 8443, 9000, 9090, 10000
        ]
        
        # Web ports
        self.web_ports = [80, 443, 8080, 8443, 9000, 9090, 10000, 3000, 5000, 8000]
        
        # Database ports
        self.database_ports = [3306, 5432, 1433, 1521, 27017, 6379, 9200, 9300]
        
        # Service signatures
        self.service_signatures = {
            21: "FTP",
            22: "SSH",
            23: "Telnet",
            25: "SMTP",
            53: "DNS",
            80: "HTTP",
            110: "POP3",
            111: "RPC",
            135: "RPC",
            139: "NetBIOS",
            143: "IMAP",
            443: "HTTPS",
            993: "IMAPS",
            995: "POP3S",
            1723: "PPTP",
            3306: "MySQL",
            3389: "RDP",
            5900: "VNC",
            8080: "HTTP-Proxy",
            8443: "HTTPS-Alt",
            9000: "HTTP-Alt",
            9090: "HTTP-Alt",
            10000: "HTTP-Alt"
        }
        
        # Results storage
        self.open_ports: List[Dict[str, Any]] = []
        self.scanned_ports: Set[int] = set()
        self.start_time = 0
        self.end_time = 0
        
        # Statistics
        self.total_ports = 0
        self.open_port_count = 0
        self.closed_port_count = 0
        self.filtered_port_count = 0
        
    def _get_default_ports(self, scan_type: str = "common") -> List[int]:
        """Get default port list based on scan type."""
        if scan_type == "common":
            return self.common_ports
        elif scan_type == "web":
            return self.web_ports
        elif scan_type == "database":
            return self.database_ports
        elif scan_type == "top100":
            # Top 100 most common ports
            return [
                21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 993, 995,
                1723, 3306, 3389, 5900, 8080, 8443, 9000, 9090, 10000, 20, 21,
                22, 23, 25, 53, 69, 70, 79, 80, 88, 102, 110, 111, 113, 119,
                135, 139, 143, 179, 199, 389, 427, 443, 444, 445, 465, 513,
                514, 543, 544, 548, 554, 587, 631, 646, 873, 990, 993, 995,
                1025, 1026, 1027, 1028, 1029, 1110, 1433, 1720, 1723, 1755,
                1900, 2000, 2001, 2049, 2121, 2717, 3000, 3128, 3306, 3389,
                3986, 4899, 5000, 5009, 5051, 5060, 5101, 5190, 5357, 5432,
                5631, 5666, 5800, 5900, 6000, 6001, 6646, 7070, 8000, 8008,
                8009, 8080, 8081, 8443, 8888, 9100, 9999, 10000, 32768, 49152,
                49153, 49154, 49155, 49156, 49157
            ]
        elif scan_type == "all":
            return list(range(1, 65536))  # All ports (not recommended)
        else:
            return self.common_ports
    
    def _parse_port_range(self, port_range: str) -> List[int]:
        """Parse port range string (e.g., '1-1000', '80,443,8080')."""
        ports = []
        
        try:
            # Split by comma
            parts = port_range.split(',')
            
            for part in parts:
                part = part.strip()
                
                if '-' in part:
                    # Range format: 1-1000
                    start, end = part.split('-')
                    start_port = int(start.strip())
                    end_port = int(end.strip())
                    
                    if 1 <= start_port <= 65535 and 1 <= end_port <= 65535:
                        ports.extend(range(start_port, end_port + 1))
                else:
                    # Single port
                    port = int(part)
                    if 1 <= port <= 65535:
                        ports.append(port)
            
            return list(set(ports))  # Remove duplicates
            
        except Exception as e:
            self.logger.error(f"Failed to parse port range '{port_range}': {e}")
            return self.common_ports
    
    def _get_service_name(self, port: int, banner: str = "") -> str:
        """Get service name for a port."""
        # Check known signatures first
        if port in self.service_signatures:
            return self.service_signatures[port]
        
        # Try to detect from banner
        if banner:
            banner_lower = banner.lower()
            
            if "ssh" in banner_lower:
                return "SSH"
            elif "http" in banner_lower:
                return "HTTP"
            elif "ftp" in banner_lower:
                return "FTP"
            elif "smtp" in banner_lower:
                return "SMTP"
            elif "pop3" in banner_lower:
                return "POP3"
            elif "imap" in banner_lower:
                return "IMAP"
            elif "mysql" in banner_lower:
                return "MySQL"
            elif "postgresql" in banner_lower:
                return "PostgreSQL"
            elif "redis" in banner_lower:
                return "Redis"
            elif "mongodb" in banner_lower:
                return "MongoDB"
            elif "elasticsearch" in banner_lower:
                return "Elasticsearch"
        
        return "Unknown"
    
    def _grab_banner(self, host: str, port: int) -> str:
        """Attempt to grab service banner."""
        try:
            # Create socket
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            
            # Connect
            sock.connect((host, port))
            
            # Send probe
            probes = [
                b"\r\n",  # Generic
                b"HELP\r\n",  # SMTP
                b"QUIT\r\n",  # SMTP
                b"VERSION\r\n",  # Generic
                b"INFO\r\n",  # Redis
                b"STATUS\r\n",  # Generic
            ]
            
            banner = ""
            for probe in probes:
                try:
                    sock.send(probe)
                    response = sock.recv(1024)
                    if response:
                        banner = response.decode('utf-8', errors='ignore').strip()
                        break
                except:
                    continue
            
            sock.close()
            return banner
            
        except Exception as e:
            self.logger.debug(f"Failed to grab banner for {host}:{port}: {e}")
            return ""
    
    def _scan_port(self, host: str, port: int) -> Optional[Dict[str, Any]]:
        """Scan a single port using TCP connect method."""
        try:
            # Skip if already scanned
            if port in self.scanned_ports:
                return None
            
            self.scanned_ports.add(port)
            self.total_ports += 1
            
            # Create socket
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            
            # Attempt connection
            start_time = time.time()
            result = sock.connect_ex((host, port))
            response_time = time.time() - start_time
            
            sock.close()
            
            if result == 0:
                # Port is open
                self.open_port_count += 1
                
                # Grab banner
                banner = self._grab_banner(host, port)
                service_name = self._get_service_name(port, banner)
                
                # Determine severity
                if port in [22, 23, 3389, 5900]:
                    severity = "High"  # Remote access services
                elif port in [21, 25, 110, 143]:
                    severity = "Medium"  # Mail services
                elif port in [80, 443, 8080, 8443]:
                    severity = "Low"  # Web services
                else:
                    severity = "Info"
                
                return {
                    "host": host,
                    "port": port,
                    "status": "open",
                    "service": service_name,
                    "banner": banner,
                    "response_time": response_time,
                    "severity": severity,
                    "description": f"Port {port} ({service_name}) is open"
                }
            else:
                # Port is closed or filtered
                if result == 111:  # Connection refused
                    self.closed_port_count += 1
                else:
                    self.filtered_port_count += 1
                
        except Exception as e:
            self.logger.debug(f"Failed to scan port {port}: {e}")
            self.filtered_port_count += 1
        
        return None
    
    async def _scan_port_async(self, host: str, port: int) -> Optional[Dict[str, Any]]:
        """Async wrapper for port scanning."""
        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(None, self._scan_port, host, port)
    
    def _extract_host_from_url(self, url: str) -> str:
        """Extract host from URL."""
        try:
            parsed = urlparse(url)
            return parsed.hostname or parsed.netloc
        except Exception as e:
            self.logger.error(f"Failed to parse URL {url}: {e}")
            return url
    
    async def scan(self, target: str, ports: str = "common", 
                  scan_type: str = "tcp", show_progress: bool = True) -> Dict[str, Any]:
        """
        Perform port scanning.
        
        Args:
            target: Target host or URL
            ports: Port specification (common, web, database, all, or range like "1-1000")
            scan_type: Scan type (tcp, udp, etc.)
            show_progress: Whether to show progress bar
            
        Returns:
            Dictionary containing scan results
        """
        self.logger.info(f"Starting port scan for: {target}")
        self.start_time = time.time()
        
        # Extract host from URL if needed
        host = self._extract_host_from_url(target)
        
        # Determine ports to scan
        if ports in ["common", "web", "database", "top100", "all"]:
            port_list = self._get_default_ports(ports)
        else:
            port_list = self._parse_port_range(ports)
        
        self.logger.info(f"Scanning {len(port_list)} ports on {host}")
        
        # Initialize progress tracking
        completed_tasks = 0
        found_count = 0
        
        if show_progress and RICH_AVAILABLE:
            # Create progress bar
            progress = Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                BarColumn(),
                TaskProgressColumn(),
                TextColumn("•"),
                TextColumn("[progress.description]{task.fields[found]} open"),
                TextColumn("•"),
                TimeElapsedColumn(),
                TextColumn("•"),
                TimeRemainingColumn(),
                console=Console()
            )
            
            task = progress.add_task(
                f"[yellow]Scanning ports...", 
                total=len(port_list),
                found="0"
            )
            
            progress.start()
            
            # Create tasks for concurrent scanning
            semaphore = asyncio.Semaphore(self.threads)
            
            async def limited_scan(port):
                nonlocal completed_tasks, found_count
                async with semaphore:
                    result = await self._scan_port_async(host, port)
                    completed_tasks += 1
                    if result:
                        found_count += 1
                        self.open_ports.append(result)
                    
                    # Update progress
                    progress.update(task, completed=completed_tasks, found=str(found_count))
                    return result
            
            # Create and execute tasks
            tasks = [asyncio.create_task(limited_scan(port)) for port in port_list]
            results = await asyncio.gather(*tasks, return_exceptions=True)
            
            progress.stop()
            
        else:
            # Fallback without progress bar
            tasks = []
            semaphore = asyncio.Semaphore(self.threads)
            
            async def limited_scan(port):
                async with semaphore:
                    return await self._scan_port_async(host, port)
            
            for port in port_list:
                task = asyncio.create_task(limited_scan(port))
                tasks.append(task)
            
            # Execute all tasks
            results = await asyncio.gather(*tasks, return_exceptions=True)
            
            # Process results
            for result in results:
                if isinstance(result, dict) and result:
                    self.open_ports.append(result)
        
        self.end_time = time.time()
        duration = self.end_time - self.start_time
        
        # Generate scan summary
        summary = {
            "target": target,
            "host": host,
            "total_ports": self.total_ports,
            "open_ports": self.open_port_count,
            "closed_ports": self.closed_port_count,
            "filtered_ports": self.filtered_port_count,
            "scan_duration": duration,
            "ports_per_second": self.total_ports / duration if duration > 0 else 0,
            "results": self.open_ports,
            "services": self._get_service_summary()
        }
        
        self.logger.info(f"Port scan completed in {duration:.2f}s")
        self.logger.info(f"Found {self.open_port_count} open ports")
        
        return summary
    
    def _get_service_summary(self) -> Dict[str, int]:
        """Get summary of discovered services."""
        services = {}
        for port_info in self.open_ports:
            service = port_info.get("service", "Unknown")
            services[service] = services.get(service, 0) + 1
        return services
    
    def get_results(self) -> List[Dict[str, Any]]:
        """Get scan results."""
        return self.open_ports
    
    def get_summary(self) -> Dict[str, Any]:
        """Get scan summary statistics."""
        return {
            "total_ports": self.total_ports,
            "open_ports": self.open_port_count,
            "closed_ports": self.closed_port_count,
            "filtered_ports": self.filtered_port_count,
            "scan_duration": self.end_time - self.start_time if self.end_time > 0 else 0,
            "services": self._get_service_summary()
        }
    
    def get_web_ports(self) -> List[int]:
        """Get list of open web ports."""
        web_ports = []
        for port_info in self.open_ports:
            port = port_info.get("port")
            service = port_info.get("service", "").lower()
            if port in self.web_ports or "http" in service:
                web_ports.append(port)
        return web_ports
    
    def get_database_ports(self) -> List[int]:
        """Get list of open database ports."""
        db_ports = []
        for port_info in self.open_ports:
            port = port_info.get("port")
            service = port_info.get("service", "").lower()
            if port in self.database_ports or any(db in service for db in ["mysql", "postgresql", "redis", "mongodb", "elasticsearch"]):
                db_ports.append(port)
        return db_ports 