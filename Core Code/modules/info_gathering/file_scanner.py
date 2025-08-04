"""
YunseeScan Tools - File Scanner Module

This module implements file enumeration functionality to discover
sensitive files, backup files, and configuration files.
"""

import asyncio
import time
import re
from typing import List, Dict, Any, Optional, Set
from urllib.parse import urljoin, urlparse
from pathlib import Path
import hashlib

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


class FileScanner:
    """
    File enumeration scanner for discovering sensitive files.
    
    Features:
    - Backup file detection
    - Configuration file discovery
    - Source code file detection
    - Log file discovery
    - Database file detection
    - Archive file detection
    """
    
    def __init__(self, config: Any, logger: Any, http_client: HTTPClient):
        """Initialize the file scanner."""
        self.config = config
        self.logger = logger
        self.http_client = http_client
        self.url_parser = URLParser()
        
        # Scanner settings
        self.threads = config.get("scan.threads", 10)
        self.timeout = config.get("scan.timeout", 30)
        self.max_retries = config.get("scan.max_retries", 3)
        
        # File patterns
        self.backup_patterns = [
            r'\.bak$', r'\.backup$', r'\.old$', r'\.orig$', r'\.save$',
            r'\.tmp$', r'\.temp$', r'\.swp$', r'\.swo$', r'~$',
            r'\.copy$', r'\.back$', r'\.backup\d+$', r'\.bak\d+$'
        ]
        
        self.config_patterns = [
            r'\.conf$', r'\.config$', r'\.cfg$', r'\.ini$', r'\.xml$',
            r'\.json$', r'\.yaml$', r'\.yml$', r'\.properties$',
            r'\.env$', r'\.env\.local$', r'\.env\.prod$', r'\.env\.dev$',
            r'config\.php$', r'wp-config\.php$', r'\.htaccess$', r'web\.config$'
        ]
        
        self.source_patterns = [
            r'\.php$', r'\.asp$', r'\.aspx$', r'\.jsp$', r'\.py$',
            r'\.rb$', r'\.pl$', r'\.sh$', r'\.bat$', r'\.cmd$',
            r'\.js$', r'\.css$', r'\.html$', r'\.htm$', r'\.xml$'
        ]
        
        self.log_patterns = [
            r'\.log$', r'logs?\.', r'error\.log$', r'access\.log$',
            r'debug\.log$', r'\.out$', r'\.err$', r'\.trace$'
        ]
        
        self.database_patterns = [
            r'\.db$', r'\.sqlite$', r'\.sqlite3$', r'\.mdb$', r'\.accdb$',
            r'\.sql$', r'\.dump$', r'\.backup$', r'\.bak$'
        ]
        
        self.archive_patterns = [
            r'\.zip$', r'\.tar$', r'\.gz$', r'\.bz2$', r'\.rar$',
            r'\.7z$', r'\.tgz$', r'\.tbz2$', r'\.tar\.gz$', r'\.tar\.bz2$'
        ]
        
        # Results storage
        self.found_files: List[Dict[str, Any]] = []
        self.scanned_urls: Set[str] = set()
        self.start_time = 0
        self.end_time = 0
        
        # Statistics
        self.total_requests = 0
        self.successful_requests = 0
        self.failed_requests = 0
        
    def load_wordlist(self, wordlist_path: str) -> List[str]:
        """Load wordlist from file."""
        try:
            wordlist_file = Path(wordlist_path)
            if not wordlist_file.exists():
                self.logger.warning(f"Wordlist file not found: {wordlist_path}")
                return self._get_default_wordlist()
            
            with open(wordlist_file, 'r', encoding='utf-8') as f:
                wordlist = [line.strip() for line in f if line.strip() and not line.startswith('#')]
            
            self.logger.info(f"Loaded {len(wordlist)} files from {wordlist_path}")
            return wordlist
            
        except Exception as e:
            self.logger.error(f"Failed to load wordlist: {e}")
            return self._get_default_wordlist()
    
    def _get_default_wordlist(self) -> List[str]:
        """Get default file wordlist."""
        return [
            # Backup files
            "backup", "backup.zip", "backup.tar.gz", "backup.sql", "backup.bak",
            "old", "old.zip", "old.tar.gz", "old.sql", "old.bak",
            "bak", "bak.zip", "bak.tar.gz", "bak.sql", "bak.bak",
            "backup.php", "backup.html", "backup.txt", "backup.log",
            
            # Configuration files
            "config.php", "config.ini", "config.xml", "config.json",
            "wp-config.php", "wp-config.php.bak", "wp-config.php.old",
            ".htaccess", ".htaccess.bak", ".htaccess.old",
            "web.config", "web.config.bak", "web.config.old",
            ".env", ".env.local", ".env.prod", ".env.dev",
            "application.properties", "application.yml", "application.yaml",
            
            # Source code files
            "index.php", "index.php.bak", "index.php.old",
            "admin.php", "admin.php.bak", "admin.php.old",
            "login.php", "login.php.bak", "login.php.old",
            "config.php", "config.php.bak", "config.php.old",
            "database.php", "database.php.bak", "database.php.old",
            
            # Log files
            "error.log", "access.log", "debug.log", "system.log",
            "apache.log", "nginx.log", "php.log", "mysql.log",
            "logs/error.log", "logs/access.log", "logs/debug.log",
            
            # Database files
            "database.sql", "database.sql.bak", "database.sql.old",
            "dump.sql", "dump.sql.bak", "dump.sql.old",
            "backup.sql", "backup.sql.bak", "backup.sql.old",
            "data.db", "data.sqlite", "data.sqlite3",
            
            # Archive files
            "backup.zip", "backup.tar.gz", "backup.rar", "backup.7z",
            "site.zip", "site.tar.gz", "site.rar", "site.7z",
            "www.zip", "www.tar.gz", "www.rar", "www.7z",
            
            # Common sensitive files
            "robots.txt", "sitemap.xml", "sitemap.xml.gz",
            "crossdomain.xml", "clientaccesspolicy.xml",
            ".git/config", ".git/HEAD", ".git/index",
            ".svn/entries", ".svn/wc.db",
            "README.md", "README.txt", "CHANGELOG.txt", "LICENSE.txt"
        ]
    
    def _classify_file(self, filename: str) -> Dict[str, Any]:
        """Classify file based on patterns and determine risk level."""
        filename_lower = filename.lower()
        
        # Check backup patterns
        for pattern in self.backup_patterns:
            if re.search(pattern, filename_lower):
                return {
                    "type": "backup",
                    "risk_level": "High",
                    "description": "发现备份文件",
                    "category": "备份文件"
                }

        # Check configuration patterns
        for pattern in self.config_patterns:
            if re.search(pattern, filename_lower):
                return {
                    "type": "configuration",
                    "risk_level": "Critical",
                    "description": "发现配置文件",
                    "category": "配置文件"
                }

        # Check source code patterns
        for pattern in self.source_patterns:
            if re.search(pattern, filename_lower):
                return {
                    "type": "source_code",
                    "risk_level": "Medium",
                    "description": "发现源代码文件",
                    "category": "源代码文件"
                }
        
        # Check log patterns
        for pattern in self.log_patterns:
            if re.search(pattern, filename_lower):
                return {
                    "type": "log",
                    "risk_level": "Medium",
                    "description": "发现日志文件",
                    "category": "日志文件"
                }

        # Check database patterns
        for pattern in self.database_patterns:
            if re.search(pattern, filename_lower):
                return {
                    "type": "database",
                    "risk_level": "Critical",
                    "description": "发现数据库文件",
                    "category": "数据库文件"
                }

        # Check archive patterns
        for pattern in self.archive_patterns:
            if re.search(pattern, filename_lower):
                return {
                    "type": "archive",
                    "risk_level": "Medium",
                    "description": "发现压缩文件",
                    "category": "压缩文件"
                }

        # Default classification
        return {
            "type": "unknown",
            "risk_level": "Low",
            "description": "发现文件",
            "category": "其他文件"
        }
    
    def _analyze_response(self, url: str, status_code: int, headers: Dict[str, str],
                         content_length: int, response_time: float, filename: str) -> Dict[str, Any]:
        """Analyze HTTP response and extract useful information."""
        classification = self._classify_file(filename)

        # 添加调试日志
        self.logger.debug(f"Analyzing response for {filename}: Status={status_code}, Classification={classification}")

        analysis = {
            "url": url,
            "filename": filename,
            "status_code": status_code,
            "content_length": content_length,
            "response_time": response_time,
            "server": headers.get("Server", ""),
            "content_type": headers.get("Content-Type", ""),
            "last_modified": headers.get("Last-Modified", ""),
            "etag": headers.get("ETag", ""),
            "content_disposition": headers.get("Content-Disposition", ""),
            "redirect": status_code in {301, 302, 303, 307, 308},
            "interesting": status_code in {200, 201, 202, 203, 204, 205, 206, 207, 208, 226, 401, 403},
            "valid": status_code in {200, 201, 202, 203, 204, 205, 206, 207, 208, 226, 301, 302, 303, 307, 308, 401, 403},
            **classification
        }

        # 添加状态码判断的调试日志
        self.logger.debug(f"Status code {status_code} - redirect: {analysis['redirect']}, interesting: {analysis['interesting']}, valid: {analysis['valid']}")
        
        # Determine severity based on status code and file type
        if status_code == 200:
            if classification["risk_level"] == "Critical":
                analysis["severity"] = "Critical"
            elif classification["risk_level"] == "High":
                analysis["severity"] = "High"
            else:
                analysis["severity"] = "Medium"
        elif status_code == 403:
            analysis["severity"] = "Medium"
            analysis["description"] = "文件可访问但被禁止"
        elif status_code == 401:
            analysis["severity"] = "Medium"
            analysis["description"] = "文件需要身份验证"
        elif status_code in {301, 302, 303, 307, 308}:
            analysis["severity"] = "Low"
            analysis["description"] = f"重定向到 {headers.get('Location', '未知')}"
        else:
            analysis["severity"] = "Info"
            analysis["description"] = f"状态码: {status_code}"
        
        return analysis
    
    async def _scan_file(self, base_url: str, filename: str) -> Optional[Dict[str, Any]]:
        """Scan a single file."""
        try:
            # Construct full URL
            if filename.startswith('/'):
                full_url = urljoin(base_url, filename)
            else:
                full_url = urljoin(base_url, f"/{filename}")

            # Skip if already scanned
            if full_url in self.scanned_urls:
                return None

            self.scanned_urls.add(full_url)
            self.total_requests += 1

            # Make HTTP request
            start_time = time.time()
            response = await self.http_client.async_get(full_url, timeout=self.timeout)
            response_time = time.time() - start_time

            if response:
                status_code = response.get('status_code', 0)
                headers = response.get('headers', {})
                # 从响应头中获取内容长度，避免读取内容导致连接关闭
                content_length = int(headers.get('Content-Length', 0))

                # 添加详细调试日志
                self.logger.debug(f"File scan: {full_url} -> Status: {status_code}, Content-Length: {content_length}, Headers: {dict(headers)}")

                # Analyze response
                analysis = self._analyze_response(
                    full_url, status_code, headers, content_length, response_time, filename
                )

                # 添加分析结果的调试日志
                self.logger.debug(f"Analysis result for {filename}: valid={analysis['valid']}, interesting={analysis['interesting']}, severity={analysis['severity']}")

                if analysis["valid"]:
                    self.successful_requests += 1
                    # 添加找到文件的详细日志
                    self.logger.info(f"Found file: {full_url} (Status: {status_code}, Type: {analysis['type']}, Risk: {analysis['risk_level']})")
                    return analysis
                else:
                    self.failed_requests += 1
                    # 添加无效响应的调试日志
                    self.logger.debug(f"Invalid response for {filename}: Status {status_code} not in valid range")
            else:
                self.failed_requests += 1
                self.logger.debug(f"No response received for {filename}")

        except Exception as e:
            self.failed_requests += 1
            self.logger.debug(f"Failed to scan {filename}: {e}")

        return None
    
    async def scan(self, target_url: str, wordlist_path: str = None, show_progress: bool = True) -> Dict[str, Any]:
        """
        Perform file enumeration scan.
        
        Args:
            target_url: Target URL to scan
            wordlist_path: Path to custom wordlist file
            show_progress: Whether to show progress bar
            
        Returns:
            Dictionary containing scan results
        """
        self.logger.info(f"Starting file scan for: {target_url}")
        self.start_time = time.time()
        
        # Load wordlist - default to dicts/files.txt if no wordlist specified
        if not wordlist_path:
            wordlist_path = "dicts/files.txt"
        wordlist = self.load_wordlist(wordlist_path)
        
        self.logger.info(f"Testing {len(wordlist)} files")
        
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
                TextColumn("[progress.description]{task.fields[found]} found"),
                TextColumn("•"),
                TimeElapsedColumn(),
                TextColumn("•"),
                TimeRemainingColumn(),
                console=Console()
            )
            
            task = progress.add_task(
                f"[green]Scanning files...", 
                total=len(wordlist),
                found="0"
            )
            
            progress.start()
            
            # Create tasks for concurrent scanning
            semaphore = asyncio.Semaphore(self.threads)
            
            async def limited_scan(filename):
                nonlocal completed_tasks, found_count
                async with semaphore:
                    result = await self._scan_file(target_url, filename)
                    completed_tasks += 1
                    if result:
                        found_count += 1
                        self.found_files.append(result)
                    
                    # Update progress
                    progress.update(task, completed=completed_tasks, found=str(found_count))
                    return result
            
            # Create and execute tasks
            tasks = [asyncio.create_task(limited_scan(filename)) for filename in wordlist]
            results = await asyncio.gather(*tasks, return_exceptions=True)
            
            progress.stop()
            
        else:
            # Fallback without progress bar
            tasks = []
            semaphore = asyncio.Semaphore(self.threads)
            
            async def limited_scan(filename):
                async with semaphore:
                    return await self._scan_file(target_url, filename)
            
            for filename in wordlist:
                task = asyncio.create_task(limited_scan(filename))
                tasks.append(task)
            
            # Execute all tasks
            results = await asyncio.gather(*tasks, return_exceptions=True)
            
            # Process results
            for result in results:
                if isinstance(result, dict) and result:
                    self.found_files.append(result)
        
        self.end_time = time.time()
        duration = self.end_time - self.start_time
        
        # Generate scan summary
        summary = {
            "target_url": target_url,
            "total_requests": self.total_requests,
            "successful_requests": self.successful_requests,
            "failed_requests": self.failed_requests,
            "found_files": len(self.found_files),
            "scan_duration": duration,
            "requests_per_second": self.total_requests / duration if duration > 0 else 0,
            "results": self.found_files,
            "categories": self._get_category_summary()
        }
        
        self.logger.info(f"File scan completed in {duration:.2f}s")
        self.logger.info(f"Found {len(self.found_files)} accessible files")
        
        return summary
    
    def _get_category_summary(self) -> Dict[str, int]:
        """Get summary of file categories."""
        categories = {}
        for file_info in self.found_files:
            category = file_info.get("category", "Other Files")
            categories[category] = categories.get(category, 0) + 1
        return categories
    
    def get_results(self) -> List[Dict[str, Any]]:
        """Get scan results."""
        return self.found_files
    
    def get_summary(self) -> Dict[str, Any]:
        """Get scan summary statistics."""
        return {
            "total_requests": self.total_requests,
            "successful_requests": self.successful_requests,
            "failed_requests": self.failed_requests,
            "found_files": len(self.found_files),
            "scan_duration": self.end_time - self.start_time if self.end_time > 0 else 0,
            "categories": self._get_category_summary()
        } 