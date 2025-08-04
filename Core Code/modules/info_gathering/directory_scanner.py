"""
YunseeScan Tools - Directory Scanner Module

This module implements directory enumeration functionality similar to dirsearch.
Reference: https://github.com/maurosoria/dirsearch.git
"""

import asyncio
import aiohttp
import time
from typing import List, Dict, Any, Optional, Set
from urllib.parse import urljoin, urlparse
from pathlib import Path
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed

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


class DirectoryScanner:
    """
    Directory enumeration scanner inspired by dirsearch.
    
    Features:
    - Multi-threaded scanning
    - Custom wordlists support
    - Response filtering
    - Status code analysis
    - Content length analysis
    - Extension filtering
    """
    
    def __init__(self, config: Any, logger: Any, http_client: HTTPClient):
        """Initialize the directory scanner."""
        self.config = config
        self.logger = logger
        self.http_client = http_client
        self.url_parser = URLParser()
        
        # Scanner settings
        self.threads = config.get("scan.threads", 10)
        self.timeout = config.get("scan.timeout", 30)
        self.max_retries = config.get("scan.max_retries", 3)
        
        # Response filters
        self.valid_status_codes = {200, 201, 202, 203, 204, 205, 206, 207, 208, 226}
        self.interesting_status_codes = {301, 302, 303, 307, 308, 401, 403, 500, 502, 503}
        self.min_content_length = config.get("min_content_length", 0)
        self.max_content_length = config.get("max_content_length", 0)
        
        # Results storage
        self.found_directories: List[Dict[str, Any]] = []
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
            
            self.logger.info(f"Loaded {len(wordlist)} words from {wordlist_path}")
            return wordlist
            
        except Exception as e:
            self.logger.error(f"Failed to load wordlist: {e}")
            return self._get_default_wordlist()
    
    def _get_default_wordlist(self) -> List[str]:
        """Get default directory wordlist."""
        return [
            "admin", "administrator", "adm", "login", "logon", "auth", "authentication",
            "user", "users", "member", "members", "account", "accounts", "profile",
            "dashboard", "panel", "control", "manage", "management", "admin-panel",
            "wp-admin", "wp-login", "wp-content", "wp-includes", "wordpress",
            "joomla", "administrator", "admin1", "admin2", "admin3",
            "drupal", "admin", "user", "login", "install",
            "phpmyadmin", "mysql", "database", "db", "sql",
            "backup", "backups", "bak", "old", "temp", "tmp", "cache",
            "config", "configuration", "conf", "settings", "setup", "install",
            "api", "rest", "graphql", "swagger", "docs", "documentation",
            "test", "testing", "dev", "development", "stage", "staging",
            "beta", "alpha", "demo", "sandbox", "debug", "debugger",
            "logs", "log", "error", "errors", "exception", "exceptions",
            "assets", "static", "media", "images", "img", "css", "js",
            "uploads", "files", "downloads", "public", "private", "secure",
            "admin.php", "admin.html", "admin.asp", "admin.aspx",
            "login.php", "login.html", "login.asp", "login.aspx",
            "index.php", "index.html", "index.asp", "index.aspx",
            "default.php", "default.html", "default.asp", "default.aspx"
        ]
    
    def _is_valid_response(self, status_code: int, content_length: int) -> bool:
        """Check if response is valid for reporting."""
        # Check status code
        if status_code in self.valid_status_codes:
            return True
        
        if status_code in self.interesting_status_codes:
            return True
        
        # Check content length
        if self.min_content_length > 0 and content_length < self.min_content_length:
            return False
        
        if self.max_content_length > 0 and content_length > self.max_content_length:
            return False
        
        return False
    
    def _analyze_response(self, url: str, status_code: int, headers: Dict[str, str], 
                         content_length: int, response_time: float) -> Dict[str, Any]:
        """Analyze HTTP response and extract useful information."""
        analysis = {
            "url": url,
            "status_code": status_code,
            "content_length": content_length,
            "response_time": response_time,
            "server": headers.get("Server", ""),
            "content_type": headers.get("Content-Type", ""),
            "location": headers.get("Location", ""),
            "redirect": status_code in {301, 302, 303, 307, 308},
            "interesting": status_code in self.interesting_status_codes,
            "valid": self._is_valid_response(status_code, content_length)
        }
        
        # Determine severity
        if status_code == 403:
            analysis["severity"] = "Medium"
            analysis["description"] = "目录可访问但被禁止"
        elif status_code == 401:
            analysis["severity"] = "Medium"
            analysis["description"] = "目录需要身份验证"
        elif status_code in {301, 302, 303, 307, 308}:
            analysis["severity"] = "Low"
            analysis["description"] = f"重定向到 {headers.get('Location', '未知')}"
        elif status_code == 200:
            analysis["severity"] = "High"
            analysis["description"] = "目录可访问"
        else:
            analysis["severity"] = "Info"
            analysis["description"] = f"状态码: {status_code}"
        
        return analysis
    
    async def _scan_directory(self, base_url: str, directory: str) -> Optional[Dict[str, Any]]:
        """Scan a single directory."""
        try:
            # Construct full URL
            if directory.startswith('/'):
                full_url = urljoin(base_url, directory)
            else:
                full_url = urljoin(base_url, f"/{directory}")
            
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
                
                # Analyze response
                analysis = self._analyze_response(
                    full_url, status_code, headers, content_length, response_time
                )
                
                if analysis["valid"]:
                    self.successful_requests += 1
                    return analysis
                else:
                    self.failed_requests += 1
            else:
                self.failed_requests += 1
                
        except Exception as e:
            self.failed_requests += 1
            self.logger.debug(f"Failed to scan {directory}: {e}")
            # 添加详细错误信息
            import traceback
            self.logger.debug(f"Exception details: {traceback.format_exc()}")
        
        return None
    
    async def scan(self, target_url: str, wordlist_path: str = None, 
                  extensions: List[str] = None, show_progress: bool = True) -> Dict[str, Any]:
        """
        Perform directory enumeration scan.
        
        Args:
            target_url: Target URL to scan
            wordlist_path: Path to custom wordlist file
            extensions: List of file extensions to test
            show_progress: Whether to show progress bar
            
        Returns:
            Dictionary containing scan results
        """
        self.logger.info(f"Starting directory scan for: {target_url}")
        self.start_time = time.time()
        
        # Load wordlist - default to dicts/directories.txt if no wordlist specified
        if not wordlist_path:
            wordlist_path = "dicts/directories.txt"
        wordlist = self.load_wordlist(wordlist_path)
        
        # Add extensions if specified
        if extensions:
            extended_wordlist = []
            for word in wordlist:
                extended_wordlist.append(word)
                for ext in extensions:
                    if not word.endswith(f".{ext}"):
                        extended_wordlist.append(f"{word}.{ext}")
            wordlist = extended_wordlist
        
        self.logger.info(f"Testing {len(wordlist)} directories/files")
        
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
                f"[cyan]Scanning directories...", 
                total=len(wordlist),
                found="0"
            )
            
            progress.start()
            
            # Create tasks for concurrent scanning
            semaphore = asyncio.Semaphore(self.threads)
            
            async def limited_scan(directory):
                nonlocal completed_tasks, found_count
                async with semaphore:
                    result = await self._scan_directory(target_url, directory)
                    completed_tasks += 1
                    if result:
                        found_count += 1
                        self.found_directories.append(result)
                    
                    # Update progress
                    progress.update(task, completed=completed_tasks, found=str(found_count))
                    return result
            
            # Create and execute tasks
            tasks = [asyncio.create_task(limited_scan(directory)) for directory in wordlist]
            results = await asyncio.gather(*tasks, return_exceptions=True)
            
            progress.stop()
            
        else:
            # Fallback without progress bar
            tasks = []
            semaphore = asyncio.Semaphore(self.threads)
            
            async def limited_scan(directory):
                nonlocal completed_tasks, found_count
                async with semaphore:
                    result = await self._scan_directory(target_url, directory)
                    completed_tasks += 1
                    if result:
                        found_count += 1
                        self.found_directories.append(result)
                    return result
            
            for directory in wordlist:
                task = asyncio.create_task(limited_scan(directory))
                tasks.append(task)
            
            # Execute all tasks
            results = await asyncio.gather(*tasks, return_exceptions=True)
        
        self.end_time = time.time()
        duration = self.end_time - self.start_time
        
        # Generate scan summary
        summary = {
            "target_url": target_url,
            "total_requests": self.total_requests,
            "successful_requests": self.successful_requests,
            "failed_requests": self.failed_requests,
            "found_directories": len(self.found_directories),
            "scan_duration": duration,
            "requests_per_second": self.total_requests / duration if duration > 0 else 0,
            "results": self.found_directories
        }
        
        self.logger.info(f"Directory scan completed in {duration:.2f}s")
        self.logger.info(f"Found {len(self.found_directories)} accessible directories/files")
        
        return summary
    
    def get_results(self) -> List[Dict[str, Any]]:
        """Get scan results."""
        return self.found_directories
    
    def get_summary(self) -> Dict[str, Any]:
        """Get scan summary statistics."""
        return {
            "total_requests": self.total_requests,
            "successful_requests": self.successful_requests,
            "failed_requests": self.failed_requests,
            "found_directories": len(self.found_directories),
            "scan_duration": self.end_time - self.start_time if self.end_time > 0 else 0
        } 