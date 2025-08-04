"""
YunseeScan Tools - HTTP Client

This module provides a unified HTTP client for making requests with
support for proxies, authentication, and session management.
"""

import time
import random
import requests
import aiohttp
import asyncio
import ssl
from typing import Dict, Any, Optional, Union, List
from urllib.parse import urljoin, urlparse
from requests.adapters import HTTPAdapter
from requests.packages.urllib3.util.retry import Retry

# Import exceptions and logger
try:
    from core.exceptions import NetworkError, AuthenticationError, TimeoutError
    from core.logger import get_logger
except ImportError:
    # Fallback for direct execution
    class NetworkError(Exception):
        pass
    class AuthenticationError(Exception):
        pass
    class TimeoutError(Exception):
        pass
    
    def get_logger():
        import logging
        return logging.getLogger(__name__)


class HTTPClient:
    """
    Unified HTTP client for YunseeScan Tools.
    
    This class provides a centralized interface for making HTTP requests
    with support for proxies, authentication, session management, and
    automatic retry logic.
    """
    
    def __init__(self, config=None, logger=None):
        """
        Initialize the HTTP client.
        
        Args:
            config: Configuration object
            logger: Logger instance
        """
        self.config = config
        self.logger = logger or get_logger()
        self.session = requests.Session()
        self.async_session = None
        self._setup_session()
    
    def _setup_session(self):
        """Setup the HTTP session with default settings."""
        # Set default headers
        user_agent = self.config.get_user_agent() if self.config else "YunseeScan/1.0"
        self.session.headers.update({
            'User-Agent': user_agent,
            'Accept': '*/*',
            'Accept-Encoding': 'gzip, deflate',
            'Accept-Language': 'en-US,en;q=0.9',
            'Connection': 'keep-alive',
            'Upgrade-Insecure-Requests': '1'
        })
        
        # Setup retry strategy
        retry_strategy = Retry(
            total=self.config.get("scan.max_retries", 3) if self.config else 3,
            status_forcelist=[429, 500, 502, 503, 504],
            allowed_methods=["HEAD", "GET", "OPTIONS", "POST"],
            backoff_factor=1
        )
        
        adapter = HTTPAdapter(max_retries=retry_strategy)
        self.session.mount("http://", adapter)
        self.session.mount("https://", adapter)
        
        # Set timeout
        timeout = self.config.get_timeout() if self.config else 30
        self.session.timeout = timeout
    
    async def _get_async_session(self):
        """Get or create async session with proper configuration."""
        if self.async_session is None:
            # Configure timeout
            timeout = aiohttp.ClientTimeout(
                total=self.config.get_timeout() if self.config else 30,
                connect=10,  # Connection timeout
                sock_read=30  # Socket read timeout
            )

            # Configure SSL context
            ssl_context = ssl.create_default_context()
            ssl_context.check_hostname = False
            ssl_context.verify_mode = ssl.CERT_NONE

            # Configure connector with proper settings
            connector = aiohttp.TCPConnector(
                ssl=ssl_context,
                limit=100,  # Total connection pool size
                limit_per_host=30,  # Per-host connection pool size
                ttl_dns_cache=300,  # DNS cache TTL
                use_dns_cache=True,
                keepalive_timeout=30,
                enable_cleanup_closed=True,
                force_close=False
            )

            # Configure headers
            headers = {
                'User-Agent': self.config.get_user_agent() if self.config else 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36',
                'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8',
                'Accept-Language': 'en-US,en;q=0.5',
                'Accept-Encoding': 'gzip, deflate',
                'DNT': '1',
                'Connection': 'keep-alive',
                'Upgrade-Insecure-Requests': '1',
                'Sec-Fetch-Dest': 'document',
                'Sec-Fetch-Mode': 'navigate',
                'Sec-Fetch-Site': 'none',
                'Cache-Control': 'max-age=0'
            }

            # Create session with all configurations
            self.async_session = aiohttp.ClientSession(
                connector=connector,
                timeout=timeout,
                headers=headers,
                trust_env=True,
                raise_for_status=False
            )

        return self.async_session
    
    async def close_async_session(self):
        """Close the async session."""
        if self.async_session:
            try:
                await self.async_session.close()
            except Exception as e:
                self.logger.debug(f"Error closing async session: {e}")
            finally:
                self.async_session = None
    
    def get(self, url: str, params: Dict = None, headers: Dict = None, 
            timeout: int = None, allow_redirects: bool = True) -> requests.Response:
        """
        Make a GET request.
        
        Args:
            url: Target URL
            params: Query parameters
            headers: Additional headers
            timeout: Request timeout
            allow_redirects: Whether to follow redirects
            
        Returns:
            Response object
            
        Raises:
            NetworkError: If request fails
        """
        start_time = time.time()
        
        try:
            # Prepare headers
            request_headers = self.session.headers.copy()
            if headers:
                request_headers.update(headers)
            
            # Make request
            response = self.session.get(
                url,
                params=params,
                headers=request_headers,
                timeout=timeout or self.config.get_timeout() if self.config else 30,
                allow_redirects=allow_redirects,
                verify=self.config.get("network.verify_ssl", True) if self.config else True
            )
            
            # Log request
            duration = time.time() - start_time
            self.logger.log_request("GET", url, response.status_code, duration)
            
            return response
            
        except requests.exceptions.Timeout:
            raise TimeoutError(f"Request timeout for {url}")
        except requests.exceptions.ConnectionError as e:
            raise NetworkError(f"Connection error for {url}: {e}")
        except requests.exceptions.RequestException as e:
            raise NetworkError(f"Request failed for {url}: {e}")
    
    def post(self, url: str, data: Dict = None, json: Dict = None, 
             headers: Dict = None, timeout: int = None) -> requests.Response:
        """
        Make a POST request.
        
        Args:
            url: Target URL
            data: Form data
            json: JSON data
            headers: Additional headers
            timeout: Request timeout
            
        Returns:
            Response object
            
        Raises:
            NetworkError: If request fails
        """
        start_time = time.time()
        
        try:
            # Prepare headers
            request_headers = self.session.headers.copy()
            if headers:
                request_headers.update(headers)
            
            # Make request
            response = self.session.post(
                url,
                data=data,
                json=json,
                headers=request_headers,
                timeout=timeout or self.config.get_timeout() if self.config else 30,
                verify=self.config.get("network.verify_ssl", True) if self.config else True
            )
            
            # Log request
            duration = time.time() - start_time
            self.logger.log_request("POST", url, response.status_code, duration)
            
            return response
            
        except requests.exceptions.Timeout:
            raise TimeoutError(f"Request timeout for {url}")
        except requests.exceptions.ConnectionError as e:
            raise NetworkError(f"Connection error for {url}: {e}")
        except requests.exceptions.RequestException as e:
            raise NetworkError(f"Request failed for {url}: {e}")
    
    async def async_get(self, url: str, params: Dict = None, headers: Dict = None,
                       timeout: int = None) -> Dict[str, Any]:
        """
        Make an asynchronous GET request.

        Args:
            url: Target URL
            params: Query parameters
            headers: Additional headers
            timeout: Request timeout

        Returns:
            Dictionary containing response data

        Raises:
            NetworkError: If request fails
        """
        start_time = time.time()

        try:
            session = await self._get_async_session()

            # Prepare headers
            request_headers = {}
            if headers:
                request_headers.update(headers)

            # Configure timeout for this request
            request_timeout = aiohttp.ClientTimeout(
                total=timeout or (self.config.get_timeout() if self.config else 30)
            )

            # Make request
            async with session.get(
                url,
                params=params,
                headers=request_headers,
                timeout=request_timeout,
                allow_redirects=True,
                max_redirects=10
            ) as response:
                # Read response content
                content = await response.text()

                # Log request
                duration = time.time() - start_time
                if hasattr(self.logger, 'log_request'):
                    self.logger.log_request("GET", url, response.status, duration)
                else:
                    self.logger.debug(f"GET {url} -> {response.status} ({duration:.2f}s)")

                # Return response data
                return {
                    'status_code': response.status,
                    'content': content,
                    'headers': dict(response.headers),
                    'url': str(response.url),
                    'response_time': duration
                }

        except asyncio.TimeoutError:
            raise TimeoutError(f"Request timeout for {url}")
        except aiohttp.ClientError as e:
            raise NetworkError(f"Request failed for {url}: {e}")
        except Exception as e:
            raise NetworkError(f"Unexpected error for {url}: {e}")
    
    async def async_post(self, url: str, data: Dict = None, json: Dict = None,
                        headers: Dict = None, timeout: int = None) -> Dict[str, Any]:
        """
        Make an asynchronous POST request.

        Args:
            url: Target URL
            data: Form data
            json: JSON data
            headers: Additional headers
            timeout: Request timeout

        Returns:
            Dictionary containing response data

        Raises:
            NetworkError: If request fails
        """
        start_time = time.time()

        try:
            session = await self._get_async_session()

            # Prepare headers
            request_headers = {}
            if headers:
                request_headers.update(headers)

            # Configure timeout for this request
            request_timeout = aiohttp.ClientTimeout(
                total=timeout or (self.config.get_timeout() if self.config else 30)
            )

            # Make request
            async with session.post(
                url,
                data=data,
                json=json,
                headers=request_headers,
                timeout=request_timeout,
                allow_redirects=True,
                max_redirects=10
            ) as response:
                # Read response content
                content = await response.text()

                # Log request
                duration = time.time() - start_time
                if hasattr(self.logger, 'log_request'):
                    self.logger.log_request("POST", url, response.status, duration)
                else:
                    self.logger.debug(f"POST {url} -> {response.status} ({duration:.2f}s)")

                # Return response data
                return {
                    'status_code': response.status,
                    'content': content,
                    'headers': dict(response.headers),
                    'url': str(response.url),
                    'response_time': duration
                }

        except asyncio.TimeoutError:
            raise TimeoutError(f"Request timeout for {url}")
        except aiohttp.ClientError as e:
            raise NetworkError(f"Request failed for {url}: {e}")
        except Exception as e:
            raise NetworkError(f"Unexpected error for {url}: {e}")

    async def request(self, method: str, url: str, data: Dict = None, params: Dict = None,
                     headers: Dict = None, timeout: int = None) -> Dict[str, Any]:
        """
        Make an asynchronous HTTP request with any method.

        Args:
            method: HTTP method (GET, POST, PUT, DELETE, etc.)
            url: Target URL
            data: Request body data
            params: URL parameters
            headers: Request headers
            timeout: Request timeout

        Returns:
            Response data dictionary
        """
        start_time = time.time()

        try:
            session = await self._get_async_session()

            # Prepare request parameters
            request_kwargs = {
                'allow_redirects': True,
                'max_redirects': 10
            }
            if data:
                request_kwargs['data'] = data
            if params:
                request_kwargs['params'] = params
            if headers:
                request_kwargs['headers'] = headers
            if timeout:
                request_kwargs['timeout'] = aiohttp.ClientTimeout(total=timeout)
            else:
                request_kwargs['timeout'] = aiohttp.ClientTimeout(
                    total=self.config.get_timeout() if self.config else 30
                )

            async with session.request(method.upper(), url, **request_kwargs) as response:
                content = await response.text()
                response_time = time.time() - start_time

                # Log request
                if hasattr(self.logger, 'log_request'):
                    self.logger.log_request(method.upper(), url, response.status, response_time)
                else:
                    self.logger.debug(f"{method.upper()} {url} -> {response.status} ({response_time:.2f}s)")

                return {
                    "status_code": response.status,
                    "content": content,
                    "headers": dict(response.headers),
                    "response_time": response_time,
                    "url": str(response.url)
                }

        except asyncio.TimeoutError:
            raise TimeoutError(f"Request timeout for {url}")
        except aiohttp.ClientError as e:
            raise NetworkError(f"Request failed for {url}: {e}")
        except Exception as e:
            raise NetworkError(f"Unexpected error for {url}: {e}")

    def head(self, url: str, headers: Dict = None, timeout: int = None) -> requests.Response:
        """
        Make a HEAD request.
        
        Args:
            url: Target URL
            headers: Additional headers
            timeout: Request timeout
            
        Returns:
            Response object
            
        Raises:
            NetworkError: If request fails
        """
        start_time = time.time()
        
        try:
            # Prepare headers
            request_headers = self.session.headers.copy()
            if headers:
                request_headers.update(headers)
            
            # Make request
            response = self.session.head(
                url,
                headers=request_headers,
                timeout=timeout or self.config.get_timeout() if self.config else 30,
                verify=self.config.get("network.verify_ssl", True) if self.config else True
            )
            
            # Log request
            duration = time.time() - start_time
            self.logger.log_request("HEAD", url, response.status_code, duration)
            
            return response
            
        except requests.exceptions.Timeout:
            raise TimeoutError(f"Request timeout for {url}")
        except requests.exceptions.ConnectionError as e:
            raise NetworkError(f"Connection error for {url}: {e}")
        except requests.exceptions.RequestException as e:
            raise NetworkError(f"Request failed for {url}: {e}")
    
    def set_proxy(self, proxy: str):
        """
        Set proxy for requests.
        
        Args:
            proxy: Proxy URL (e.g., 'http://proxy:8080')
        """
        if proxy:
            self.session.proxies = {
                'http': proxy,
                'https': proxy
            }
    
    def set_auth(self, username: str, password: str, auth_type: str = "basic"):
        """
        Set authentication for requests.
        
        Args:
            username: Username
            password: Password
            auth_type: Authentication type ('basic', 'digest', 'ntlm')
        """
        if auth_type == "basic":
            from requests.auth import HTTPBasicAuth
            self.session.auth = HTTPBasicAuth(username, password)
        elif auth_type == "digest":
            from requests.auth import HTTPDigestAuth
            self.session.auth = HTTPDigestAuth(username, password)
        else:
            raise AuthenticationError(f"Unsupported authentication type: {auth_type}")
    
    def add_header(self, key: str, value: str):
        """
        Add a custom header to all requests.
        
        Args:
            key: Header name
            value: Header value
        """
        self.session.headers[key] = value
    
    def remove_header(self, key: str):
        """
        Remove a custom header.
        
        Args:
            key: Header name
        """
        if key in self.session.headers:
            del self.session.headers[key]
    
    def get_cookies(self) -> Dict[str, str]:
        """Get current session cookies."""
        return dict(self.session.cookies)
    
    def set_cookies(self, cookies: Dict[str, str]):
        """
        Set cookies for the session.
        
        Args:
            cookies: Dictionary of cookies
        """
        for key, value in cookies.items():
            self.session.cookies.set(key, value)
    
    def clear_cookies(self):
        """Clear all session cookies."""
        self.session.cookies.clear()
    
    def close(self):
        """Close the HTTP session."""
        self.session.close()
    
    def __enter__(self):
        """Context manager entry."""
        return self
    
    def __exit__(self, exc_type, exc_val, exc_tb):
        """Context manager exit."""
        self.close()
    
    def __str__(self) -> str:
        """String representation of the HTTP client."""
        return f"HTTPClient(headers={len(self.session.headers)}, cookies={len(self.session.cookies)})" 