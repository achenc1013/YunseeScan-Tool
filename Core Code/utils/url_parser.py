"""
YunseeScan Tools - URL Parser

This module provides URL parsing and manipulation utilities for YunseeScan Tools.
"""

import re
from typing import Dict, List, Optional, Tuple, Union
from urllib.parse import urlparse, urljoin, parse_qs, urlencode, urlunparse
from urllib.parse import quote, unquote


class URLParser:
    """
    URL parsing and manipulation utility class.
    
    This class provides methods for parsing URLs, extracting components,
    and manipulating URL parameters.
    """
    
    def __init__(self, url: str = None):
        """
        Initialize the URL parser.
        
        Args:
            url: URL to parse
        """
        self.url = url
        self.parsed = None
        if url:
            self.parse(url)
    
    def parse(self, url: str) -> Dict[str, str]:
        """
        Parse a URL into its components.
        
        Args:
            url: URL to parse
            
        Returns:
            Dictionary containing URL components
        """
        self.url = url
        self.parsed = urlparse(url)
        
        # Validate URL
        is_valid = bool(self.parsed.scheme and self.parsed.netloc)

        return {
            'scheme': self.parsed.scheme,
            'netloc': self.parsed.netloc,
            'path': self.parsed.path,
            'params': self.parsed.params,
            'query': self.parsed.query,
            'fragment': self.parsed.fragment,
            'username': self.parsed.username,
            'password': self.parsed.password,
            'hostname': self.parsed.hostname,
            'port': self.parsed.port,
            'domain': self.parsed.hostname or self.parsed.netloc,
            'is_valid': is_valid
        }
    
    def get_domain(self) -> str:
        """Get the domain from the URL."""
        if not self.parsed:
            return ""
        return self.parsed.hostname or self.parsed.netloc
    
    def get_path(self) -> str:
        """Get the path from the URL."""
        if not self.parsed:
            return ""
        return self.parsed.path
    
    def get_query_params(self) -> Dict[str, List[str]]:
        """Get query parameters as a dictionary."""
        if not self.parsed or not self.parsed.query:
            return {}
        return parse_qs(self.parsed.query)
    
    def get_port(self) -> Optional[int]:
        """Get the port from the URL."""
        if not self.parsed:
            return None
        return self.parsed.port
    
    def get_scheme(self) -> str:
        """Get the scheme from the URL."""
        if not self.parsed:
            return ""
        return self.parsed.scheme
    
    def is_https(self) -> bool:
        """Check if the URL uses HTTPS."""
        return self.get_scheme().lower() == 'https'
    
    def is_http(self) -> bool:
        """Check if the URL uses HTTP."""
        return self.get_scheme().lower() == 'http'
    
    def normalize_url(self) -> str:
        """Normalize the URL by removing default ports and trailing slashes."""
        if not self.parsed:
            return self.url
        
        # Remove default ports
        netloc = self.parsed.netloc
        if self.parsed.port:
            if (self.is_http() and self.parsed.port == 80) or \
               (self.is_https() and self.parsed.port == 443):
                netloc = self.parsed.hostname
        
        # Remove trailing slash from path (except for root)
        path = self.parsed.path
        if path != '/' and path.endswith('/'):
            path = path.rstrip('/')
        
        return urlunparse((
            self.parsed.scheme,
            netloc,
            path,
            self.parsed.params,
            self.parsed.query,
            self.parsed.fragment
        ))
    
    def join(self, path: str) -> str:
        """Join a path to the current URL."""
        if not self.url:
            return path
        return urljoin(self.url, path)
    
    def add_query_param(self, key: str, value: str) -> str:
        """Add a query parameter to the URL."""
        if not self.parsed:
            return self.url
        
        params = self.get_query_params()
        params[key] = [value]
        
        query_string = urlencode(params, doseq=True)
        
        return urlunparse((
            self.parsed.scheme,
            self.parsed.netloc,
            self.parsed.path,
            self.parsed.params,
            query_string,
            self.parsed.fragment
        ))
    
    def remove_query_param(self, key: str) -> str:
        """Remove a query parameter from the URL."""
        if not self.parsed:
            return self.url
        
        params = self.get_query_params()
        if key in params:
            del params[key]
        
        query_string = urlencode(params, doseq=True)
        
        return urlunparse((
            self.parsed.scheme,
            self.parsed.netloc,
            self.parsed.path,
            self.parsed.params,
            query_string,
            self.parsed.fragment
        ))
    
    def get_base_url(self) -> str:
        """Get the base URL (scheme + netloc)."""
        if not self.parsed:
            return ""
        return f"{self.parsed.scheme}://{self.parsed.netloc}"
    
    def get_directory_path(self) -> str:
        """Get the directory path from the URL."""
        if not self.parsed:
            return ""
        
        path = self.parsed.path
        if path.endswith('/'):
            return path
        return '/'.join(path.split('/')[:-1]) + '/'
    
    def get_filename(self) -> str:
        """Get the filename from the URL path."""
        if not self.parsed:
            return ""
        
        path = self.parsed.path
        if path.endswith('/'):
            return ""
        
        return path.split('/')[-1]
    
    def get_extension(self) -> str:
        """Get the file extension from the URL."""
        filename = self.get_filename()
        if '.' not in filename:
            return ""
        return filename.split('.')[-1]
    
    def is_valid_url(self) -> bool:
        """Check if the URL is valid."""
        if not self.url:
            return False
        
        try:
            result = urlparse(self.url)
            return all([result.scheme, result.netloc])
        except Exception:
            return False
    
    def extract_links(self, html_content: str) -> List[str]:
        """
        Extract links from HTML content.
        
        Args:
            html_content: HTML content to parse
            
        Returns:
            List of extracted URLs
        """
        # Simple regex pattern for href attributes
        href_pattern = r'href=["\']([^"\']+)["\']'
        src_pattern = r'src=["\']([^"\']+)["\']'
        
        links = []
        
        # Extract href links
        href_matches = re.findall(href_pattern, html_content, re.IGNORECASE)
        links.extend(href_matches)
        
        # Extract src links
        src_matches = re.findall(src_pattern, html_content, re.IGNORECASE)
        links.extend(src_matches)
        
        # Normalize and filter links
        normalized_links = []
        for link in links:
            if link.startswith('http'):
                normalized_links.append(link)
            elif link.startswith('/'):
                normalized_links.append(self.join(link))
            elif link.startswith('./') or link.startswith('../'):
                normalized_links.append(self.join(link))
        
        return list(set(normalized_links))  # Remove duplicates
    
    def __str__(self) -> str:
        """String representation of the URL parser."""
        return f"URLParser(url='{self.url}')"
    
    def __repr__(self) -> str:
        """String representation for debugging."""
        return f"URLParser(url='{self.url}', parsed={self.parsed})"


def parse_url(url: str) -> Dict[str, str]:
    """
    Convenience function to parse a URL.

    Args:
        url: URL to parse

    Returns:
        Dictionary containing URL components
    """
    parser = URLParser(url)
    return parser.parse(url)


def is_valid_url(url: str) -> bool:
    """
    Convenience function to check if a URL is valid.
    
    Args:
        url: URL to validate
        
    Returns:
        True if URL is valid, False otherwise
    """
    parser = URLParser(url)
    return parser.is_valid_url()


def normalize_url(url: str) -> str:
    """
    Convenience function to normalize a URL.
    
    Args:
        url: URL to normalize
        
    Returns:
        Normalized URL
    """
    parser = URLParser(url)
    return parser.normalize_url() 