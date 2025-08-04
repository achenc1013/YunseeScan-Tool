"""
Web Crawler Module - Standard Scan Phase

Advanced web crawler with JavaScript rendering support, dynamic content detection,
and comprehensive form discovery capabilities.
"""

import asyncio
import time
import re
import json
from typing import Any, Dict, List, Set, Optional, Tuple
from urllib.parse import urljoin, urlparse, parse_qs
from pathlib import Path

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
except ImportError:
    # Fallback for direct execution
    import logging
    get_logger = lambda: logging.getLogger(__name__)


class WebCrawler:
    """
    Advanced web crawler module for standard scan phase.

    Features:
    - Static page crawling with depth control
    - JavaScript rendering support (optional)
    - Dynamic content detection
    - Form auto-discovery and analysis
    - Link extraction and validation
    - Robots.txt respect (optional)
    - Rate limiting and politeness
    """

    def __init__(self, config: Any, logger: Any, http_client: Any):
        self.config = config
        self.logger = logger
        self.http_client = http_client
        self.url_parser = URLParser()

        # Crawler configuration
        self.max_depth = self.config.get("crawler.max_depth", 3)
        self.max_pages = self.config.get("crawler.max_pages", 100)
        self.delay = self.config.get("crawler.delay", 1.0)
        self.respect_robots = self.config.get("crawler.respect_robots", False)
        self.follow_redirects = self.config.get("crawler.follow_redirects", True)
        self.javascript_enabled = self.config.get("crawler.javascript_enabled", False)

        # State tracking
        self.visited_urls: Set[str] = set()
        self.discovered_urls: Set[str] = set()
        self.crawled_pages: List[Dict[str, Any]] = []
        self.discovered_forms: List[Dict[str, Any]] = []
        self.discovered_inputs: List[Dict[str, Any]] = []
        self.js_files: List[str] = []
        self.robots_txt: Optional[str] = None

        # Statistics
        self.stats = {
            "pages_crawled": 0,
            "forms_found": 0,
            "inputs_found": 0,
            "js_files_found": 0,
            "errors": 0,
            "redirects": 0
        }

    async def scan(self, target: str, show_progress: bool = True) -> Dict[str, Any]:
        """
        Perform comprehensive web crawling.

        Args:
            target: Target URL to crawl
            show_progress: Whether to show progress bar

        Returns:
            Dictionary containing crawling results
        """
        start_time = time.time()

        try:
            self.logger.info(f"Starting web crawling for {target}")

            # Initialize crawler state
            self._reset_state()

            # Parse and validate target URL
            from utils.url_parser import parse_url
            parsed_target = parse_url(target)
            if not parsed_target.get("is_valid"):
                raise YunseeScanException(f"Invalid target URL: {target}")

            base_url = f"{parsed_target['scheme']}://{parsed_target['domain']}"
            if parsed_target.get('port') and parsed_target['port'] not in [80, 443]:
                base_url += f":{parsed_target['port']}"

            # Load robots.txt if enabled
            if self.respect_robots:
                await self._load_robots_txt(base_url)

            # Start crawling
            await self._crawl_recursive(target, base_url, 0, show_progress)

            # Analyze discovered JavaScript files
            if self.js_files:
                await self._analyze_js_files(show_progress)

            duration = time.time() - start_time

            # Generate comprehensive results
            results = self._generate_results(target, duration)

            self.logger.info(f"Web crawling completed in {duration:.2f}s")
            return results

        except Exception as e:
            self.logger.error(f"Web crawling failed: {e}")
            return {
                "target": target,
                "scan_duration": time.time() - start_time,
                "status": "failed",
                "error": str(e),
                "results": {}
            }

    def _reset_state(self):
        """Reset crawler state for new scan."""
        self.visited_urls.clear()
        self.discovered_urls.clear()
        self.crawled_pages.clear()
        self.discovered_forms.clear()
        self.discovered_inputs.clear()
        self.js_files.clear()
        self.robots_txt = None

        # Reset statistics
        for key in self.stats:
            self.stats[key] = 0

    async def _load_robots_txt(self, base_url: str):
        """Load and parse robots.txt file."""
        try:
            robots_url = urljoin(base_url, "/robots.txt")
            response = await self.http_client.async_get(robots_url)

            if response.get("status_code") == 200:
                self.robots_txt = response.get("content", "")
                self.logger.info("Loaded robots.txt")
            else:
                self.logger.debug("No robots.txt found")

        except Exception as e:
            self.logger.debug(f"Failed to load robots.txt: {e}")

    def _is_allowed_by_robots(self, url: str) -> bool:
        """Check if URL is allowed by robots.txt."""
        if not self.robots_txt:
            return True

        # Simple robots.txt parsing (basic implementation)
        # In production, consider using robotparser module
        disallow_patterns = []
        for line in self.robots_txt.split('\n'):
            line = line.strip()
            if line.lower().startswith('disallow:'):
                pattern = line.split(':', 1)[1].strip()
                if pattern:
                    disallow_patterns.append(pattern)

        parsed_url = urlparse(url)
        path = parsed_url.path

        for pattern in disallow_patterns:
            if path.startswith(pattern):
                return False

        return True

    async def _crawl_recursive(self, url: str, base_url: str, depth: int, show_progress: bool):
        """
        Recursively crawl pages starting from the given URL.

        Args:
            url: Current URL to crawl
            base_url: Base URL for the target
            depth: Current crawling depth
            show_progress: Whether to show progress
        """
        # Check depth and page limits
        if depth > self.max_depth or len(self.crawled_pages) >= self.max_pages:
            return

        # Check if already visited
        if url in self.visited_urls:
            return

        # Check robots.txt
        if self.respect_robots and not self._is_allowed_by_robots(url):
            self.logger.debug(f"URL blocked by robots.txt: {url}")
            return

        # Mark as visited
        self.visited_urls.add(url)

        try:
            # Add delay for politeness
            if self.delay > 0 and len(self.visited_urls) > 1:
                await asyncio.sleep(self.delay)

            # Fetch the page
            response = await self._fetch_page(url)

            if not response or response.get("status_code") != 200:
                self.stats["errors"] += 1
                return

            # Process the page
            page_data = await self._process_page(url, response, depth)
            self.crawled_pages.append(page_data)
            self.stats["pages_crawled"] += 1

            # Extract and follow links
            if depth < self.max_depth:
                links = self._extract_links(response.get("content", ""), url, base_url)

                # Crawl discovered links
                for link in links:
                    if len(self.crawled_pages) < self.max_pages:
                        await self._crawl_recursive(link, base_url, depth + 1, show_progress)
                    else:
                        break

        except Exception as e:
            self.logger.error(f"Error crawling {url}: {e}")
            self.stats["errors"] += 1

    async def _fetch_page(self, url: str) -> Optional[Dict[str, Any]]:
        """
        Fetch a single page with error handling.

        Args:
            url: URL to fetch

        Returns:
            Response data or None if failed
        """
        try:
            # HTTPClient.async_get now returns a dictionary directly
            response_data = await self.http_client.async_get(url)

            # Handle redirects
            if response_data.get("status_code") in [301, 302, 303, 307, 308]:
                self.stats["redirects"] += 1

            return response_data

        except Exception as e:
            self.logger.warning(f"Failed to fetch {url}: {e}")
            self.stats["errors"] += 1
            return None

    async def _process_page(self, url: str, response: Dict[str, Any], depth: int) -> Dict[str, Any]:
        """
        Process a crawled page and extract information.

        Args:
            url: Page URL
            response: HTTP response data
            depth: Crawling depth

        Returns:
            Processed page data
        """
        content = response.get("content", "")
        headers = response.get("headers", {})

        # Parse HTML content
        soup = BeautifulSoup(content, 'html.parser')

        # Extract page information
        page_data = {
            "url": url,
            "depth": depth,
            "title": self._extract_title(soup),
            "content_type": headers.get("content-type", ""),
            "content_length": len(content),
            "status_code": response.get("status_code"),
            "response_time": response.get("response_time", 0),
            "forms": [],
            "inputs": [],
            "links": [],
            "js_files": [],
            "technologies": [],
            "meta_info": {},
            "timestamp": time.time()
        }

        # Extract forms and inputs
        forms = self._extract_forms(soup, url)
        page_data["forms"] = forms
        self.discovered_forms.extend(forms)
        self.stats["forms_found"] += len(forms)

        # Extract all input elements (including those outside forms)
        inputs = self._extract_all_inputs(soup, url)
        page_data["inputs"] = inputs
        self.discovered_inputs.extend(inputs)
        self.stats["inputs_found"] += len(inputs)

        # Extract JavaScript files
        js_files = self._extract_js_files(soup, url)
        page_data["js_files"] = js_files
        self.js_files.extend(js_files)
        self.stats["js_files_found"] += len(js_files)

        # Extract meta information
        page_data["meta_info"] = self._extract_meta_info(soup)

        # Detect technologies (basic detection)
        page_data["technologies"] = self._detect_page_technologies(content, headers)

        return page_data

    def _extract_title(self, soup: BeautifulSoup) -> str:
        """Extract page title."""
        title_tag = soup.find('title')
        return title_tag.get_text().strip() if title_tag else ""

    def _extract_links(self, content: str, base_url: str, domain_base: str) -> List[str]:
        """
        Extract and validate links from page content.

        Args:
            content: HTML content
            base_url: Current page URL
            domain_base: Base domain URL

        Returns:
            List of valid links to crawl
        """
        soup = BeautifulSoup(content, 'html.parser')
        links = set()

        # Extract links from various elements
        for tag in soup.find_all(['a', 'area']):
            href = tag.get('href')
            if href:
                absolute_url = urljoin(base_url, href)
                if self._is_valid_link(absolute_url, domain_base):
                    links.add(absolute_url)

        # Extract links from forms
        for form in soup.find_all('form'):
            action = form.get('action')
            if action:
                absolute_url = urljoin(base_url, action)
                if self._is_valid_link(absolute_url, domain_base):
                    links.add(absolute_url)

        return list(links)

    def _is_valid_link(self, url: str, domain_base: str) -> bool:
        """
        Check if a link is valid for crawling.

        Args:
            url: URL to validate
            domain_base: Base domain URL

        Returns:
            True if link is valid for crawling
        """
        try:
            parsed = urlparse(url)

            # Skip non-HTTP(S) schemes
            if parsed.scheme not in ['http', 'https']:
                return False

            # Skip external domains (unless configured otherwise)
            if not url.startswith(domain_base):
                return False

            # Skip common file extensions that are not crawlable
            skip_extensions = {'.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx',
                             '.zip', '.rar', '.tar', '.gz', '.jpg', '.jpeg', '.png', '.gif',
                             '.bmp', '.svg', '.ico', '.css', '.js', '.xml', '.json'}

            path = parsed.path.lower()
            if any(path.endswith(ext) for ext in skip_extensions):
                return False

            # Skip URLs with fragments only
            if parsed.fragment and not parsed.path and not parsed.query:
                return False

            return True

        except Exception:
            return False

    def _extract_forms(self, soup: BeautifulSoup, base_url: str) -> List[Dict[str, Any]]:
        """
        Extract and analyze forms from the page.

        Args:
            soup: BeautifulSoup object
            base_url: Base URL for resolving relative actions

        Returns:
            List of form data dictionaries
        """
        forms = []

        for i, form in enumerate(soup.find_all('form')):
            form_data = {
                "form_id": i + 1,
                "action": urljoin(base_url, form.get('action', '')),
                "method": form.get('method', 'GET').upper(),
                "enctype": form.get('enctype', 'application/x-www-form-urlencoded'),
                "name": form.get('name', ''),
                "id": form.get('id', ''),
                "inputs": [],
                "has_file_upload": False,
                "has_password_field": False,
                "has_hidden_fields": False,
                "csrf_protection": False,
                "form_html": str(form)[:500]  # Limit size
            }

            # Extract form inputs
            inputs = []
            for input_elem in form.find_all(['input', 'textarea', 'select']):
                input_data = self._extract_input_data(input_elem)
                inputs.append(input_data)

                # Update form characteristics
                if input_data['type'] == 'file':
                    form_data['has_file_upload'] = True
                elif input_data['type'] == 'password':
                    form_data['has_password_field'] = True
                elif input_data['type'] == 'hidden':
                    form_data['has_hidden_fields'] = True
                    # Check for CSRF tokens
                    if any(token in input_data['name'].lower() for token in ['csrf', 'token', '_token']):
                        form_data['csrf_protection'] = True

            form_data['inputs'] = inputs
            forms.append(form_data)

        return forms

    def _extract_all_inputs(self, soup: BeautifulSoup, base_url: str) -> List[Dict[str, Any]]:
        """
        Extract all input elements from the page, including those outside forms.

        Args:
            soup: BeautifulSoup object
            base_url: Base URL

        Returns:
            List of input data dictionaries
        """
        inputs = []

        for input_elem in soup.find_all(['input', 'textarea', 'select']):
            input_data = self._extract_input_data(input_elem)
            input_data['page_url'] = base_url

            # Check if input is inside a form
            parent_form = input_elem.find_parent('form')
            input_data['in_form'] = parent_form is not None
            if parent_form:
                input_data['form_action'] = urljoin(base_url, parent_form.get('action', ''))
                input_data['form_method'] = parent_form.get('method', 'GET').upper()

            inputs.append(input_data)

        return inputs

    def _extract_input_data(self, input_elem) -> Dict[str, Any]:
        """
        Extract data from a single input element.

        Args:
            input_elem: BeautifulSoup input element

        Returns:
            Input data dictionary
        """
        tag_name = input_elem.name.lower()

        input_data = {
            "tag": tag_name,
            "type": input_elem.get('type', 'text' if tag_name == 'input' else tag_name),
            "name": input_elem.get('name', ''),
            "id": input_elem.get('id', ''),
            "value": input_elem.get('value', ''),
            "placeholder": input_elem.get('placeholder', ''),
            "required": input_elem.has_attr('required'),
            "disabled": input_elem.has_attr('disabled'),
            "readonly": input_elem.has_attr('readonly'),
            "maxlength": input_elem.get('maxlength', ''),
            "pattern": input_elem.get('pattern', ''),
            "autocomplete": input_elem.get('autocomplete', ''),
            "html": str(input_elem)[:200]  # Limit size
        }

        # Extract additional attributes for select elements
        if tag_name == 'select':
            options = []
            for option in input_elem.find_all('option'):
                options.append({
                    "value": option.get('value', ''),
                    "text": option.get_text().strip(),
                    "selected": option.has_attr('selected')
                })
            input_data['options'] = options

        # Classify input type for vulnerability testing
        input_data['vulnerability_class'] = self._classify_input_for_testing(input_data)

        return input_data

    def _classify_input_for_testing(self, input_data: Dict[str, Any]) -> str:
        """
        Classify input for vulnerability testing purposes.

        Args:
            input_data: Input data dictionary

        Returns:
            Classification string
        """
        input_type = input_data['type'].lower()
        name = input_data['name'].lower()
        placeholder = input_data['placeholder'].lower()

        # Password fields
        if input_type == 'password' or 'password' in name or 'passwd' in name:
            return 'password'

        # Email fields
        if input_type == 'email' or 'email' in name or 'mail' in name:
            return 'email'

        # Search fields
        if input_type == 'search' or 'search' in name or 'query' in name:
            return 'search'

        # File upload fields
        if input_type == 'file':
            return 'file_upload'

        # Hidden fields
        if input_type == 'hidden':
            return 'hidden'

        # URL fields
        if input_type == 'url' or 'url' in name or 'link' in name:
            return 'url'

        # Numeric fields
        if input_type in ['number', 'range'] or 'id' in name or 'count' in name:
            return 'numeric'

        # Text areas and large text fields
        if input_data['tag'] == 'textarea' or 'comment' in name or 'message' in name:
            return 'text_area'

        # Default to text
        return 'text'

    def _extract_js_files(self, soup: BeautifulSoup, base_url: str) -> List[str]:
        """
        Extract JavaScript file URLs and inline scripts from the page.

        Args:
            soup: BeautifulSoup object
            base_url: Base URL for resolving relative paths

        Returns:
            List of JavaScript file URLs and inline script identifiers
        """
        js_files = []

        # Extract from script tags with src attribute (external JS files)
        for script in soup.find_all('script', src=True):
            src = script.get('src')
            if src:
                absolute_url = urljoin(base_url, src)
                js_files.append(absolute_url)

        # Extract inline JavaScript content
        inline_scripts = []
        for script in soup.find_all('script'):
            if not script.get('src') and script.string:
                script_content = script.string.strip()
                if script_content and len(script_content) > 50:  # Only analyze substantial scripts
                    # Create a virtual URL for inline script
                    inline_script_id = f"{base_url}#inline-script-{len(inline_scripts)}"
                    inline_scripts.append({
                        'url': inline_script_id,
                        'content': script_content,
                        'type': 'inline'
                    })
                    js_files.append(inline_script_id)

        # Store inline scripts for later analysis
        if not hasattr(self, 'inline_scripts'):
            self.inline_scripts = {}
        for script_data in inline_scripts:
            self.inline_scripts[script_data['url']] = script_data

        return js_files

    def _extract_meta_info(self, soup: BeautifulSoup) -> Dict[str, Any]:
        """
        Extract meta information from the page.

        Args:
            soup: BeautifulSoup object

        Returns:
            Meta information dictionary
        """
        meta_info = {
            "description": "",
            "keywords": "",
            "author": "",
            "generator": "",
            "viewport": "",
            "charset": "",
            "robots": "",
            "csrf_token": "",
            "custom_meta": []
        }

        # Extract standard meta tags
        for meta in soup.find_all('meta'):
            name = meta.get('name', '').lower()
            property_attr = meta.get('property', '').lower()
            content = meta.get('content', '')

            if name == 'description':
                meta_info['description'] = content
            elif name == 'keywords':
                meta_info['keywords'] = content
            elif name == 'author':
                meta_info['author'] = content
            elif name == 'generator':
                meta_info['generator'] = content
            elif name == 'viewport':
                meta_info['viewport'] = content
            elif name == 'robots':
                meta_info['robots'] = content
            elif 'csrf' in name or 'token' in name:
                meta_info['csrf_token'] = content
            elif meta.get('charset'):
                meta_info['charset'] = meta.get('charset')
            else:
                # Store custom meta tags
                meta_info['custom_meta'].append({
                    'name': name or property_attr,
                    'content': content
                })

        return meta_info

    def _detect_page_technologies(self, content: str, headers: Dict[str, str]) -> List[str]:
        """
        Detect technologies used on the page (basic detection).

        Args:
            content: Page content
            headers: HTTP headers

        Returns:
            List of detected technologies
        """
        technologies = []
        content_lower = content.lower()

        # Server detection from headers
        server = headers.get('server', '').lower()
        if 'apache' in server:
            technologies.append('Apache')
        elif 'nginx' in server:
            technologies.append('Nginx')
        elif 'iis' in server:
            technologies.append('IIS')

        # Framework detection from content
        if 'wordpress' in content_lower:
            technologies.append('WordPress')
        if 'drupal' in content_lower:
            technologies.append('Drupal')
        if 'joomla' in content_lower:
            technologies.append('Joomla')
        if 'django' in content_lower:
            technologies.append('Django')
        if 'laravel' in content_lower:
            technologies.append('Laravel')

        # JavaScript library detection
        if 'jquery' in content_lower:
            technologies.append('jQuery')
        if 'react' in content_lower:
            technologies.append('React')
        if 'vue' in content_lower:
            technologies.append('Vue.js')
        if 'angular' in content_lower:
            technologies.append('Angular')

        return technologies

    async def _analyze_js_files(self, show_progress: bool = True):
        """
        Analyze discovered JavaScript files for sensitive information.

        Args:
            show_progress: Whether to show progress
        """
        if not self.js_files:
            return

        self.logger.info(f"Analyzing {len(self.js_files)} JavaScript files")

        analyzed_files = []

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
                task = progress.add_task("Analyzing JS files...", total=len(self.js_files))

                for js_url in self.js_files:
                    analysis = await self._analyze_single_js_file(js_url)
                    if analysis:
                        analyzed_files.append(analysis)
                    progress.update(task, advance=1)
        else:
            for js_url in self.js_files:
                analysis = await self._analyze_single_js_file(js_url)
                if analysis:
                    analyzed_files.append(analysis)

        # Store analysis results
        self.js_analysis = analyzed_files

    async def _analyze_single_js_file(self, js_url: str) -> Optional[Dict[str, Any]]:
        """
        Analyze a single JavaScript file for sensitive information.

        Args:
            js_url: JavaScript file URL

        Returns:
            Analysis results or None if failed
        """
        try:
            response = await self.http_client.async_get(js_url)

            if response.get("status_code") != 200:
                return None

            content = response.get("content", "")
            if not content:
                return None

            # Analyze the JavaScript content
            analysis = {
                "url": js_url,
                "size": len(content),
                "sensitive_patterns": [],
                "api_endpoints": [],
                "credentials": [],
                "tokens": [],
                "comments": []
            }

            # Search for sensitive patterns
            analysis["sensitive_patterns"] = self._find_sensitive_js_patterns(content)

            # Extract API endpoints
            analysis["api_endpoints"] = self._extract_api_endpoints(content)

            # Extract potential credentials
            analysis["credentials"] = self._extract_js_credentials(content)

            # Extract tokens
            analysis["tokens"] = self._extract_js_tokens(content)

            # Extract comments
            analysis["comments"] = self._extract_js_comments(content)

            return analysis

        except Exception as e:
            self.logger.debug(f"Failed to analyze JS file {js_url}: {e}")
            return None

    def _find_sensitive_js_patterns(self, content: str) -> List[Dict[str, Any]]:
        """
        Find sensitive patterns in JavaScript content.

        Args:
            content: JavaScript content

        Returns:
            List of sensitive pattern matches
        """
        patterns = []

        # Define sensitive patterns
        sensitive_regexes = {
            'password_fields': [
                r'password\s*[:=]\s*["\']([^"\']+)["\']',
                r'passwd\s*[:=]\s*["\']([^"\']+)["\']',
                r'pwd\s*[:=]\s*["\']([^"\']+)["\']'
            ],
            'api_keys': [
                r'api[_-]?key\s*[:=]\s*["\']([^"\']+)["\']',
                r'apikey\s*[:=]\s*["\']([^"\']+)["\']',
                r'secret[_-]?key\s*[:=]\s*["\']([^"\']+)["\']'
            ],
            'database_info': [
                r'database\s*[:=]\s*["\']([^"\']+)["\']',
                r'db[_-]?host\s*[:=]\s*["\']([^"\']+)["\']',
                r'db[_-]?user\s*[:=]\s*["\']([^"\']+)["\']',
                r'db[_-]?pass\s*[:=]\s*["\']([^"\']+)["\']'
            ],
            'tokens': [
                r'token\s*[:=]\s*["\']([^"\']+)["\']',
                r'auth[_-]?token\s*[:=]\s*["\']([^"\']+)["\']',
                r'access[_-]?token\s*[:=]\s*["\']([^"\']+)["\']'
            ],
            'urls': [
                r'https?://[^\s"\'<>]+',
                r'ftp://[^\s"\'<>]+',
                r'file://[^\s"\'<>]+'
            ],
            'email_addresses': [
                r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'
            ]
        }

        for category, regexes in sensitive_regexes.items():
            for regex in regexes:
                matches = re.finditer(regex, content, re.IGNORECASE)
                for match in matches:
                    patterns.append({
                        'category': category,
                        'pattern': regex,
                        'match': match.group(0),
                        'value': match.group(1) if match.groups() else match.group(0),
                        'position': match.start()
                    })

        return patterns

    def _extract_api_endpoints(self, content: str) -> List[str]:
        """
        Extract API endpoints from JavaScript content.

        Args:
            content: JavaScript content

        Returns:
            List of API endpoints
        """
        endpoints = []

        # Common API endpoint patterns
        api_patterns = [
            r'["\']([^"\']*(?:api|rest|graphql|endpoint)[^"\']*)["\']',
            r'["\']([^"\']*\/api\/[^"\']*)["\']',
            r'["\']([^"\']*\/v\d+\/[^"\']*)["\']',
            r'fetch\s*\(\s*["\']([^"\']+)["\']',
            r'axios\.[get|post|put|delete]+\s*\(\s*["\']([^"\']+)["\']',
            r'\.ajax\s*\(\s*["\']([^"\']+)["\']'
        ]

        for pattern in api_patterns:
            matches = re.finditer(pattern, content, re.IGNORECASE)
            for match in matches:
                endpoint = match.group(1)
                if endpoint and endpoint not in endpoints:
                    endpoints.append(endpoint)

        return endpoints

    def _extract_js_credentials(self, content: str) -> List[Dict[str, Any]]:
        """
        Extract potential credentials from JavaScript content.

        Args:
            content: JavaScript content

        Returns:
            List of credential matches
        """
        credentials = []

        # Credential patterns
        cred_patterns = {
            'username': [
                r'user(?:name)?\s*[:=]\s*["\']([^"\']+)["\']',
                r'login\s*[:=]\s*["\']([^"\']+)["\']'
            ],
            'password': [
                r'pass(?:word)?\s*[:=]\s*["\']([^"\']+)["\']',
                r'pwd\s*[:=]\s*["\']([^"\']+)["\']'
            ],
            'secret': [
                r'secret\s*[:=]\s*["\']([^"\']+)["\']',
                r'private[_-]?key\s*[:=]\s*["\']([^"\']+)["\']'
            ]
        }

        for cred_type, patterns in cred_patterns.items():
            for pattern in patterns:
                matches = re.finditer(pattern, content, re.IGNORECASE)
                for match in matches:
                    credentials.append({
                        'type': cred_type,
                        'value': match.group(1),
                        'context': content[max(0, match.start()-50):match.end()+50]
                    })

        return credentials

    def _extract_js_tokens(self, content: str) -> List[Dict[str, Any]]:
        """
        Extract tokens from JavaScript content.

        Args:
            content: JavaScript content

        Returns:
            List of token matches
        """
        tokens = []

        # Token patterns
        token_patterns = [
            r'(?:bearer|jwt|token)\s*[:=]\s*["\']([A-Za-z0-9\-_\.]+)["\']',
            r'authorization\s*[:=]\s*["\']([^"\']+)["\']',
            r'x-api-key\s*[:=]\s*["\']([^"\']+)["\']'
        ]

        for pattern in token_patterns:
            matches = re.finditer(pattern, content, re.IGNORECASE)
            for match in matches:
                tokens.append({
                    'value': match.group(1),
                    'type': 'auth_token',
                    'context': content[max(0, match.start()-30):match.end()+30]
                })

        return tokens

    def _extract_js_comments(self, content: str) -> List[str]:
        """
        Extract comments from JavaScript content.

        Args:
            content: JavaScript content

        Returns:
            List of comments
        """
        comments = []

        # Single-line comments
        single_line_pattern = r'//.*$'
        matches = re.finditer(single_line_pattern, content, re.MULTILINE)
        for match in matches:
            comment = match.group(0).strip()
            if len(comment) > 5:  # Skip very short comments
                comments.append(comment)

        # Multi-line comments
        multi_line_pattern = r'/\*.*?\*/'
        matches = re.finditer(multi_line_pattern, content, re.DOTALL)
        for match in matches:
            comment = match.group(0).strip()
            if len(comment) > 10:  # Skip very short comments
                comments.append(comment)

        return comments[:20]  # Limit to first 20 comments

    def _generate_results(self, target: str, duration: float) -> Dict[str, Any]:
        """
        Generate comprehensive crawling results.

        Args:
            target: Target URL
            duration: Scan duration

        Returns:
            Complete results dictionary
        """
        # Calculate additional statistics
        unique_forms = len(self.discovered_forms)
        unique_inputs = len(self.discovered_inputs)

        # Classify inputs by type
        input_classification = {}
        for input_data in self.discovered_inputs:
            vuln_class = input_data.get('vulnerability_class', 'unknown')
            input_classification[vuln_class] = input_classification.get(vuln_class, 0) + 1

        # Analyze form security
        form_security_analysis = self._analyze_form_security()

        # Generate technology summary
        all_technologies = set()
        for page in self.crawled_pages:
            all_technologies.update(page.get('technologies', []))

        results = {
            "target": target,
            "scan_duration": duration,
            "status": "completed",
            "crawler_config": {
                "max_depth": self.max_depth,
                "max_pages": self.max_pages,
                "javascript_enabled": self.javascript_enabled,
                "respect_robots": self.respect_robots
            },
            "statistics": {
                **self.stats,
                "unique_urls_discovered": len(self.discovered_urls),
                "unique_urls_visited": len(self.visited_urls),
                "unique_forms": unique_forms,
                "unique_inputs": unique_inputs,
                "technologies_detected": len(all_technologies)
            },
            "results": {
                "pages": self.crawled_pages,
                "forms": self.discovered_forms,
                "inputs": self.discovered_inputs,
                "js_files": self.js_files,
                "technologies": list(all_technologies)
            },
            "analysis": {
                "input_classification": input_classification,
                "form_security": form_security_analysis,
                "js_analysis": getattr(self, 'js_analysis', [])
            },
            "summary": self._generate_summary()
        }

        return results

    def _analyze_form_security(self) -> Dict[str, Any]:
        """
        Analyze security characteristics of discovered forms.

        Returns:
            Form security analysis
        """
        analysis = {
            "total_forms": len(self.discovered_forms),
            "forms_with_csrf": 0,
            "forms_with_file_upload": 0,
            "forms_with_password": 0,
            "forms_over_http": 0,
            "forms_without_action": 0,
            "security_score": 0
        }

        if not self.discovered_forms:
            return analysis

        for form in self.discovered_forms:
            if form.get('csrf_protection'):
                analysis['forms_with_csrf'] += 1
            if form.get('has_file_upload'):
                analysis['forms_with_file_upload'] += 1
            if form.get('has_password_field'):
                analysis['forms_with_password'] += 1
            if form.get('action', '').startswith('http://'):
                analysis['forms_over_http'] += 1
            if not form.get('action'):
                analysis['forms_without_action'] += 1

        # Calculate security score (0-100)
        total_forms = analysis['total_forms']
        score = 100

        # Deduct points for security issues
        if analysis['forms_over_http'] > 0:
            score -= (analysis['forms_over_http'] / total_forms) * 30

        if analysis['forms_with_password'] > analysis['forms_with_csrf']:
            score -= ((analysis['forms_with_password'] - analysis['forms_with_csrf']) / total_forms) * 25

        if analysis['forms_without_action'] > 0:
            score -= (analysis['forms_without_action'] / total_forms) * 10

        analysis['security_score'] = max(0, int(score))

        return analysis

    def _generate_summary(self) -> Dict[str, Any]:
        """
        Generate a summary of crawling results.

        Returns:
            Summary dictionary
        """
        # Find most common input types
        input_types = {}
        for input_data in self.discovered_inputs:
            input_type = input_data.get('type', 'unknown')
            input_types[input_type] = input_types.get(input_type, 0) + 1

        most_common_input = max(input_types.items(), key=lambda x: x[1]) if input_types else ('none', 0)

        # Calculate crawling efficiency
        efficiency = (self.stats['pages_crawled'] / max(1, len(self.discovered_urls))) * 100

        summary = {
            "crawling_efficiency": f"{efficiency:.1f}%",
            "average_page_size": sum(page.get('content_length', 0) for page in self.crawled_pages) // max(1, len(self.crawled_pages)),
            "most_common_input_type": most_common_input[0],
            "forms_per_page": len(self.discovered_forms) / max(1, len(self.crawled_pages)),
            "js_files_per_page": len(self.js_files) / max(1, len(self.crawled_pages)),
            "error_rate": f"{(self.stats['errors'] / max(1, len(self.visited_urls))) * 100:.1f}%",
            "redirect_rate": f"{(self.stats['redirects'] / max(1, len(self.visited_urls))) * 100:.1f}%"
        }

        return summary