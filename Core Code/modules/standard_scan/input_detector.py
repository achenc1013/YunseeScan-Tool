"""
Input Detector Module - Standard Scan Phase

Advanced input point detection module that discovers and analyzes all possible
input vectors in web applications, including forms, URL parameters, AJAX endpoints,
and hidden fields.
"""

import asyncio
import time
import re
import json
from typing import Any, Dict, List, Set, Optional, Tuple
from urllib.parse import urljoin, urlparse, parse_qs, unquote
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
    from .crawler import WebCrawler
except ImportError:
    # Fallback for direct execution
    import logging
    get_logger = lambda: logging.getLogger(__name__)


class InputDetector:
    """
    Advanced input point detection module for standard scan phase.

    Features:
    - HTML form detection and analysis
    - URL parameter extraction and validation
    - AJAX endpoint discovery
    - Hidden field identification
    - Input validation bypass detection
    - Dynamic input discovery
    - Parameter pollution testing
    """

    def __init__(self, config: Any, logger: Any, http_client: Any):
        self.config = config
        self.logger = logger
        self.http_client = http_client
        self.url_parser = URLParser()

        # Input detection configuration
        self.max_depth = self.config.get("input_detector.max_depth", 3)
        self.include_crawler = self.config.get("input_detector.include_crawler", True)
        self.test_parameters = self.config.get("input_detector.test_parameters", True)
        self.discover_ajax = self.config.get("input_detector.discover_ajax", True)
        self.analyze_js = self.config.get("input_detector.analyze_js", True)

        # State tracking
        self.discovered_inputs: List[Dict[str, Any]] = []
        self.discovered_forms: List[Dict[str, Any]] = []
        self.discovered_parameters: List[Dict[str, Any]] = []
        self.discovered_ajax_endpoints: List[Dict[str, Any]] = []
        self.discovered_hidden_fields: List[Dict[str, Any]] = []

        # Statistics
        self.stats = {
            "total_inputs": 0,
            "form_inputs": 0,
            "url_parameters": 0,
            "ajax_endpoints": 0,
            "hidden_fields": 0,
            "testable_inputs": 0,
            "pages_analyzed": 0
        }

    async def scan(self, target: str, crawler_results: Optional[Dict[str, Any]] = None,
                   show_progress: bool = True) -> Dict[str, Any]:
        """
        Perform comprehensive input point detection.

        Args:
            target: Target URL to analyze
            crawler_results: Optional crawler results to use
            show_progress: Whether to show progress bar

        Returns:
            Dictionary containing input detection results
        """
        start_time = time.time()

        try:
            self.logger.info(f"Starting input point detection for {target}")

            # Initialize state
            self._reset_state()

            # Use crawler results if provided, otherwise run crawler
            if crawler_results and crawler_results.get("status") == "completed":
                self.logger.info("Using provided crawler results")
                pages = crawler_results.get("results", {}).get("pages", [])
                forms = crawler_results.get("results", {}).get("forms", [])
                js_files = crawler_results.get("results", {}).get("js_files", [])
            elif self.include_crawler:
                self.logger.info("Running web crawler for input detection")
                crawler = WebCrawler(self.config, self.logger, self.http_client)
                crawler_results = await crawler.scan(target, show_progress)

                if crawler_results.get("status") != "completed":
                    raise YunseeScanException("Crawler failed to complete")

                pages = crawler_results.get("results", {}).get("pages", [])
                forms = crawler_results.get("results", {}).get("forms", [])
                js_files = crawler_results.get("results", {}).get("js_files", [])
            else:
                # Analyze single page only
                pages = [await self._analyze_single_page(target)]
                forms = []
                js_files = []

            # Analyze discovered pages for input points
            await self._analyze_pages_for_inputs(pages, show_progress)

            # Analyze forms in detail
            await self._analyze_forms_detailed(forms, show_progress)

            # Discover AJAX endpoints
            if self.discover_ajax:
                await self._discover_ajax_endpoints(pages, js_files, show_progress)

            # Analyze JavaScript for dynamic inputs
            if self.analyze_js and js_files:
                await self._analyze_js_for_inputs(js_files, show_progress)

            # Test parameter variations
            if self.test_parameters:
                await self._test_parameter_variations(target, show_progress)

            duration = time.time() - start_time

            # Generate comprehensive results
            results = self._generate_results(target, duration)

            self.logger.info(f"Input detection completed in {duration:.2f}s")
            return results

        except Exception as e:
            self.logger.error(f"Input detection failed: {e}")
            return {
                "target": target,
                "scan_duration": time.time() - start_time,
                "status": "failed",
                "error": str(e),
                "results": {}
            }

    def _reset_state(self):
        """Reset detector state for new scan."""
        self.discovered_inputs.clear()
        self.discovered_forms.clear()
        self.discovered_parameters.clear()
        self.discovered_ajax_endpoints.clear()
        self.discovered_hidden_fields.clear()

        # Reset statistics
        for key in self.stats:
            self.stats[key] = 0

    async def _analyze_single_page(self, url: str) -> Dict[str, Any]:
        """
        Analyze a single page for input points.

        Args:
            url: Page URL to analyze

        Returns:
            Page analysis data
        """
        try:
            response = await self.http_client.async_get(url)

            if response.get("status_code") != 200:
                return {"url": url, "status": "failed", "inputs": [], "forms": []}

            content = response.get("content", "")
            soup = BeautifulSoup(content, 'html.parser')

            return {
                "url": url,
                "status": "success",
                "content": content,
                "soup": soup,
                "inputs": self._extract_page_inputs(soup, url),
                "forms": self._extract_page_forms(soup, url),
                "parameters": self._extract_url_parameters(url)
            }

        except Exception as e:
            self.logger.debug(f"Failed to analyze page {url}: {e}")
            return {"url": url, "status": "failed", "inputs": [], "forms": []}

    async def _analyze_pages_for_inputs(self, pages: List[Dict[str, Any]], show_progress: bool):
        """
        Analyze multiple pages for input points.

        Args:
            pages: List of page data
            show_progress: Whether to show progress
        """
        if not pages:
            return

        self.logger.info(f"Analyzing {len(pages)} pages for input points")

        if show_progress:
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                BarColumn(),
                TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
                TimeElapsedColumn(),
                console=None
            ) as progress:
                task = progress.add_task("Analyzing pages...", total=len(pages))

                for page in pages:
                    await self._analyze_page_inputs(page)
                    progress.update(task, advance=1)
        else:
            for page in pages:
                await self._analyze_page_inputs(page)

        self.stats["pages_analyzed"] = len(pages)

    async def _analyze_page_inputs(self, page: Dict[str, Any]):
        """
        Analyze a single page for all types of inputs.

        Args:
            page: Page data dictionary
        """
        url = page.get("url", "")

        # Extract form inputs
        if "forms" in page:
            for form in page["forms"]:
                self.discovered_forms.append(form)
                for input_data in form.get("inputs", []):
                    input_data["source"] = "form"
                    input_data["page_url"] = url
                    input_data["form_id"] = form.get("form_id")
                    # Add form action and method for vulnerability testing
                    input_data["form_action"] = form.get("action", url)
                    input_data["form_method"] = form.get("method", "GET")

                    # Recalculate testability with complete information
                    input_data['testable'] = self._is_input_testable(input_data)

                    self.discovered_inputs.append(input_data)
                    self.stats["form_inputs"] += 1

        # Extract standalone inputs
        if "inputs" in page:
            for input_data in page["inputs"]:
                if not input_data.get("in_form", False):
                    input_data["source"] = "standalone"
                    input_data["page_url"] = url
                    self.discovered_inputs.append(input_data)

        # Extract URL parameters
        if "parameters" in page:
            for param in page["parameters"]:
                param["source"] = "url"
                param["page_url"] = url
                self.discovered_parameters.append(param)
                self.stats["url_parameters"] += 1

        # Extract hidden fields
        hidden_fields = self._extract_hidden_fields(page)
        self.discovered_hidden_fields.extend(hidden_fields)
        self.stats["hidden_fields"] += len(hidden_fields)

        self.stats["total_inputs"] = len(self.discovered_inputs)

    def _extract_page_inputs(self, soup: BeautifulSoup, url: str) -> List[Dict[str, Any]]:
        """
        Extract all input elements from a page.

        Args:
            soup: BeautifulSoup object
            url: Page URL

        Returns:
            List of input data
        """
        inputs = []

        for input_elem in soup.find_all(['input', 'textarea', 'select']):
            input_data = self._extract_input_element_data(input_elem, url)
            inputs.append(input_data)

        return inputs

    def _extract_page_forms(self, soup: BeautifulSoup, url: str) -> List[Dict[str, Any]]:
        """
        Extract all forms from a page.

        Args:
            soup: BeautifulSoup object
            url: Page URL

        Returns:
            List of form data
        """
        forms = []

        for i, form in enumerate(soup.find_all('form')):
            form_data = {
                "form_id": i + 1,
                "action": urljoin(url, form.get('action', '')),
                "method": form.get('method', 'GET').upper(),
                "enctype": form.get('enctype', 'application/x-www-form-urlencoded'),
                "name": form.get('name', ''),
                "id": form.get('id', ''),
                "inputs": [],
                "page_url": url
            }

            # Extract form inputs
            for input_elem in form.find_all(['input', 'textarea', 'select']):
                input_data = self._extract_input_element_data(input_elem, url)
                input_data["form_id"] = form_data["form_id"]
                form_data["inputs"].append(input_data)

            forms.append(form_data)

        return forms

    def _extract_input_element_data(self, input_elem, url: str) -> Dict[str, Any]:
        """
        Extract detailed data from an input element.

        Args:
            input_elem: BeautifulSoup input element
            url: Page URL

        Returns:
            Input element data dictionary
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
            "minlength": input_elem.get('minlength', ''),
            "pattern": input_elem.get('pattern', ''),
            "autocomplete": input_elem.get('autocomplete', ''),
            "class": input_elem.get('class', []),
            "data_attributes": {},
            "validation_attributes": {},
            "security_attributes": {},
            "page_url": url,
            "in_form": input_elem.find_parent('form') is not None,
            "html": str(input_elem)[:300]  # Limit size
        }

        # Extract data-* attributes
        for attr, value in input_elem.attrs.items():
            if attr.startswith('data-'):
                input_data["data_attributes"][attr] = value

        # Extract validation attributes
        validation_attrs = ['min', 'max', 'step', 'pattern', 'required', 'minlength', 'maxlength']
        for attr in validation_attrs:
            if input_elem.has_attr(attr):
                input_data["validation_attributes"][attr] = input_elem.get(attr)

        # Extract security-related attributes
        security_attrs = ['autocomplete', 'autocorrect', 'autocapitalize', 'spellcheck']
        for attr in security_attrs:
            if input_elem.has_attr(attr):
                input_data["security_attributes"][attr] = input_elem.get(attr)

        # Extract options for select elements
        if tag_name == 'select':
            options = []
            for option in input_elem.find_all('option'):
                options.append({
                    "value": option.get('value', ''),
                    "text": option.get_text().strip(),
                    "selected": option.has_attr('selected'),
                    "disabled": option.has_attr('disabled')
                })
            input_data['options'] = options

        # Classify input for testing
        input_data['testing_classification'] = self._classify_input_for_testing(input_data)
        input_data['vulnerability_potential'] = self._assess_vulnerability_potential(input_data)
        input_data['testable'] = self._is_input_testable(input_data)

        if input_data['testable']:
            self.stats['testable_inputs'] += 1

        # Debug logging for testability
        self.logger.debug(f"Input '{input_data.get('name', 'unnamed')}' testable: {input_data['testable']} "
                         f"(type: {input_data.get('type', 'none')}, source: {input_data.get('source', 'none')})")

        return input_data

    def _extract_url_parameters(self, url: str) -> List[Dict[str, Any]]:
        """
        Extract parameters from URL query string.

        Args:
            url: URL to analyze

        Returns:
            List of parameter data
        """
        parameters = []

        try:
            parsed_url = urlparse(url)
            if parsed_url.query:
                params = parse_qs(parsed_url.query, keep_blank_values=True)

                for param_name, param_values in params.items():
                    for i, value in enumerate(param_values):
                        param_data = {
                            "name": param_name,
                            "value": unquote(value),
                            "position": i,
                            "source": "url_query",
                            "url": url,
                            "testable": True,
                            "testing_classification": self._classify_parameter_for_testing(param_name, value),
                            "vulnerability_potential": self._assess_parameter_vulnerability(param_name, value)
                        }
                        parameters.append(param_data)

        except Exception as e:
            self.logger.debug(f"Failed to extract URL parameters from {url}: {e}")

        return parameters

    def _extract_hidden_fields(self, page: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Extract hidden input fields from a page.

        Args:
            page: Page data dictionary

        Returns:
            List of hidden field data
        """
        hidden_fields = []

        # Extract from forms
        for form in page.get("forms", []):
            for input_data in form.get("inputs", []):
                if input_data.get("type") == "hidden":
                    hidden_field = {
                        **input_data,
                        "source": "form_hidden",
                        "form_id": form.get("form_id"),
                        "form_action": form.get("action"),
                        "potential_csrf": self._is_potential_csrf_token(input_data),
                        "potential_session": self._is_potential_session_token(input_data),
                        "potential_tracking": self._is_potential_tracking_field(input_data)
                    }
                    hidden_fields.append(hidden_field)

        return hidden_fields

    def _classify_input_for_testing(self, input_data: Dict[str, Any]) -> str:
        """
        Classify input for vulnerability testing.

        Args:
            input_data: Input data dictionary

        Returns:
            Classification string
        """
        input_type = input_data.get('type', '').lower()
        name = input_data.get('name', '').lower()
        placeholder = input_data.get('placeholder', '').lower()

        # Authentication fields
        if input_type == 'password' or 'password' in name or 'passwd' in name:
            return 'authentication'

        if 'username' in name or 'user' in name or 'login' in name or 'email' in name:
            return 'authentication'

        # Search fields
        if input_type == 'search' or 'search' in name or 'query' in name or 'q' == name:
            return 'search'

        # File upload
        if input_type == 'file':
            return 'file_upload'

        # Numeric fields
        if input_type in ['number', 'range'] or 'id' in name or 'count' in name or 'amount' in name:
            return 'numeric'

        # URL fields
        if input_type == 'url' or 'url' in name or 'link' in name or 'redirect' in name:
            return 'url'

        # Email fields
        if input_type == 'email' or 'email' in name or 'mail' in name:
            return 'email'

        # Date/time fields
        if input_type in ['date', 'datetime-local', 'time', 'month', 'week']:
            return 'datetime'

        # Hidden fields
        if input_type == 'hidden':
            return 'hidden'

        # Text areas
        if input_data.get('tag') == 'textarea':
            return 'text_area'

        # Select dropdowns
        if input_data.get('tag') == 'select':
            return 'select'

        # Default text input
        return 'text'

    def _assess_vulnerability_potential(self, input_data: Dict[str, Any]) -> str:
        """
        Assess the vulnerability potential of an input.

        Args:
            input_data: Input data dictionary

        Returns:
            Vulnerability potential level (high/medium/low)
        """
        classification = input_data.get('testing_classification', '')
        input_type = input_data.get('type', '').lower()

        # High potential
        high_risk_types = ['search', 'text_area', 'url', 'hidden']
        if classification in high_risk_types:
            return 'high'

        # File uploads are high risk
        if input_type == 'file':
            return 'high'

        # Authentication fields are medium-high risk
        if classification == 'authentication':
            return 'medium-high'

        # Text inputs are medium risk
        if classification in ['text', 'email']:
            return 'medium'

        # Numeric and select fields are lower risk
        if classification in ['numeric', 'select', 'datetime']:
            return 'low'

        return 'low'

    def _is_input_testable(self, input_data: Dict[str, Any]) -> bool:
        """
        Determine if an input is testable for vulnerabilities.

        Args:
            input_data: Input data dictionary

        Returns:
            True if input is testable
        """
        # Skip disabled and readonly inputs
        if input_data.get('disabled') or input_data.get('readonly'):
            return False

        # Skip inputs without names (but allow some exceptions)
        input_name = input_data.get('name', '')
        if not input_name:
            # Allow inputs with IDs that can be used as names
            if not input_data.get('id'):
                return False
            else:
                # Use ID as name for testing
                input_data['name'] = input_data['id']

        # Skip certain input types
        skip_types = ['submit', 'button', 'reset', 'image']
        if input_data.get('type') in skip_types:
            return False

        # Always allow text, password, email, search, url, tel inputs
        testable_types = ['text', 'password', 'email', 'search', 'url', 'tel', 'number', 'hidden']
        if input_data.get('type') in testable_types:
            return True

        # Allow textarea and select elements
        if input_data.get('tag_name') in ['textarea', 'select']:
            return True

        # Allow inputs without explicit type (default to text)
        if not input_data.get('type'):
            return True

        return True

    def _classify_parameter_for_testing(self, name: str, value: str) -> str:
        """
        Classify URL parameter for testing.

        Args:
            name: Parameter name
            value: Parameter value

        Returns:
            Classification string
        """
        name_lower = name.lower()

        # ID parameters
        if 'id' in name_lower or name_lower in ['id', 'uid', 'user_id']:
            return 'id'

        # Search parameters
        if 'search' in name_lower or 'query' in name_lower or name_lower in ['q', 'search']:
            return 'search'

        # File/path parameters
        if 'file' in name_lower or 'path' in name_lower or 'dir' in name_lower:
            return 'file_path'

        # URL parameters
        if 'url' in name_lower or 'redirect' in name_lower or 'return' in name_lower:
            return 'url'

        # Page parameters
        if 'page' in name_lower or 'view' in name_lower or 'action' in name_lower:
            return 'page_control'

        return 'generic'

    def _assess_parameter_vulnerability(self, name: str, value: str) -> str:
        """
        Assess vulnerability potential of a URL parameter.

        Args:
            name: Parameter name
            value: Parameter value

        Returns:
            Vulnerability potential level
        """
        classification = self._classify_parameter_for_testing(name, value)

        # High risk parameters
        if classification in ['file_path', 'url', 'page_control']:
            return 'high'

        # Medium risk parameters
        if classification in ['search', 'id']:
            return 'medium'

        return 'low'

    def _is_potential_csrf_token(self, input_data: Dict[str, Any]) -> bool:
        """Check if hidden field might be a CSRF token."""
        name = input_data.get('name', '').lower()
        value = input_data.get('value', '')

        csrf_indicators = ['csrf', 'token', '_token', 'authenticity_token', 'csrfmiddlewaretoken']

        # Check name
        if any(indicator in name for indicator in csrf_indicators):
            return True

        # Check value pattern (long random strings)
        if len(value) > 20 and re.match(r'^[a-zA-Z0-9+/=_-]+$', value):
            return True

        return False

    def _is_potential_session_token(self, input_data: Dict[str, Any]) -> bool:
        """Check if hidden field might be a session token."""
        name = input_data.get('name', '').lower()
        value = input_data.get('value', '')

        session_indicators = ['session', 'sess', 'sid', 'sessionid', 'jsessionid']

        # Check name
        if any(indicator in name for indicator in session_indicators):
            return True

        # Check value pattern
        if len(value) > 15 and re.match(r'^[a-zA-Z0-9]+$', value):
            return True

        return False

    def _is_potential_tracking_field(self, input_data: Dict[str, Any]) -> bool:
        """Check if hidden field might be for tracking."""
        name = input_data.get('name', '').lower()

        tracking_indicators = ['track', 'analytics', 'ga', 'utm', 'ref', 'source']

        return any(indicator in name for indicator in tracking_indicators)

    async def _discover_ajax_endpoints(self, pages: List[Dict[str, Any]],
                                     js_files: List[str], show_progress: bool):
        """
        Discover AJAX endpoints from pages and JavaScript files.

        Args:
            pages: List of page data
            js_files: List of JavaScript file URLs
            show_progress: Whether to show progress
        """
        self.logger.info("Discovering AJAX endpoints")

        ajax_endpoints = set()

        # Analyze pages for AJAX patterns
        for page in pages:
            content = page.get("content", "")
            if content:
                endpoints = self._extract_ajax_from_content(content, page.get("url", ""))
                ajax_endpoints.update(endpoints)

        # Analyze JavaScript files
        if js_files:
            if show_progress:
                with Progress(
                    SpinnerColumn(),
                    TextColumn("[progress.description]{task.description}"),
                    BarColumn(),
                    TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
                    TimeElapsedColumn(),
                    console=None
                ) as progress:
                    task = progress.add_task("Analyzing JS for AJAX...", total=len(js_files))

                    for js_url in js_files:
                        endpoints = await self._extract_ajax_from_js(js_url)
                        ajax_endpoints.update(endpoints)
                        progress.update(task, advance=1)
            else:
                for js_url in js_files:
                    endpoints = await self._extract_ajax_from_js(js_url)
                    ajax_endpoints.update(endpoints)

        # Convert to detailed endpoint data
        for endpoint in ajax_endpoints:
            endpoint_data = {
                "url": endpoint,
                "method": "unknown",
                "source": "ajax_discovery",
                "testable": True,
                "vulnerability_potential": "medium"
            }
            self.discovered_ajax_endpoints.append(endpoint_data)

        self.stats["ajax_endpoints"] = len(self.discovered_ajax_endpoints)

    def _extract_ajax_from_content(self, content: str, base_url: str) -> Set[str]:
        """
        Extract AJAX endpoints from HTML/JavaScript content.

        Args:
            content: Content to analyze
            base_url: Base URL for resolving relative URLs

        Returns:
            Set of discovered endpoints
        """
        endpoints = set()

        # AJAX patterns
        ajax_patterns = [
            r'\.ajax\s*\(\s*["\']([^"\']+)["\']',
            r'fetch\s*\(\s*["\']([^"\']+)["\']',
            r'XMLHttpRequest.*?open\s*\(\s*["\'][^"\']*["\']\s*,\s*["\']([^"\']+)["\']',
            r'axios\.[get|post|put|delete|patch]+\s*\(\s*["\']([^"\']+)["\']',
            r'jQuery\.[get|post]+\s*\(\s*["\']([^"\']+)["\']',
            r'\$\.[get|post|ajax]+\s*\(\s*["\']([^"\']+)["\']'
        ]

        for pattern in ajax_patterns:
            matches = re.finditer(pattern, content, re.IGNORECASE)
            for match in matches:
                endpoint = match.group(1)
                if endpoint:
                    # Resolve relative URLs
                    absolute_url = urljoin(base_url, endpoint)
                    endpoints.add(absolute_url)

        return endpoints

    async def _extract_ajax_from_js(self, js_url: str) -> Set[str]:
        """
        Extract AJAX endpoints from a JavaScript file.

        Args:
            js_url: JavaScript file URL

        Returns:
            Set of discovered endpoints
        """
        try:
            response = await self.http_client.async_get(js_url)

            if response.status != 200:
                return set()

            content = await response.text()
            if not content:
                return set()

            return self._extract_ajax_from_content(content, js_url)

        except Exception as e:
            self.logger.debug(f"Failed to analyze JS file {js_url}: {e}")
            return set()

    async def _analyze_js_for_inputs(self, js_files: List[str], show_progress: bool):
        """
        Analyze JavaScript files for dynamic input creation.

        Args:
            js_files: List of JavaScript file URLs
            show_progress: Whether to show progress
        """
        if not js_files:
            return

        self.logger.info(f"Analyzing {len(js_files)} JavaScript files for dynamic inputs")

        if show_progress:
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                BarColumn(),
                TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
                TimeElapsedColumn(),
                console=None
            ) as progress:
                task = progress.add_task("Analyzing JS for inputs...", total=len(js_files))

                for js_url in js_files:
                    await self._analyze_single_js_for_inputs(js_url)
                    progress.update(task, advance=1)
        else:
            for js_url in js_files:
                await self._analyze_single_js_for_inputs(js_url)

    async def _analyze_single_js_for_inputs(self, js_url: str):
        """
        Analyze a single JavaScript file for dynamic inputs.

        Args:
            js_url: JavaScript file URL
        """
        try:
            response = await self.http_client.async_get(js_url)

            if response.status != 200:
                return

            content = await response.text()
            if not content:
                return

            # Look for dynamic input creation patterns
            dynamic_inputs = self._extract_dynamic_inputs(content, js_url)

            for input_data in dynamic_inputs:
                input_data["source"] = "javascript_dynamic"
                input_data["js_file"] = js_url
                self.discovered_inputs.append(input_data)

        except Exception as e:
            self.logger.debug(f"Failed to analyze JS file {js_url}: {e}")

    def _extract_dynamic_inputs(self, content: str, js_url: str) -> List[Dict[str, Any]]:
        """
        Extract dynamic input creation patterns from JavaScript.

        Args:
            content: JavaScript content
            js_url: JavaScript file URL

        Returns:
            List of dynamic input data
        """
        inputs = []

        # Patterns for dynamic input creation
        input_patterns = [
            r'createElement\s*\(\s*["\']input["\']',
            r'\.type\s*=\s*["\']([^"\']+)["\']',
            r'\.name\s*=\s*["\']([^"\']+)["\']',
            r'\.value\s*=\s*["\']([^"\']+)["\']',
            r'\.setAttribute\s*\(\s*["\']name["\']\s*,\s*["\']([^"\']+)["\']'
        ]

        # This is a simplified implementation
        # In practice, you'd want more sophisticated JavaScript parsing
        for pattern in input_patterns:
            matches = re.finditer(pattern, content, re.IGNORECASE)
            for match in matches:
                # Create a basic dynamic input record
                input_data = {
                    "type": "dynamic",
                    "name": match.group(1) if match.groups() else "unknown",
                    "source": "javascript_dynamic",
                    "js_file": js_url,
                    "testable": True,
                    "vulnerability_potential": "medium",
                    "testing_classification": "dynamic"
                }
                inputs.append(input_data)

        return inputs

    async def _test_parameter_variations(self, target: str, show_progress: bool):
        """
        Test parameter variations to discover additional input points.

        Args:
            target: Target URL
            show_progress: Whether to show progress
        """
        self.logger.info("Testing parameter variations")

        # Common parameter names to test
        common_params = [
            'id', 'page', 'action', 'view', 'file', 'path', 'dir', 'search', 'q',
            'query', 'user', 'username', 'email', 'name', 'category', 'type',
            'sort', 'order', 'limit', 'offset', 'debug', 'test', 'admin'
        ]

        discovered_params = []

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
                task = progress.add_task("Testing parameters...", total=len(common_params))

                for param in common_params:
                    result = await self._test_single_parameter(target, param)
                    if result:
                        discovered_params.append(result)
                    progress.update(task, advance=1)
        else:
            for param in common_params:
                result = await self._test_single_parameter(target, param)
                if result:
                    discovered_params.append(result)

        # Add discovered parameters to results
        for param_data in discovered_params:
            param_data["source"] = "parameter_testing"
            self.discovered_parameters.append(param_data)

    async def _test_single_parameter(self, target: str, param_name: str) -> Optional[Dict[str, Any]]:
        """
        Test a single parameter to see if it's accepted.

        Args:
            target: Target URL
            param_name: Parameter name to test

        Returns:
            Parameter data if accepted, None otherwise
        """
        try:
            # Test with a simple value
            test_url = f"{target}?{param_name}=test"
            response = await self.http_client.async_get(test_url)

            if response.status == 200:
                # Check if parameter seems to be processed
                content = await response.text()

                # Simple heuristic: if content changes significantly, parameter might be processed
                # This is a basic implementation - more sophisticated detection could be added
                if len(content) > 100:  # Basic check
                    return {
                        "name": param_name,
                        "value": "test",
                        "url": test_url,
                        "testable": True,
                        "testing_classification": self._classify_parameter_for_testing(param_name, "test"),
                        "vulnerability_potential": self._assess_parameter_vulnerability(param_name, "test")
                    }

        except Exception as e:
            self.logger.debug(f"Failed to test parameter {param_name}: {e}")

        return None

    async def _analyze_forms_detailed(self, forms: List[Dict[str, Any]], show_progress: bool):
        """
        Perform detailed analysis of discovered forms.

        Args:
            forms: List of form data
            show_progress: Whether to show progress
        """
        if not forms:
            return

        self.logger.info(f"Performing detailed analysis of {len(forms)} forms")

        if show_progress:
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                BarColumn(),
                TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
                TimeElapsedColumn(),
                console=None
            ) as progress:
                task = progress.add_task("Analyzing forms...", total=len(forms))

                for form in forms:
                    await self._analyze_single_form_detailed(form)
                    progress.update(task, advance=1)
        else:
            for form in forms:
                await self._analyze_single_form_detailed(form)

    async def _analyze_single_form_detailed(self, form: Dict[str, Any]):
        """
        Perform detailed analysis of a single form.

        Args:
            form: Form data dictionary
        """
        # Add detailed form analysis
        form["analysis"] = {
            "input_count": len(form.get("inputs", [])),
            "has_file_upload": any(inp.get("type") == "file" for inp in form.get("inputs", [])),
            "has_password_field": any(inp.get("type") == "password" for inp in form.get("inputs", [])),
            "has_hidden_fields": any(inp.get("type") == "hidden" for inp in form.get("inputs", [])),
            "csrf_protection": any(self._is_potential_csrf_token(inp) for inp in form.get("inputs", [])),
            "validation_present": any(inp.get("validation_attributes") for inp in form.get("inputs", [])),
            "security_score": self._calculate_form_security_score(form)
        }

        # Test form accessibility
        if form.get("action"):
            try:
                response = await self.http_client.async_get(form["action"])
                form["analysis"]["action_accessible"] = response.status == 200
            except:
                form["analysis"]["action_accessible"] = False

    def _calculate_form_security_score(self, form: Dict[str, Any]) -> int:
        """
        Calculate a security score for a form (0-100).

        Args:
            form: Form data dictionary

        Returns:
            Security score
        """
        score = 100
        inputs = form.get("inputs", [])

        # Check for CSRF protection
        has_csrf = any(self._is_potential_csrf_token(inp) for inp in inputs)
        if not has_csrf and any(inp.get("type") == "password" for inp in inputs):
            score -= 30  # Major deduction for password forms without CSRF

        # Check for HTTPS
        action = form.get("action", "")
        if action.startswith("http://"):
            score -= 25  # Deduction for HTTP forms

        # Check for validation
        has_validation = any(inp.get("validation_attributes") for inp in inputs)
        if not has_validation:
            score -= 15  # Deduction for no client-side validation

        # Check for autocomplete on sensitive fields
        for inp in inputs:
            if inp.get("type") == "password" and inp.get("autocomplete") != "off":
                score -= 10

        return max(0, score)

    def _generate_results(self, target: str, duration: float) -> Dict[str, Any]:
        """
        Generate comprehensive input detection results.

        Args:
            target: Target URL
            duration: Scan duration

        Returns:
            Complete results dictionary
        """
        # Calculate statistics
        testable_inputs = [inp for inp in self.discovered_inputs if inp.get("testable")]
        high_risk_inputs = [inp for inp in self.discovered_inputs
                          if inp.get("vulnerability_potential") in ["high", "medium-high"]]

        # Classify inputs by type
        input_types = {}
        for inp in self.discovered_inputs:
            inp_type = inp.get("testing_classification", "unknown")
            input_types[inp_type] = input_types.get(inp_type, 0) + 1

        results = {
            "target": target,
            "scan_duration": duration,
            "status": "completed",
            "statistics": {
                **self.stats,
                "testable_inputs": len(testable_inputs),
                "high_risk_inputs": len(high_risk_inputs),
                "input_types": input_types
            },
            "results": {
                "inputs": self.discovered_inputs,
                "forms": self.discovered_forms,
                "parameters": self.discovered_parameters,
                "ajax_endpoints": self.discovered_ajax_endpoints,
                "hidden_fields": self.discovered_hidden_fields
            },
            "analysis": {
                "input_distribution": input_types,
                "risk_assessment": self._generate_risk_assessment(),
                "testing_recommendations": self._generate_testing_recommendations()
            },
            "summary": {
                "total_input_points": len(self.discovered_inputs) + len(self.discovered_parameters),
                "forms_analyzed": len(self.discovered_forms),
                "ajax_endpoints_found": len(self.discovered_ajax_endpoints),
                "high_priority_targets": len(high_risk_inputs),
                "testing_coverage": f"{(len(testable_inputs) / max(1, len(self.discovered_inputs))) * 100:.1f}%"
            }
        }

        return results

    def _generate_risk_assessment(self) -> Dict[str, Any]:
        """Generate risk assessment for discovered inputs."""
        risk_levels = {"high": 0, "medium-high": 0, "medium": 0, "low": 0}

        for inp in self.discovered_inputs:
            risk = inp.get("vulnerability_potential", "low")
            risk_levels[risk] = risk_levels.get(risk, 0) + 1

        return {
            "risk_distribution": risk_levels,
            "overall_risk": "high" if risk_levels["high"] > 0 else
                          "medium" if risk_levels["medium-high"] > 0 or risk_levels["medium"] > 0 else "low"
        }

    def _generate_testing_recommendations(self) -> List[str]:
        """Generate testing recommendations based on discovered inputs."""
        recommendations = []

        # Check for high-risk inputs
        high_risk = [inp for inp in self.discovered_inputs
                    if inp.get("vulnerability_potential") in ["high", "medium-high"]]
        if high_risk:
            recommendations.append(f"Prioritize testing {len(high_risk)} high-risk input points")

        # Check for file uploads
        file_uploads = [inp for inp in self.discovered_inputs if inp.get("type") == "file"]
        if file_uploads:
            recommendations.append(f"Test {len(file_uploads)} file upload points for malicious file uploads")

        # Check for search fields
        search_fields = [inp for inp in self.discovered_inputs
                        if inp.get("testing_classification") == "search"]
        if search_fields:
            recommendations.append(f"Test {len(search_fields)} search fields for injection vulnerabilities")

        # Check for AJAX endpoints
        if self.discovered_ajax_endpoints:
            recommendations.append(f"Test {len(self.discovered_ajax_endpoints)} AJAX endpoints for API vulnerabilities")

        return recommendations