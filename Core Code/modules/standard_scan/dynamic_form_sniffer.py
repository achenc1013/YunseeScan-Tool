"""
Dynamic Form Sniffer Module - Standard Scan Phase

Enhanced form detection and analysis module that performs deep inspection
of forms discovered during page scanning, including dynamic form testing
and targeted vulnerability scanning for each form.
"""

import asyncio
import time
import re
import json
from typing import Any, Dict, List, Set, Optional, Tuple
from urllib.parse import urljoin, urlparse, parse_qs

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


class DynamicFormSniffer:
    """
    Dynamic form sniffer for enhanced form detection and analysis.
    
    Features:
    - Deep form analysis and classification
    - Dynamic form behavior testing
    - Form-specific vulnerability scanning
    - CSRF token detection and analysis
    - File upload form testing
    - Multi-step form detection
    - Form validation bypass testing
    - Hidden field analysis
    """
    
    def __init__(self, config: Any, logger: Any, http_client: Any):
        self.config = config
        self.logger = logger
        self.http_client = http_client
        self.url_parser = URLParser()
        
        # Configuration
        self.test_form_submissions = self.config.get("form_sniffer.test_submissions", True)
        self.analyze_csrf = self.config.get("form_sniffer.analyze_csrf", True)
        self.test_file_uploads = self.config.get("form_sniffer.test_file_uploads", True)
        self.detect_multi_step = self.config.get("form_sniffer.detect_multi_step", True)
        
        # State tracking
        self.analyzed_forms: List[Dict[str, Any]] = []
        self.form_vulnerabilities: List[Dict[str, Any]] = []
        self.csrf_tokens: List[Dict[str, Any]] = []
        self.file_upload_forms: List[Dict[str, Any]] = []
        self.multi_step_forms: List[Dict[str, Any]] = []
        
        # Statistics
        self.stats = {
            "forms_analyzed": 0,
            "vulnerabilities_found": 0,
            "csrf_tokens_found": 0,
            "file_upload_forms": 0,
            "multi_step_forms": 0,
            "form_tests_performed": 0,
            "successful_submissions": 0
        }
    
    async def analyze_forms(self, forms: List[Dict[str, Any]], pages: List[Dict[str, Any]] = None,
                           show_progress: bool = True) -> Dict[str, Any]:
        """
        Perform deep analysis of discovered forms.
        
        Args:
            forms: List of forms to analyze
            pages: Optional list of pages for context
            show_progress: Whether to show progress
            
        Returns:
            Analysis results dictionary
        """
        start_time = time.time()
        
        try:
            self.logger.info(f"Starting dynamic form analysis for {len(forms)} forms")
            
            # Reset state
            self._reset_state()
            
            if not forms:
                return self._generate_results(time.time() - start_time)
            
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
                    task = progress.add_task("Analyzing forms...", total=len(forms))
                    
                    for form in forms:
                        await self._analyze_single_form(form, pages)
                        progress.update(task, advance=1)
            else:
                for form in forms:
                    await self._analyze_single_form(form, pages)
            
            # Perform additional analysis
            if self.analyze_csrf:
                await self._analyze_csrf_protection(show_progress)
            
            if self.detect_multi_step:
                await self._detect_multi_step_forms(show_progress)
            
            duration = time.time() - start_time
            
            self.logger.info(f"Form analysis completed in {duration:.2f}s")
            return self._generate_results(duration)
            
        except Exception as e:
            self.logger.error(f"Form analysis failed: {e}")
            return {
                "status": "failed",
                "error": str(e),
                "duration": time.time() - start_time
            }
    
    def _reset_state(self):
        """Reset analysis state."""
        self.analyzed_forms.clear()
        self.form_vulnerabilities.clear()
        self.csrf_tokens.clear()
        self.file_upload_forms.clear()
        self.multi_step_forms.clear()
        
        for key in self.stats:
            self.stats[key] = 0
    
    async def _analyze_single_form(self, form: Dict[str, Any], pages: List[Dict[str, Any]] = None):
        """
        Perform deep analysis of a single form.
        
        Args:
            form: Form data dictionary
            pages: Optional pages for context
        """
        try:
            form_analysis = {
                **form,
                "analysis": {
                    "form_type": self._classify_form_type(form),
                    "security_features": self._analyze_security_features(form),
                    "input_validation": self._analyze_input_validation(form),
                    "submission_behavior": {},
                    "vulnerabilities": [],
                    "risk_score": 0
                }
            }
            
            # Test form submission if enabled
            if self.test_form_submissions:
                submission_result = await self._test_form_submission(form)
                form_analysis["analysis"]["submission_behavior"] = submission_result
            
            # Test for specific vulnerabilities
            vulnerabilities = await self._test_form_vulnerabilities(form)
            form_analysis["analysis"]["vulnerabilities"] = vulnerabilities
            self.form_vulnerabilities.extend(vulnerabilities)
            
            # Calculate risk score
            form_analysis["analysis"]["risk_score"] = self._calculate_form_risk_score(form_analysis)
            
            # Check for file uploads
            if self._has_file_upload(form):
                self.file_upload_forms.append(form_analysis)
                self.stats["file_upload_forms"] += 1
                
                if self.test_file_uploads:
                    await self._test_file_upload_vulnerabilities(form)
            
            # Extract CSRF tokens
            csrf_tokens = self._extract_csrf_tokens(form)
            if csrf_tokens:
                self.csrf_tokens.extend(csrf_tokens)
                self.stats["csrf_tokens_found"] += len(csrf_tokens)
            
            self.analyzed_forms.append(form_analysis)
            self.stats["forms_analyzed"] += 1
            
        except Exception as e:
            self.logger.debug(f"Error analyzing form: {e}")
    
    def _classify_form_type(self, form: Dict[str, Any]) -> str:
        """
        Classify the type of form based on its inputs and structure.
        
        Args:
            form: Form data dictionary
            
        Returns:
            Form type classification
        """
        inputs = form.get("inputs", [])
        action = form.get("action", "").lower()
        
        # Check for login forms
        has_password = any(inp.get("type") == "password" for inp in inputs)
        has_username = any("user" in inp.get("name", "").lower() or 
                          "email" in inp.get("name", "").lower() or
                          "login" in inp.get("name", "").lower() for inp in inputs)
        
        if has_password and has_username:
            return "login"
        
        # Check for registration forms
        if has_password and len(inputs) > 3:
            return "registration"
        
        # Check for search forms
        has_search = any("search" in inp.get("name", "").lower() or
                        "query" in inp.get("name", "").lower() or
                        "q" == inp.get("name", "").lower() for inp in inputs)
        if has_search:
            return "search"
        
        # Check for contact forms
        has_email = any("email" in inp.get("name", "").lower() for inp in inputs)
        has_message = any("message" in inp.get("name", "").lower() or
                         "comment" in inp.get("name", "").lower() for inp in inputs)
        if has_email and has_message:
            return "contact"
        
        # Check for file upload forms
        has_file = any(inp.get("type") == "file" for inp in inputs)
        if has_file:
            return "file_upload"
        
        # Check for payment forms
        has_payment = any("card" in inp.get("name", "").lower() or
                         "payment" in inp.get("name", "").lower() or
                         "billing" in inp.get("name", "").lower() for inp in inputs)
        if has_payment:
            return "payment"
        
        # Check action URL for clues
        if any(keyword in action for keyword in ["login", "signin", "auth"]):
            return "login"
        elif any(keyword in action for keyword in ["register", "signup", "create"]):
            return "registration"
        elif any(keyword in action for keyword in ["search", "query"]):
            return "search"
        elif any(keyword in action for keyword in ["contact", "feedback"]):
            return "contact"
        elif any(keyword in action for keyword in ["upload", "file"]):
            return "file_upload"
        
        return "generic"
    
    def _analyze_security_features(self, form: Dict[str, Any]) -> Dict[str, Any]:
        """
        Analyze security features of the form.
        
        Args:
            form: Form data dictionary
            
        Returns:
            Security features analysis
        """
        inputs = form.get("inputs", [])
        action = form.get("action", "")
        
        features = {
            "csrf_protection": False,
            "https_action": action.startswith("https://"),
            "autocomplete_disabled": False,
            "input_validation": False,
            "hidden_fields": 0,
            "required_fields": 0,
            "password_fields": 0
        }
        
        for inp in inputs:
            # Check for CSRF tokens
            if inp.get("type") == "hidden":
                features["hidden_fields"] += 1
                name = inp.get("name", "").lower()
                if any(token in name for token in ["csrf", "token", "_token", "authenticity"]):
                    features["csrf_protection"] = True
            
            # Check for required fields
            if inp.get("required"):
                features["required_fields"] += 1
            
            # Check for password fields
            if inp.get("type") == "password":
                features["password_fields"] += 1
                # Check autocomplete on password fields
                if inp.get("autocomplete") == "off":
                    features["autocomplete_disabled"] = True
            
            # Check for input validation
            if inp.get("pattern") or inp.get("maxlength") or inp.get("minlength"):
                features["input_validation"] = True
        
        return features

    def _analyze_input_validation(self, form: Dict[str, Any]) -> Dict[str, Any]:
        """
        Analyze input validation mechanisms in the form.

        Args:
            form: Form data dictionary

        Returns:
            Input validation analysis
        """
        inputs = form.get("inputs", [])

        validation = {
            "client_side_validation": False,
            "pattern_validation": 0,
            "length_validation": 0,
            "type_validation": 0,
            "custom_validation": 0
        }

        for inp in inputs:
            # Pattern validation
            if inp.get("pattern"):
                validation["pattern_validation"] += 1
                validation["client_side_validation"] = True

            # Length validation
            if inp.get("maxlength") or inp.get("minlength"):
                validation["length_validation"] += 1
                validation["client_side_validation"] = True

            # Type validation
            input_type = inp.get("type", "text")
            if input_type in ["email", "url", "number", "tel", "date"]:
                validation["type_validation"] += 1
                validation["client_side_validation"] = True

            # Custom validation (data attributes)
            data_attrs = inp.get("data_attributes", {})
            if any("valid" in attr for attr in data_attrs.keys()):
                validation["custom_validation"] += 1
                validation["client_side_validation"] = True

        return validation

    async def _test_form_submission(self, form: Dict[str, Any]) -> Dict[str, Any]:
        """
        Test form submission behavior.

        Args:
            form: Form data dictionary

        Returns:
            Submission test results
        """
        result = {
            "submission_tested": False,
            "accepts_empty_submission": False,
            "accepts_invalid_data": False,
            "response_status": None,
            "response_size": 0,
            "redirect_detected": False,
            "error_messages": []
        }

        try:
            action = form.get("action", "")
            method = form.get("method", "GET").upper()

            if not action:
                return result

            # Prepare test data
            test_data = {}
            for inp in form.get("inputs", []):
                if inp.get("type") not in ["submit", "button", "reset", "hidden"]:
                    test_data[inp.get("name", "")] = "test"

            # Test empty submission
            empty_response = await self._submit_form(action, method, {})
            if empty_response:
                result["accepts_empty_submission"] = empty_response.get("status_code") == 200
                result["response_status"] = empty_response.get("status_code")
                result["response_size"] = len(empty_response.get("content", ""))

                # Check for redirects
                if empty_response.get("status_code") in [301, 302, 303, 307, 308]:
                    result["redirect_detected"] = True

                # Extract error messages
                result["error_messages"] = self._extract_error_messages(empty_response.get("content", ""))

            # Test with invalid data
            invalid_data = {name: "INVALID_TEST_DATA_XSS<script>alert(1)</script>"
                           for name in test_data.keys()}
            invalid_response = await self._submit_form(action, method, invalid_data)
            if invalid_response:
                result["accepts_invalid_data"] = invalid_response.get("status_code") == 200

            result["submission_tested"] = True
            self.stats["form_tests_performed"] += 1

            if result["accepts_empty_submission"] or result["accepts_invalid_data"]:
                self.stats["successful_submissions"] += 1

        except Exception as e:
            self.logger.debug(f"Error testing form submission: {e}")

        return result

    async def _submit_form(self, action: str, method: str, data: Dict[str, str]) -> Optional[Dict[str, Any]]:
        """
        Submit form with given data.

        Args:
            action: Form action URL
            method: HTTP method
            data: Form data

        Returns:
            Response data or None
        """
        try:
            if method == "POST":
                response = await self.http_client.async_post(action, data=data, timeout=10)
            else:
                response = await self.http_client.async_get(action, params=data, timeout=10)

            # Convert aiohttp response to our format
            content = await response.text()
            return {
                "status_code": response.status,
                "content": content,
                "headers": dict(response.headers),
                "url": str(response.url)
            }

        except Exception as e:
            self.logger.debug(f"Error submitting form: {e}")
            return None

    def _extract_error_messages(self, content: str) -> List[str]:
        """
        Extract error messages from response content.

        Args:
            content: Response content

        Returns:
            List of error messages
        """
        error_messages = []

        # Common error message patterns
        error_patterns = [
            r'<div[^>]*class="[^"]*error[^"]*"[^>]*>(.*?)</div>',
            r'<span[^>]*class="[^"]*error[^"]*"[^>]*>(.*?)</span>',
            r'<p[^>]*class="[^"]*error[^"]*"[^>]*>(.*?)</p>',
            r'alert\s*\(\s*["\']([^"\']*error[^"\']*)["\']',
            r'<div[^>]*id="[^"]*error[^"]*"[^>]*>(.*?)</div>'
        ]

        for pattern in error_patterns:
            matches = re.finditer(pattern, content, re.IGNORECASE | re.DOTALL)
            for match in matches:
                error_text = match.group(1).strip()
                if error_text and len(error_text) < 200:  # Reasonable error message length
                    error_messages.append(error_text)

        return error_messages[:5]  # Limit to 5 error messages

    async def _test_form_vulnerabilities(self, form: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Test form for specific vulnerabilities.

        Args:
            form: Form data dictionary

        Returns:
            List of vulnerabilities found
        """
        vulnerabilities = []

        # Test for CSRF vulnerability
        csrf_vuln = await self._test_csrf_vulnerability(form)
        if csrf_vuln:
            vulnerabilities.append(csrf_vuln)

        # Test for XSS in form processing
        xss_vuln = await self._test_form_xss(form)
        if xss_vuln:
            vulnerabilities.append(xss_vuln)

        # Test for SQL injection in form processing
        sql_vuln = await self._test_form_sql_injection(form)
        if sql_vuln:
            vulnerabilities.append(sql_vuln)

        # Test for file upload vulnerabilities
        if self._has_file_upload(form):
            file_vuln = await self._test_file_upload_vulnerabilities(form)
            if file_vuln:
                vulnerabilities.extend(file_vuln)

        return vulnerabilities

    async def _test_csrf_vulnerability(self, form: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Test for CSRF vulnerability."""
        # Check if form has CSRF protection
        has_csrf = any(inp.get("type") == "hidden" and
                      any(token in inp.get("name", "").lower()
                          for token in ["csrf", "token", "_token"])
                      for inp in form.get("inputs", []))

        # Check if form modifies state (POST method)
        is_state_changing = form.get("method", "GET").upper() == "POST"

        # Check if form is for sensitive operations
        form_type = self._classify_form_type(form)
        is_sensitive = form_type in ["login", "registration", "payment", "contact"]

        if is_state_changing and is_sensitive and not has_csrf:
            return {
                "type": "CSRF Vulnerability",
                "severity": "Medium",
                "description": f"Form lacks CSRF protection for {form_type} operation",
                "form_action": form.get("action", ""),
                "form_method": form.get("method", ""),
                "recommendation": "Implement CSRF tokens for state-changing operations"
            }

        return None

    async def _test_form_xss(self, form: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Test for XSS vulnerability in form processing."""
        # This is a simplified test - in practice, you'd use the full XSS testing from vuln_scanner
        xss_payload = "<script>alert('XSS')</script>"

        try:
            action = form.get("action", "")
            method = form.get("method", "GET").upper()

            if not action:
                return None

            # Prepare test data with XSS payload
            test_data = {}
            for inp in form.get("inputs", []):
                if inp.get("type") not in ["submit", "button", "reset", "hidden", "file"]:
                    test_data[inp.get("name", "")] = xss_payload

            if not test_data:
                return None

            response = await self._submit_form(action, method, test_data)
            if response and response.get("status_code") == 200:
                content = response.get("content", "")
                if xss_payload in content and "&lt;script&gt;" not in content.lower():
                    return {
                        "type": "Cross-Site Scripting (XSS)",
                        "severity": "High",
                        "description": "Form reflects unescaped user input",
                        "form_action": action,
                        "payload": xss_payload,
                        "recommendation": "Implement proper output encoding"
                    }

        except Exception as e:
            self.logger.debug(f"Error testing form XSS: {e}")

        return None

    async def _test_form_sql_injection(self, form: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Test for SQL injection vulnerability in form processing."""
        # This is a simplified test - in practice, you'd use the full SQL testing from vuln_scanner
        sql_payload = "' OR '1'='1"

        try:
            action = form.get("action", "")
            method = form.get("method", "GET").upper()

            if not action:
                return None

            # Prepare test data with SQL payload
            test_data = {}
            for inp in form.get("inputs", []):
                if inp.get("type") not in ["submit", "button", "reset", "hidden", "file"]:
                    test_data[inp.get("name", "")] = sql_payload

            if not test_data:
                return None

            response = await self._submit_form(action, method, test_data)
            if response and response.get("status_code") == 200:
                content = response.get("content", "").lower()
                sql_errors = ["sql syntax", "mysql_fetch", "ora-", "postgresql", "sqlite"]
                if any(error in content for error in sql_errors):
                    return {
                        "type": "SQL Injection",
                        "severity": "High",
                        "description": "Form vulnerable to SQL injection",
                        "form_action": action,
                        "payload": sql_payload,
                        "recommendation": "Use parameterized queries"
                    }

        except Exception as e:
            self.logger.debug(f"Error testing form SQL injection: {e}")

        return None

    def _has_file_upload(self, form: Dict[str, Any]) -> bool:
        """Check if form has file upload capability."""
        return any(inp.get("type") == "file" for inp in form.get("inputs", []))

    async def _test_file_upload_vulnerabilities(self, form: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Test file upload forms for vulnerabilities."""
        vulnerabilities = []

        # Check for unrestricted file upload
        file_inputs = [inp for inp in form.get("inputs", []) if inp.get("type") == "file"]

        for file_input in file_inputs:
            # Check if there are any restrictions
            accept_attr = file_input.get("accept", "")

            if not accept_attr:
                vulnerabilities.append({
                    "type": "Unrestricted File Upload",
                    "severity": "High",
                    "description": "File upload field has no type restrictions",
                    "input_name": file_input.get("name", ""),
                    "recommendation": "Implement file type validation and restrictions"
                })

        return vulnerabilities

    def _extract_csrf_tokens(self, form: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Extract CSRF tokens from form."""
        tokens = []

        for inp in form.get("inputs", []):
            if inp.get("type") == "hidden":
                name = inp.get("name", "").lower()
                value = inp.get("value", "")

                if any(token in name for token in ["csrf", "token", "_token", "authenticity"]):
                    tokens.append({
                        "name": inp.get("name", ""),
                        "value": value,
                        "length": len(value),
                        "entropy": self._calculate_entropy(value),
                        "form_action": form.get("action", "")
                    })

        return tokens

    def _calculate_entropy(self, value: str) -> float:
        """Calculate entropy of a string (simplified)."""
        if not value:
            return 0.0

        # Count character frequencies
        char_counts = {}
        for char in value:
            char_counts[char] = char_counts.get(char, 0) + 1

        # Calculate entropy
        entropy = 0.0
        length = len(value)
        for count in char_counts.values():
            probability = count / length
            if probability > 0:
                entropy -= probability * (probability.bit_length() - 1)

        return entropy

    def _calculate_form_risk_score(self, form_analysis: Dict[str, Any]) -> int:
        """Calculate risk score for a form (0-100)."""
        score = 0

        form_type = form_analysis["analysis"]["form_type"]
        security_features = form_analysis["analysis"]["security_features"]
        vulnerabilities = form_analysis["analysis"]["vulnerabilities"]

        # Base score based on form type
        type_scores = {
            "login": 30,
            "registration": 25,
            "payment": 40,
            "file_upload": 35,
            "contact": 15,
            "search": 10,
            "generic": 5
        }
        score += type_scores.get(form_type, 5)

        # Add points for vulnerabilities
        for vuln in vulnerabilities:
            severity = vuln.get("severity", "Low")
            if severity == "Critical":
                score += 25
            elif severity == "High":
                score += 20
            elif severity == "Medium":
                score += 10
            elif severity == "Low":
                score += 5

        # Subtract points for security features
        if security_features.get("csrf_protection"):
            score -= 10
        if security_features.get("https_action"):
            score -= 5
        if security_features.get("input_validation"):
            score -= 5
        if security_features.get("autocomplete_disabled"):
            score -= 3

        return max(0, min(100, score))

    async def _analyze_csrf_protection(self, show_progress: bool):
        """Analyze CSRF protection across all forms."""
        if not self.csrf_tokens:
            return

        self.logger.info(f"Analyzing {len(self.csrf_tokens)} CSRF tokens")

        # Analyze token patterns
        for token in self.csrf_tokens:
            # Check token strength
            if token["length"] < 16:
                token["strength"] = "Weak"
            elif token["entropy"] < 3.0:
                token["strength"] = "Medium"
            else:
                token["strength"] = "Strong"

    async def _detect_multi_step_forms(self, show_progress: bool):
        """Detect multi-step forms."""
        # This is a simplified implementation
        # In practice, you'd analyze form flows and dependencies

        for form in self.analyzed_forms:
            # Look for indicators of multi-step forms
            has_step_indicators = any("step" in inp.get("name", "").lower() or
                                    "page" in inp.get("name", "").lower()
                                    for inp in form.get("inputs", []))

            if has_step_indicators:
                self.multi_step_forms.append(form)
                self.stats["multi_step_forms"] += 1

    def _generate_results(self, duration: float) -> Dict[str, Any]:
        """Generate comprehensive form analysis results."""
        # Calculate summary statistics
        total_vulnerabilities = sum(len(form["analysis"]["vulnerabilities"])
                                  for form in self.analyzed_forms)

        high_risk_forms = [form for form in self.analyzed_forms
                          if form["analysis"]["risk_score"] > 50]

        # Categorize forms by type
        form_types = {}
        for form in self.analyzed_forms:
            form_type = form["analysis"]["form_type"]
            form_types[form_type] = form_types.get(form_type, 0) + 1

        results = {
            "status": "completed",
            "duration": duration,
            "statistics": self.stats,
            "results": {
                "analyzed_forms": self.analyzed_forms,
                "vulnerabilities": self.form_vulnerabilities,
                "csrf_tokens": self.csrf_tokens,
                "file_upload_forms": self.file_upload_forms,
                "multi_step_forms": self.multi_step_forms,
                "high_risk_forms": high_risk_forms
            },
            "analysis": {
                "form_type_distribution": form_types,
                "security_assessment": self._generate_security_assessment(),
                "recommendations": self._generate_form_recommendations()
            },
            "summary": {
                "total_forms_analyzed": len(self.analyzed_forms),
                "total_vulnerabilities": total_vulnerabilities,
                "high_risk_forms": len(high_risk_forms),
                "forms_with_csrf": len(self.csrf_tokens),
                "file_upload_forms": len(self.file_upload_forms),
                "average_risk_score": sum(form["analysis"]["risk_score"]
                                        for form in self.analyzed_forms) / max(1, len(self.analyzed_forms))
            }
        }

        return results

    def _generate_security_assessment(self) -> Dict[str, Any]:
        """Generate overall security assessment."""
        if not self.analyzed_forms:
            return {"overall_security": "Unknown", "issues": []}

        issues = []
        total_score = sum(form["analysis"]["risk_score"] for form in self.analyzed_forms)
        average_score = total_score / len(self.analyzed_forms)

        # Check for common issues
        forms_without_csrf = [form for form in self.analyzed_forms
                             if not form["analysis"]["security_features"]["csrf_protection"]
                             and form["analysis"]["form_type"] in ["login", "registration", "payment"]]

        if forms_without_csrf:
            issues.append(f"{len(forms_without_csrf)} sensitive forms lack CSRF protection")

        forms_over_http = [form for form in self.analyzed_forms
                          if not form["analysis"]["security_features"]["https_action"]]

        if forms_over_http:
            issues.append(f"{len(forms_over_http)} forms submit over HTTP")

        # Determine overall security level
        if average_score > 60:
            overall_security = "Poor"
        elif average_score > 30:
            overall_security = "Fair"
        elif average_score > 15:
            overall_security = "Good"
        else:
            overall_security = "Excellent"

        return {
            "overall_security": overall_security,
            "average_risk_score": average_score,
            "issues": issues
        }

    def _generate_form_recommendations(self) -> List[str]:
        """Generate security recommendations for forms."""
        recommendations = []

        if not self.analyzed_forms:
            return recommendations

        # Check for missing CSRF protection
        sensitive_forms_without_csrf = [form for form in self.analyzed_forms
                                       if not form["analysis"]["security_features"]["csrf_protection"]
                                       and form["analysis"]["form_type"] in ["login", "registration", "payment"]]

        if sensitive_forms_without_csrf:
            recommendations.append("Implement CSRF protection for sensitive forms")

        # Check for HTTP forms
        http_forms = [form for form in self.analyzed_forms
                     if not form["analysis"]["security_features"]["https_action"]]

        if http_forms:
            recommendations.append("Use HTTPS for all form submissions")

        # Check for file upload forms
        if self.file_upload_forms:
            recommendations.append("Implement proper file upload validation and restrictions")

        # Check for forms with vulnerabilities
        if self.form_vulnerabilities:
            recommendations.append("Address identified form vulnerabilities")

        # Check for input validation
        forms_without_validation = [form for form in self.analyzed_forms
                                   if not form["analysis"]["input_validation"]["client_side_validation"]]

        if forms_without_validation:
            recommendations.append("Implement client-side and server-side input validation")

        return recommendations
