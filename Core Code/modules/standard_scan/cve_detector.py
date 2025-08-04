"""
CVE Detector Module - Standard Scan Phase

CVE (Common Vulnerabilities and Exposures) detection module that identifies
known vulnerabilities in web frameworks and technologies based on fingerprinting
and version detection.
"""

import asyncio
import time
import re
import json
from typing import Any, Dict, List, Set, Optional, Tuple
from urllib.parse import urljoin, urlparse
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


class CVEDetector:
    """
    CVE detection module for identifying known vulnerabilities.
    
    Features:
    - Web framework fingerprinting
    - Version detection and analysis
    - CVE database matching
    - Vulnerability severity assessment
    - Exploit availability checking
    - Patch status verification
    - Technology stack analysis
    """
    
    def __init__(self, config: Any, logger: Any, http_client: Any):
        self.config = config
        self.logger = logger
        self.http_client = http_client
        self.url_parser = URLParser()
        
        # Configuration
        self.enable_version_detection = self.config.get("cve_detector.version_detection", True)
        self.check_exploit_db = self.config.get("cve_detector.check_exploits", True)
        self.severity_threshold = self.config.get("cve_detector.severity_threshold", "Medium")
        
        # Detection results
        self.detected_technologies: List[Dict[str, Any]] = []
        self.identified_cves: List[Dict[str, Any]] = []
        self.framework_versions: Dict[str, str] = {}
        self.technology_stack: List[str] = []
        
        # Statistics
        self.stats = {
            "technologies_detected": 0,
            "versions_identified": 0,
            "cves_found": 0,
            "critical_cves": 0,
            "high_cves": 0,
            "medium_cves": 0,
            "low_cves": 0,
            "exploitable_cves": 0
        }
        
        # Load CVE database and fingerprints
        self._load_technology_fingerprints()
        self._load_cve_database()
    
    def _load_technology_fingerprints(self):
        """Load technology detection fingerprints."""
        self.technology_fingerprints = {
            # Web Frameworks
            "WordPress": {
                "headers": ["x-powered-by"],
                "content_patterns": [
                    r'wp-content/',
                    r'wp-includes/',
                    r'/wp-json/',
                    r'wordpress'
                ],
                "meta_patterns": [
                    r'<meta name="generator" content="WordPress ([0-9.]+)"'
                ],
                "version_patterns": [
                    r'wp-includes/js/wp-embed\.min\.js\?ver=([0-9.]+)',
                    r'/wp-content/themes/[^/]+/style\.css\?ver=([0-9.]+)'
                ]
            },
            "Drupal": {
                "headers": ["x-drupal-cache", "x-generator"],
                "content_patterns": [
                    r'sites/default/files/',
                    r'misc/drupal\.js',
                    r'Drupal\.settings'
                ],
                "meta_patterns": [
                    r'<meta name="generator" content="Drupal ([0-9.]+)"'
                ],
                "version_patterns": [
                    r'misc/drupal\.js\?([0-9.]+)',
                    r'CHANGELOG\.txt.*Drupal ([0-9.]+)'
                ]
            },
            "Joomla": {
                "content_patterns": [
                    r'/media/system/js/',
                    r'Joomla!',
                    r'option=com_'
                ],
                "meta_patterns": [
                    r'<meta name="generator" content="Joomla! - Open Source Content Management"'
                ],
                "version_patterns": [
                    r'/media/system/js/core\.js\?([0-9.]+)',
                    r'Joomla! ([0-9.]+)'
                ]
            },
            "Laravel": {
                "headers": ["x-powered-by"],
                "content_patterns": [
                    r'laravel_session',
                    r'_token',
                    r'Laravel'
                ],
                "cookie_patterns": [
                    r'laravel_session'
                ]
            },
            "Django": {
                "headers": ["x-powered-by"],
                "content_patterns": [
                    r'csrfmiddlewaretoken',
                    r'Django',
                    r'__admin_media_prefix__'
                ],
                "cookie_patterns": [
                    r'csrftoken',
                    r'sessionid'
                ]
            },
            "React": {
                "content_patterns": [
                    r'react',
                    r'ReactDOM',
                    r'__REACT_DEVTOOLS_GLOBAL_HOOK__'
                ],
                "version_patterns": [
                    r'react@([0-9.]+)',
                    r'React v([0-9.]+)'
                ]
            },
            "Vue.js": {
                "content_patterns": [
                    r'Vue\.js',
                    r'vue@',
                    r'__VUE__'
                ],
                "version_patterns": [
                    r'vue@([0-9.]+)',
                    r'Vue\.js v([0-9.]+)'
                ]
            },
            "Angular": {
                "content_patterns": [
                    r'ng-version',
                    r'angular',
                    r'@angular'
                ],
                "version_patterns": [
                    r'ng-version="([0-9.]+)"',
                    r'@angular/core@([0-9.]+)'
                ]
            },
            "jQuery": {
                "content_patterns": [
                    r'jquery',
                    r'jQuery'
                ],
                "version_patterns": [
                    r'jQuery v([0-9.]+)',
                    r'jquery-([0-9.]+)\.min\.js'
                ]
            },
            "Apache": {
                "headers": ["server"],
                "header_patterns": [
                    r'Apache/([0-9.]+)'
                ]
            },
            "Nginx": {
                "headers": ["server"],
                "header_patterns": [
                    r'nginx/([0-9.]+)'
                ]
            },
            "IIS": {
                "headers": ["server"],
                "header_patterns": [
                    r'Microsoft-IIS/([0-9.]+)'
                ]
            }
        }
    
    def _load_cve_database(self):
        """Load CVE database with known vulnerabilities."""
        # This is a simplified CVE database
        # In production, you'd load from a comprehensive database like NVD
        self.cve_database = {
            "WordPress": {
                "4.7.0": [
                    {
                        "cve_id": "CVE-2017-1001000",
                        "description": "WordPress 4.7.0 and 4.7.1 allow remote attackers to inject arbitrary web script or HTML via REST API",
                        "severity": "High",
                        "cvss_score": 7.5,
                        "exploit_available": True,
                        "patch_version": "4.7.2"
                    }
                ],
                "5.0.0": [
                    {
                        "cve_id": "CVE-2019-8942",
                        "description": "WordPress before 5.1.1 does not properly filter comment content",
                        "severity": "Medium",
                        "cvss_score": 6.1,
                        "exploit_available": False,
                        "patch_version": "5.1.1"
                    }
                ]
            },
            "Drupal": {
                "7.0": [
                    {
                        "cve_id": "CVE-2018-7600",
                        "description": "Drupal before 7.58, 8.x before 8.3.9, 8.4.x before 8.4.6, and 8.5.x before 8.5.1 allows remote attackers to execute arbitrary code",
                        "severity": "Critical",
                        "cvss_score": 9.8,
                        "exploit_available": True,
                        "patch_version": "7.58"
                    }
                ]
            },
            "jQuery": {
                "1.6.0": [
                    {
                        "cve_id": "CVE-2020-11022",
                        "description": "jQuery before 3.5.0 allows Cross-site Scripting attacks via the load method",
                        "severity": "Medium",
                        "cvss_score": 6.1,
                        "exploit_available": True,
                        "patch_version": "3.5.0"
                    }
                ]
            },
            "Apache": {
                "2.4.0": [
                    {
                        "cve_id": "CVE-2021-44228",
                        "description": "Apache Log4j2 JNDI features do not protect against attacker controlled LDAP and other JNDI related endpoints",
                        "severity": "Critical",
                        "cvss_score": 10.0,
                        "exploit_available": True,
                        "patch_version": "2.4.52"
                    }
                ]
            }
        }
    
    async def detect_cves(self, target: str, pages: List[Dict[str, Any]] = None,
                         show_progress: bool = True) -> Dict[str, Any]:
        """
        Detect CVEs based on technology fingerprinting.
        
        Args:
            target: Target URL
            pages: Optional list of crawled pages
            show_progress: Whether to show progress
            
        Returns:
            CVE detection results
        """
        start_time = time.time()
        
        try:
            self.logger.info(f"Starting CVE detection for {target}")
            
            # Reset state
            self._reset_state()
            
            # Step 1: Technology fingerprinting
            await self._fingerprint_technologies(target, pages, show_progress)
            
            # Step 2: Version detection
            if self.enable_version_detection:
                await self._detect_versions(target, pages, show_progress)
            
            # Step 3: CVE matching
            await self._match_cves(show_progress)
            
            # Step 4: Exploit checking
            if self.check_exploit_db:
                await self._check_exploits(show_progress)
            
            duration = time.time() - start_time
            
            self.logger.info(f"CVE detection completed in {duration:.2f}s")
            self.logger.info(f"Found {self.stats['cves_found']} CVEs")
            
            return self._generate_results(target, duration)
            
        except Exception as e:
            self.logger.error(f"CVE detection failed: {e}")
            return {
                "status": "failed",
                "error": str(e),
                "duration": time.time() - start_time
            }
    
    def _reset_state(self):
        """Reset detection state."""
        self.detected_technologies.clear()
        self.identified_cves.clear()
        self.framework_versions.clear()
        self.technology_stack.clear()
        
        for key in self.stats:
            self.stats[key] = 0

    async def _fingerprint_technologies(self, target: str, pages: List[Dict[str, Any]] = None,
                                       show_progress: bool = True):
        """
        Fingerprint technologies used by the target.

        Args:
            target: Target URL
            pages: Optional list of pages
            show_progress: Whether to show progress
        """
        self.logger.info("Fingerprinting technologies")

        # If pages are provided, use them; otherwise fetch the main page
        if pages:
            target_pages = pages[:5]  # Limit to first 5 pages
        else:
            response = self.http_client.get(target)
            if response.status_code == 200:
                target_pages = [{
                    "url": target,
                    "content": response.text,
                    "headers": dict(response.headers)
                }]
            else:
                target_pages = []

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
                task = progress.add_task("Fingerprinting technologies...",
                                       total=len(self.technology_fingerprints))

                for tech_name, fingerprint in self.technology_fingerprints.items():
                    detected = await self._check_technology(tech_name, fingerprint, target_pages)
                    if detected:
                        self.detected_technologies.append(detected)
                        self.technology_stack.append(tech_name)
                        self.stats["technologies_detected"] += 1
                    progress.update(task, advance=1)
        else:
            for tech_name, fingerprint in self.technology_fingerprints.items():
                detected = await self._check_technology(tech_name, fingerprint, target_pages)
                if detected:
                    self.detected_technologies.append(detected)
                    self.technology_stack.append(tech_name)
                    self.stats["technologies_detected"] += 1

    async def _check_technology(self, tech_name: str, fingerprint: Dict[str, Any],
                               pages: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        """
        Check if a specific technology is present.

        Args:
            tech_name: Technology name
            fingerprint: Technology fingerprint
            pages: List of pages to check

        Returns:
            Technology detection result or None
        """
        detection_score = 0
        evidence = []

        for page in pages:
            content = page.get("content", "").lower()
            headers = page.get("headers", {})

            # Check header patterns
            if "headers" in fingerprint:
                for header in fingerprint["headers"]:
                    if header.lower() in headers:
                        detection_score += 2
                        evidence.append(f"Header: {header}")

            # Check header value patterns
            if "header_patterns" in fingerprint:
                for pattern in fingerprint["header_patterns"]:
                    for header_value in headers.values():
                        if re.search(pattern, str(header_value), re.IGNORECASE):
                            detection_score += 3
                            evidence.append(f"Header pattern: {pattern}")

            # Check content patterns
            if "content_patterns" in fingerprint:
                for pattern in fingerprint["content_patterns"]:
                    if re.search(pattern, content, re.IGNORECASE):
                        detection_score += 1
                        evidence.append(f"Content pattern: {pattern}")

            # Check meta patterns
            if "meta_patterns" in fingerprint:
                for pattern in fingerprint["meta_patterns"]:
                    if re.search(pattern, content, re.IGNORECASE):
                        detection_score += 2
                        evidence.append(f"Meta pattern: {pattern}")

            # Check cookie patterns
            if "cookie_patterns" in fingerprint:
                cookies = headers.get("set-cookie", "")
                for pattern in fingerprint["cookie_patterns"]:
                    if re.search(pattern, cookies, re.IGNORECASE):
                        detection_score += 2
                        evidence.append(f"Cookie pattern: {pattern}")

        # Technology is detected if score is above threshold
        if detection_score >= 2:
            return {
                "name": tech_name,
                "confidence": min(100, detection_score * 10),
                "evidence": evidence,
                "detection_score": detection_score
            }

        return None

    async def _detect_versions(self, target: str, pages: List[Dict[str, Any]] = None,
                              show_progress: bool = True):
        """
        Detect versions of identified technologies.

        Args:
            target: Target URL
            pages: Optional list of pages
            show_progress: Whether to show progress
        """
        if not self.detected_technologies:
            return

        self.logger.info(f"Detecting versions for {len(self.detected_technologies)} technologies")

        # Use pages if provided, otherwise fetch main page
        if not pages:
            response = self.http_client.get(target)
            if response.status_code == 200:
                pages = [{
                    "url": target,
                    "content": response.text,
                    "headers": dict(response.headers)
                }]
            else:
                pages = []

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
                task = progress.add_task("Detecting versions...",
                                       total=len(self.detected_technologies))

                for tech in self.detected_technologies:
                    version = await self._detect_technology_version(tech["name"], pages)
                    if version:
                        tech["version"] = version
                        self.framework_versions[tech["name"]] = version
                        self.stats["versions_identified"] += 1
                    progress.update(task, advance=1)
        else:
            for tech in self.detected_technologies:
                version = await self._detect_technology_version(tech["name"], pages)
                if version:
                    tech["version"] = version
                    self.framework_versions[tech["name"]] = version
                    self.stats["versions_identified"] += 1

    async def _detect_technology_version(self, tech_name: str,
                                        pages: List[Dict[str, Any]]) -> Optional[str]:
        """
        Detect version of a specific technology.

        Args:
            tech_name: Technology name
            pages: List of pages to check

        Returns:
            Version string or None
        """
        fingerprint = self.technology_fingerprints.get(tech_name, {})
        version_patterns = fingerprint.get("version_patterns", [])

        if not version_patterns:
            return None

        for page in pages:
            content = page.get("content", "")
            headers = page.get("headers", {})

            # Check version patterns in content
            for pattern in version_patterns:
                match = re.search(pattern, content, re.IGNORECASE)
                if match and match.groups():
                    version = match.group(1)
                    if self._is_valid_version(version):
                        return version

            # Check version patterns in headers
            for header_value in headers.values():
                for pattern in version_patterns:
                    match = re.search(pattern, str(header_value), re.IGNORECASE)
                    if match and match.groups():
                        version = match.group(1)
                        if self._is_valid_version(version):
                            return version

        return None

    def _is_valid_version(self, version: str) -> bool:
        """Check if version string is valid."""
        # Basic version validation
        version_pattern = r'^[0-9]+(\.[0-9]+)*([a-zA-Z0-9\-]*)?$'
        return bool(re.match(version_pattern, version)) and len(version) < 20

    async def _match_cves(self, show_progress: bool = True):
        """
        Match detected technologies and versions against CVE database.

        Args:
            show_progress: Whether to show progress
        """
        if not self.framework_versions:
            return

        self.logger.info(f"Matching CVEs for {len(self.framework_versions)} technologies")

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
                task = progress.add_task("Matching CVEs...",
                                       total=len(self.framework_versions))

                for tech_name, version in self.framework_versions.items():
                    cves = await self._find_cves_for_technology(tech_name, version)
                    self.identified_cves.extend(cves)
                    progress.update(task, advance=1)
        else:
            for tech_name, version in self.framework_versions.items():
                cves = await self._find_cves_for_technology(tech_name, version)
                self.identified_cves.extend(cves)

        # Update statistics
        self.stats["cves_found"] = len(self.identified_cves)
        for cve in self.identified_cves:
            severity = cve.get("severity", "").lower()
            if severity == "critical":
                self.stats["critical_cves"] += 1
            elif severity == "high":
                self.stats["high_cves"] += 1
            elif severity == "medium":
                self.stats["medium_cves"] += 1
            elif severity == "low":
                self.stats["low_cves"] += 1

    async def _find_cves_for_technology(self, tech_name: str, version: str) -> List[Dict[str, Any]]:
        """
        Find CVEs for a specific technology and version.

        Args:
            tech_name: Technology name
            version: Technology version

        Returns:
            List of matching CVEs
        """
        cves = []
        tech_cves = self.cve_database.get(tech_name, {})

        for cve_version, cve_list in tech_cves.items():
            # Check if current version is vulnerable
            if self._is_version_vulnerable(version, cve_version):
                for cve in cve_list:
                    cve_data = {
                        **cve,
                        "technology": tech_name,
                        "detected_version": version,
                        "vulnerable_version": cve_version,
                        "is_patched": self._is_version_patched(version, cve.get("patch_version", ""))
                    }
                    cves.append(cve_data)

        return cves

    def _is_version_vulnerable(self, detected_version: str, vulnerable_version: str) -> bool:
        """
        Check if detected version is vulnerable.

        Args:
            detected_version: Detected version
            vulnerable_version: Known vulnerable version

        Returns:
            True if version is vulnerable
        """
        try:
            # Simple version comparison (in production, use proper version comparison library)
            detected_parts = [int(x) for x in detected_version.split('.') if x.isdigit()]
            vulnerable_parts = [int(x) for x in vulnerable_version.split('.') if x.isdigit()]

            # Pad shorter version with zeros
            max_len = max(len(detected_parts), len(vulnerable_parts))
            detected_parts.extend([0] * (max_len - len(detected_parts)))
            vulnerable_parts.extend([0] * (max_len - len(vulnerable_parts)))

            # Check if detected version is equal or greater than vulnerable version
            return detected_parts >= vulnerable_parts

        except (ValueError, AttributeError):
            # If version parsing fails, assume vulnerable for safety
            return True

    def _is_version_patched(self, detected_version: str, patch_version: str) -> bool:
        """
        Check if detected version includes the patch.

        Args:
            detected_version: Detected version
            patch_version: Version that includes the patch

        Returns:
            True if version is patched
        """
        if not patch_version:
            return False

        try:
            detected_parts = [int(x) for x in detected_version.split('.') if x.isdigit()]
            patch_parts = [int(x) for x in patch_version.split('.') if x.isdigit()]

            # Pad shorter version with zeros
            max_len = max(len(detected_parts), len(patch_parts))
            detected_parts.extend([0] * (max_len - len(detected_parts)))
            patch_parts.extend([0] * (max_len - len(patch_parts)))

            # Check if detected version is equal or greater than patch version
            return detected_parts >= patch_parts

        except (ValueError, AttributeError):
            return False

    async def _check_exploits(self, show_progress: bool = True):
        """
        Check for available exploits for identified CVEs.

        Args:
            show_progress: Whether to show progress
        """
        if not self.identified_cves:
            return

        self.logger.info(f"Checking exploits for {len(self.identified_cves)} CVEs")

        exploitable_count = 0
        for cve in self.identified_cves:
            if cve.get("exploit_available", False):
                exploitable_count += 1
                cve["exploit_status"] = "Available"
            else:
                cve["exploit_status"] = "Not Available"

        self.stats["exploitable_cves"] = exploitable_count

    def _generate_results(self, target: str, duration: float) -> Dict[str, Any]:
        """
        Generate comprehensive CVE detection results.

        Args:
            target: Target URL
            duration: Detection duration

        Returns:
            Complete results dictionary
        """
        # Categorize CVEs by severity
        cves_by_severity = {
            "Critical": [cve for cve in self.identified_cves if cve.get("severity") == "Critical"],
            "High": [cve for cve in self.identified_cves if cve.get("severity") == "High"],
            "Medium": [cve for cve in self.identified_cves if cve.get("severity") == "Medium"],
            "Low": [cve for cve in self.identified_cves if cve.get("severity") == "Low"]
        }

        # Calculate risk assessment
        risk_assessment = self._calculate_risk_assessment()

        # Generate technology summary
        tech_summary = []
        for tech in self.detected_technologies:
            tech_info = {
                "name": tech["name"],
                "version": tech.get("version", "Unknown"),
                "confidence": tech["confidence"],
                "cve_count": len([cve for cve in self.identified_cves
                                if cve.get("technology") == tech["name"]])
            }
            tech_summary.append(tech_info)

        results = {
            "target": target,
            "status": "completed",
            "duration": duration,
            "statistics": self.stats,
            "results": {
                "detected_technologies": self.detected_technologies,
                "identified_cves": self.identified_cves,
                "technology_versions": self.framework_versions,
                "technology_stack": self.technology_stack,
                "cves_by_severity": cves_by_severity
            },
            "analysis": {
                "technology_summary": tech_summary,
                "risk_assessment": risk_assessment,
                "patch_status": self._analyze_patch_status(),
                "recommendations": self._generate_recommendations()
            },
            "summary": {
                "technologies_detected": len(self.detected_technologies),
                "versions_identified": len(self.framework_versions),
                "total_cves": len(self.identified_cves),
                "critical_cves": self.stats["critical_cves"],
                "high_cves": self.stats["high_cves"],
                "exploitable_cves": self.stats["exploitable_cves"],
                "overall_risk": risk_assessment.get("overall_risk", "Low")
            }
        }

        return results

    def _calculate_risk_assessment(self) -> Dict[str, Any]:
        """Calculate overall risk assessment based on CVEs."""
        if not self.identified_cves:
            return {"overall_risk": "Low", "risk_score": 0}

        # Calculate risk score based on CVE severity and exploitability
        risk_score = 0
        for cve in self.identified_cves:
            severity = cve.get("severity", "Low")
            exploit_available = cve.get("exploit_available", False)
            is_patched = cve.get("is_patched", False)

            # Base score by severity
            if severity == "Critical":
                base_score = 10
            elif severity == "High":
                base_score = 7
            elif severity == "Medium":
                base_score = 4
            else:
                base_score = 1

            # Multiply by exploit availability
            if exploit_available:
                base_score *= 1.5

            # Reduce if patched
            if is_patched:
                base_score *= 0.3

            risk_score += base_score

        # Determine overall risk level
        if risk_score >= 50:
            overall_risk = "Critical"
        elif risk_score >= 30:
            overall_risk = "High"
        elif risk_score >= 15:
            overall_risk = "Medium"
        else:
            overall_risk = "Low"

        return {
            "overall_risk": overall_risk,
            "risk_score": risk_score,
            "total_cves": len(self.identified_cves)
        }

    def _analyze_patch_status(self) -> Dict[str, Any]:
        """Analyze patch status of identified CVEs."""
        if not self.identified_cves:
            return {"patched": 0, "unpatched": 0, "unknown": 0}

        patched = sum(1 for cve in self.identified_cves if cve.get("is_patched", False))
        unpatched = sum(1 for cve in self.identified_cves if not cve.get("is_patched", False))

        return {
            "patched": patched,
            "unpatched": unpatched,
            "patch_rate": (patched / len(self.identified_cves)) * 100 if self.identified_cves else 0
        }

    def _generate_recommendations(self) -> List[str]:
        """Generate security recommendations based on findings."""
        recommendations = []

        if self.stats["critical_cves"] > 0:
            recommendations.append("Immediately update software with critical vulnerabilities")

        if self.stats["high_cves"] > 0:
            recommendations.append("Prioritize updates for high-severity vulnerabilities")

        if self.stats["exploitable_cves"] > 0:
            recommendations.append("Focus on vulnerabilities with available exploits")

        unpatched_cves = [cve for cve in self.identified_cves if not cve.get("is_patched", False)]
        if unpatched_cves:
            recommendations.append(f"Update {len(unpatched_cves)} unpatched vulnerabilities")

        if self.detected_technologies:
            recommendations.append("Regularly monitor for new CVEs affecting detected technologies")

        if not recommendations:
            recommendations.append("Continue regular security monitoring and updates")

        return recommendations
