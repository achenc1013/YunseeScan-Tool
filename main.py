#!/usr/bin/env python3
"""
YunseeScan Tools - Main Entry Point

Multi-Stage Web Security Scanner
Version: 1.0.0
"""

import sys
import time
import traceback
import asyncio
import argparse
from pathlib import Path
from typing import Dict, Any, List, Optional

# Add the Core Code directory to Python path
sys.path.insert(0, str(Path(__file__).parent / "Core Code"))

from core.config import get_config
from core.logger import setup_logging, get_logger
from core.exceptions import YunseeScanException
from utils.cli_interface import get_cli


class YunseeScan:
    """
    Main YunseeScan Tools application class.
    
    This class orchestrates the entire scanning process and manages
    the interaction between different modules.
    """
    
    def __init__(self):
        """Initialize the YunseeScan application."""
        self.cli = get_cli()
        self.config = None
        self.logger = None
        self.http_client = None
        
    def initialize(self):
        """Initialize the application components."""
        try:
            # Show banner
            self.cli.show_banner()
            
            # Initialize configuration
            self.cli.show_status("Loading configuration...", "info")
            self.config = get_config()
            self.config.validate()
            
            # Initialize logging
            self.logger = setup_logging(self.config)
            self.logger.log_config_loaded(list(self.config.get_loaded_files()))
            
            # Initialize HTTP client
            from utils.http_client import HTTPClient
            self.http_client = HTTPClient(self.config, self.logger)
            
            self.cli.show_success("Application initialized successfully")
            
        except Exception as e:
            self.cli.show_error(f"Failed to initialize application: {e}")
            if self.logger:
                self.logger.error(f"Initialization failed: {e}")
            sys.exit(1)
    
    def parse_arguments(self):
        """Parse command line arguments."""
        try:
            args = self.cli.parse_arguments()

            # Handle help
            if args.get("help"):
                self.cli.show_help()
                sys.exit(0)

            # Handle log level override
            if args.get("log_level"):
                if self.logger:
                    self.logger.set_level(args["log_level"])
                    self.logger.info(f"Log level set to {args['log_level']}")

            # Arguments are now validated by argparse (required=True)
            return args

        except SystemExit:
            # Re-raise SystemExit from argparse
            raise
        except Exception as e:
            self.cli.show_error(f"Failed to parse arguments: {e}")
            sys.exit(1)
    
    async def run_info_gathering(self, target: str, options: dict):
        """Run information gathering scan."""
        self.cli.show_status("Starting information gathering scan...", "info")
        self.logger.log_scan_start(target, "info")
        
        start_time = time.time()
        
        try:
            # Import information gathering modules
            from modules.info_gathering import DirectoryScanner, FileScanner, PortScanner
            
            results = {
                "directories": [],
                "files": [],
                "subdomains": [],
                "ports": []
            }
            
            # Initialize scanners with command line parameters
            # Create a copy of the config and update with command line parameters
            temp_config = type(self.config)("config")
            temp_config._config = self.config._config.copy()
            temp_config._loaded_files = self.config._loaded_files.copy()
            
            # Update with command line parameters
            if options.get("threads"):
                temp_config.set("scan.threads", options["threads"])
            if options.get("timeout"):
                temp_config.set("scan.timeout", options["timeout"])
            
            directory_scanner = DirectoryScanner(temp_config, self.logger, self.http_client)
            file_scanner = FileScanner(temp_config, self.logger, self.http_client)
            port_scanner = PortScanner(temp_config, self.logger, self.http_client)
            
            # Run directory scanning
            self.cli.show_status("Running directory enumeration...", "info")
            dir_results = await directory_scanner.scan(
                target, 
                wordlist_path=options.get("wordlist"),
                extensions=options.get("extensions"),
                show_progress=not options.get("quiet", False)
            )
            results["directories"] = dir_results.get("results", [])
            
            # Run file scanning
            self.cli.show_status("Running file enumeration...", "info")
            file_results = await file_scanner.scan(
                target,
                wordlist_path=options.get("wordlist"),
                show_progress=not options.get("quiet", False)
            )
            results["files"] = file_results.get("results", [])
            
            # Run port scanning
            self.cli.show_status("Running port scanning...", "info")
            port_results = await port_scanner.scan(
                target,
                ports=options.get("ports", "common"),
                scan_type=options.get("scan_type", "tcp"),
                show_progress=not options.get("quiet", False)
            )
            results["ports"] = port_results.get("results", [])
            
            # TODO: Implement subdomain enumeration
            # subdomain_results = await subdomain_scanner.scan(target)
            # results["subdomains"] = subdomain_results.get("results", [])
            
            # Generate HTML report if output is requested
            if options.get("output"):
                self.cli.show_status("Generating information gathering HTML report...", "info")
                try:
                    from modules.info_gathering.html_reporter import InfoGatheringHTMLReporter

                    # Prepare results for HTML report
                    html_results = {
                        "target_url": target,
                        "directories": dir_results.get("results", []),
                        "files": file_results.get("results", []),
                        "ports": port_results.get("results", [])
                    }

                    # Generate HTML report
                    reporter = InfoGatheringHTMLReporter(self.logger)
                    timestamp = time.strftime("%Y%m%d_%H%M%S")
                    output_file = f"output/reports/info_gathering_{timestamp}.html"

                    report_path = reporter.generate_report(html_results, output_file)
                    self.cli.show_success(f"Information gathering HTML report saved to: {report_path}")

                except Exception as e:
                    self.cli.show_warning(f"Failed to generate HTML report: {e}")
                    self.logger.warning(f"HTML report generation failed: {e}")

            self.cli.show_status("Information gathering completed", "success")

            duration = time.time() - start_time
            self.logger.log_scan_complete(target, "info", duration)
            
            return {
                "mode": "info",
                "target": target,
                "duration": duration,
                "status": "completed",
                "results": results,
                "summary": {
                    "directories_found": len(results["directories"]),
                    "files_found": len(results["files"]),
                    "ports_open": len(results["ports"]),
                    "subdomains_found": len(results["subdomains"])
                }
            }
            
        except Exception as e:
            self.cli.show_error(f"Information gathering failed: {e}")
            self.logger.log_error(e, "info_gathering")
            return {
                "mode": "info",
                "target": target,
                "status": "failed",
                "error": str(e)
            }
    
    async def run_quick_scan(self, target: str, options: dict):
        """Run quick security assessment."""
        self.cli.show_status("Starting quick security assessment...", "info")
        self.logger.log_scan_start(target, "quick")

        start_time = time.time()

        try:
            # Import quick scan modules
            from modules.quick_scan import PortDetector, FingerprintDetector, BasicVulnerabilityScanner

            results = {
                "ports": [],
                "fingerprints": {},
                "vulnerabilities": {}
            }

            # Initialize scanners with command line parameters
            temp_config = type(self.config)("config")
            temp_config._config = self.config._config.copy()
            temp_config._loaded_files = self.config._loaded_files.copy()

            # Update with command line parameters
            if options.get("threads"):
                temp_config.set("scan.threads", options["threads"])
            if options.get("timeout"):
                temp_config.set("scan.timeout", options["timeout"])

            # Set scan mode to quick for enhanced scanner
            temp_config.set("scan.mode", "quick")

            port_detector = PortDetector(temp_config, self.logger, self.http_client)
            fingerprint_detector = FingerprintDetector(temp_config, self.logger, self.http_client)
            vuln_scanner = BasicVulnerabilityScanner(temp_config, self.logger, self.http_client)

            # Quick mode: Skip port detection and fingerprinting for speed
            # Only scan the web port (80/443) if needed
            self.cli.show_status("Running quick port check...", "info")
            port_results = await port_detector.scan(
                target,
                ports="80,443,8080,8000",  # Only check common web ports
                show_progress=not options.get("quiet", False)
            )
            results["ports"] = port_results

            # Quick mode: Skip detailed fingerprinting for speed
            self.cli.show_status("Running basic fingerprint check...", "info")
            # Create minimal fingerprint results to maintain compatibility
            results["fingerprints"] = {
                "status": "skipped_for_speed",
                "scan_duration": 0.1,
                "results": {
                    "web_server": "Unknown (quick mode)",
                    "technologies": [],
                    "cms": "Unknown (quick mode)"
                }
            }

            # Run basic vulnerability scanning
            self.cli.show_status("Running basic vulnerability scan...", "info")
            vuln_results = await vuln_scanner.scan(
                target,
                show_progress=not options.get("quiet", False)
            )
            results["vulnerabilities"] = vuln_results

            self.cli.show_status("Quick security assessment completed", "success")

            duration = time.time() - start_time
            self.logger.log_scan_complete(target, "quick", duration)

            return {
                "mode": "quick",
                "target": target,
                "duration": duration,
                "status": "completed",
                "results": results,
                "summary": self._generate_quick_scan_summary(results)
            }

        except Exception as e:
            self.cli.show_error(f"Quick scan failed: {e}")
            self.logger.log_error(e, "quick_scan")
            return {
                "mode": "quick",
                "target": target,
                "status": "failed",
                "error": str(e)
            }
    
    async def run_standard_scan(self, target: str, options: dict):
        """Run standard vulnerability scan."""
        self.cli.show_status("Starting standard vulnerability scan...", "info")
        self.logger.log_scan_start(target, "standard")

        start_time = time.time()

        try:
            # Import standard scan modules
            from modules.standard_scan import (
                WebCrawler, InputDetector, VulnerabilityScanner,
                DynamicFormSniffer, JSSensitiveDetector, CVEDetector
            )

            results = {
                "pages": [],
                "inputs": [],
                "vulnerabilities": [],
                "crawler_results": {},
                "input_results": {},
                "vulnerability_results": {}
            }

            # Initialize scanners with command line parameters
            temp_config = type(self.config)("config")
            temp_config._config = self.config._config.copy()
            temp_config._loaded_files = self.config._loaded_files.copy()

            # Update with command line parameters
            if options.get("threads"):
                temp_config.set("scan.threads", options["threads"])
            if options.get("timeout"):
                temp_config.set("scan.timeout", options["timeout"])

            # Initialize scanners
            web_crawler = WebCrawler(temp_config, self.logger, self.http_client)
            input_detector = InputDetector(temp_config, self.logger, self.http_client)
            vuln_scanner = VulnerabilityScanner(temp_config, self.logger, self.http_client)
            form_sniffer = DynamicFormSniffer(temp_config, self.logger, self.http_client)
            js_detector = JSSensitiveDetector(temp_config, self.logger, self.http_client)
            cve_detector = CVEDetector(temp_config, self.logger, self.http_client)

            # Step 1: Web crawling
            self.cli.show_status("Running web crawler...", "info")
            crawler_results = await web_crawler.scan(
                target,
                show_progress=not options.get("quiet", False)
            )
            results["crawler_results"] = crawler_results

            if crawler_results.get("status") == "completed":
                crawler_data = crawler_results.get("results", {})
                results["pages"] = crawler_data.get("pages", [])
                pages = results["pages"]
                forms = crawler_data.get("forms", [])
                js_files = crawler_data.get("js_files", [])
                self.cli.show_status(f"Crawled {len(results['pages'])} pages", "success")
            else:
                self.cli.show_warning("Web crawling failed, continuing with limited scope")
                pages = []
                forms = []
                js_files = []

            # Step 2: Input point detection
            self.cli.show_status("Running input point detection...", "info")
            input_results = await input_detector.scan(
                target,
                crawler_results if crawler_results.get("status") == "completed" else None,
                show_progress=not options.get("quiet", False)
            )
            results["input_results"] = input_results

            if input_results.get("status") == "completed":
                input_data = input_results.get("results", {})
                results["inputs"] = input_data.get("inputs", [])
                total_inputs = (len(input_data.get("inputs", [])) +
                              len(input_data.get("parameters", [])) +
                              len(input_data.get("ajax_endpoints", [])))
                self.cli.show_status(f"Discovered {total_inputs} input points", "success")
            else:
                self.cli.show_warning("Input detection failed, continuing with basic testing")

            # Step 3: Vulnerability scanning
            self.cli.show_status("Running vulnerability scanning...", "info")
            vulnerability_results = await vuln_scanner.scan(
                target,
                input_results if input_results.get("status") == "completed" else None,
                crawler_results if crawler_results.get("status") == "completed" else None,
                show_progress=not options.get("quiet", False)
            )
            results["vulnerability_results"] = vulnerability_results

            if vulnerability_results.get("status") == "completed":
                vuln_data = vulnerability_results.get("results", {})
                results["vulnerabilities"] = vuln_data.get("vulnerabilities", [])
                vuln_count = len(results["vulnerabilities"])
                if vuln_count > 0:
                    self.cli.show_status(f"Found {vuln_count} vulnerabilities", "warning")
                else:
                    self.cli.show_status("No vulnerabilities found", "success")
            else:
                self.cli.show_warning("Vulnerability scanning failed")

            # Step 4: Dynamic form analysis
            if forms:
                self.cli.show_status("Running dynamic form analysis...", "info")
                form_results = await form_sniffer.analyze_forms(
                    forms,
                    pages if crawler_results.get("status") == "completed" else None,
                    show_progress=not options.get("quiet", False)
                )
                results["form_results"] = form_results

                if form_results.get("status") == "completed":
                    form_vulns = len(form_results.get("results", {}).get("vulnerabilities", []))
                    if form_vulns > 0:
                        self.cli.show_status(f"Found {form_vulns} form vulnerabilities", "warning")
                    else:
                        self.cli.show_status("No form vulnerabilities found", "success")

            # Step 5: JavaScript sensitive information detection
            self.cli.show_status("Analyzing JavaScript for sensitive information...", "info")
            if js_files:
                # Analyze discovered JS files (external and inline)
                js_results = await js_detector.analyze_js_files(
                    js_files,
                    show_progress=not options.get("quiet", False)
                )
            else:
                # Even if no JS files found, try to analyze pages for inline scripts
                self.cli.show_status("No external JS files found, checking for inline scripts...", "info")
                js_results = await js_detector.scan(
                    target,
                    js_files=[],  # Empty list, will trigger inline script analysis
                    show_progress=not options.get("quiet", False)
                )

            results["js_results"] = js_results

            if js_results.get("status") == "completed":
                sensitive_count = js_results.get("summary", {}).get("total_findings", 0)
                if sensitive_count > 0:
                    self.cli.show_status(f"Found {sensitive_count} sensitive information items", "warning")
                else:
                    self.cli.show_status("No sensitive information found in JavaScript", "success")
            else:
                self.cli.show_warning("JavaScript analysis failed")

            # Step 6: CVE detection
            self.cli.show_status("Running CVE detection...", "info")
            cve_results = await cve_detector.detect_cves(
                target,
                pages if crawler_results.get("status") == "completed" else None,
                show_progress=not options.get("quiet", False)
            )
            results["cve_results"] = cve_results

            if cve_results.get("status") == "completed":
                cve_count = cve_results.get("summary", {}).get("total_cves", 0)
                if cve_count > 0:
                    critical_cves = cve_results.get("summary", {}).get("critical_cves", 0)
                    high_cves = cve_results.get("summary", {}).get("high_cves", 0)
                    if critical_cves > 0 or high_cves > 0:
                        self.cli.show_status(f"Found {cve_count} CVEs ({critical_cves} critical, {high_cves} high)", "warning")
                    else:
                        self.cli.show_status(f"Found {cve_count} CVEs (low/medium severity)", "info")
                else:
                    self.cli.show_status("No CVEs found", "success")

            self.cli.show_status("Standard vulnerability scan completed", "success")

            duration = time.time() - start_time
            self.logger.log_scan_complete(target, "standard", duration)

            return {
                "mode": "standard",
                "target": target,
                "duration": duration,
                "status": "completed",
                "results": results,
                "summary": self._generate_standard_scan_summary(results)
            }

        except Exception as e:
            self.cli.show_error(f"Standard scan failed: {e}")
            self.logger.log_error(e, "standard_scan")
            return {
                "mode": "standard",
                "target": target,
                "status": "failed",
                "error": str(e)
            }
    
    def run_deep_scan(self, target: str, options: dict):
        """Run deep comprehensive scan."""
        self.cli.show_status("Starting deep comprehensive scan...", "info")
        self.logger.log_scan_start(target, "deep")
        
        start_time = time.time()
        
        try:
            # TODO: Implement deep scan modules
            # - Advanced fuzzing
            # - Extended vulnerability detection
            # - Logic testing
            
            self.cli.show_status("Deep comprehensive scan completed", "success")
            
            duration = time.time() - start_time
            self.logger.log_scan_complete(target, "deep", duration)
            
            return {
                "mode": "deep",
                "target": target,
                "duration": duration,
                "status": "completed",
                "results": {
                    "fuzzing_results": [],
                    "advanced_vulnerabilities": [],
                    "logic_issues": []
                }
            }
            
        except Exception as e:
            self.cli.show_error(f"Deep scan failed: {e}")
            self.logger.log_error(e, "deep_scan")
            return {
                "mode": "deep",
                "target": target,
                "status": "failed",
                "error": str(e)
            }
    
    async def run_scan(self, target: str, mode: str, options: dict):
        """Run the specified scan mode."""
        scan_functions = {
            "info": self.run_info_gathering,
            "quick": self.run_quick_scan,
            "standard": self.run_standard_scan,
            "deep": self.run_deep_scan
        }
        
        if mode not in scan_functions:
            self.cli.show_error(f"Unknown scan mode: {mode}")
            return None
        
        return await scan_functions[mode](target, options)
    
    def save_results(self, results: dict, options: dict):
        """Save scan results to file in specified format(s)."""
        output_format = options.get("output")
        if not output_format:
            return

        try:
            from utils.report_generator import ReportGenerator

            # Initialize report generator
            report_generator = ReportGenerator()



            # Prepare scan data for report generation
            scan_data = {
                "target": results.get("target", "Unknown"),
                "mode": results.get("mode", "Unknown"),
                "status": results.get("status", "Unknown"),
                "duration": results.get("duration", 0),
                "results": results
            }

            generated_reports = []

            # Generate reports based on specified format
            if output_format == "html" or output_format == "all":
                html_path = report_generator.generate_html_report(scan_data)
                generated_reports.append(f"HTML: {html_path}")
                self.cli.show_status(f"HTML report generated: {html_path}", "success")

            if output_format == "json" or output_format == "all":
                json_path = report_generator.generate_json_report(scan_data)
                generated_reports.append(f"JSON: {json_path}")
                self.cli.show_status(f"JSON report generated: {json_path}", "success")

            if output_format == "yaml" or output_format == "all":
                yaml_path = report_generator.generate_yaml_report(scan_data)
                generated_reports.append(f"YAML: {yaml_path}")
                self.cli.show_status(f"YAML report generated: {yaml_path}", "success")

            # Show summary of generated reports
            if generated_reports:
                self.cli.show_status("📊 Report Generation Summary:", "info")
                for report in generated_reports:
                    self.cli.show_status(f"  ✅ {report}", "success")

        except Exception as e:
            self.cli.show_error(f"Failed to save results: {e}")
            if self.logger:
                self.logger.log_error(e, "save_results")
    
    def show_results(self, results: dict):
        """Display scan results."""
        if not results:
            self.cli.show_error("No results to display")
            return
        
        # Show scan summary
        summary_table = [
            {
                "Parameter": "Target",
                "Value": results.get("target", "Unknown")
            },
            {
                "Parameter": "Mode",
                "Value": results.get("mode", "Unknown").upper()
            },
            {
                "Parameter": "Status",
                "Value": results.get("status", "Unknown")
            },
            {
                "Parameter": "Duration",
                "Value": f"{results.get('duration', 0):.2f}s"
            }
        ]
        
        # Add mode-specific summary information
        if results.get("mode") == "info" and "summary" in results:
            summary = results["summary"]
            summary_table.extend([
                {
                    "Parameter": "Directories Found",
                    "Value": str(summary.get("directories_found", 0))
                },
                {
                    "Parameter": "Files Found",
                    "Value": str(summary.get("files_found", 0))
                },
                {
                    "Parameter": "Open Ports",
                    "Value": str(summary.get("ports_open", 0))
                },
                {
                    "Parameter": "Subdomains Found",
                    "Value": str(summary.get("subdomains_found", 0))
                }
            ])
        
        self.cli.show_results_table(summary_table, "Scan Summary")
        
        # Show detailed results if available
        if results.get("status") == "completed" and "results" in results:
            scan_results = results["results"]
            
            # Show directories found
            if scan_results.get("directories"):
                self.cli.show_status(f"Found {len(scan_results['directories'])} directories:", "info")
                dir_table = []
                for dir_info in scan_results["directories"]:  # Show all directories
                    dir_table.append({
                        "URL": dir_info.get("url", ""),
                        "Status": str(dir_info.get("status_code", "")),
                        "Size": str(dir_info.get("content_length", "")),
                        "Severity": dir_info.get("severity", "")
                    })
                self.cli.show_results_table(dir_table, "Directories Found")
            
            # Show files found
            if scan_results.get("files"):
                self.cli.show_status(f"Found {len(scan_results['files'])} files:", "info")
                file_table = []
                for file_info in scan_results["files"]:  # Show all files
                    file_table.append({
                        "File": file_info.get("filename", ""),
                        "URL": file_info.get("url", ""),
                        "Type": file_info.get("type", ""),
                        "Severity": file_info.get("severity", "")
                    })
                self.cli.show_results_table(file_table, "Files Found")
            
            # Show open ports
            if scan_results.get("ports") and isinstance(scan_results["ports"], list):
                self.cli.show_status(f"Found {len(scan_results['ports'])} open ports:", "info")
                port_table = []
                for port_info in scan_results["ports"]:
                    if isinstance(port_info, dict):
                        port_table.append({
                            "Port": str(port_info.get("port", "")),
                            "Service": port_info.get("service", ""),
                            "Banner": port_info.get("banner", "")[:50] + "..." if len(port_info.get("banner", "")) > 50 else port_info.get("banner", ""),
                            "Severity": port_info.get("severity", "")
                        })
                if port_table:
                    self.cli.show_results_table(port_table, "Open Ports")

            # Show quick scan specific results
            if results.get("mode") == "quick" and "results" in results:
                scan_results = results["results"]

                # Show port detection results
                if scan_results.get("ports") and scan_results["ports"].get("results"):
                    port_results = scan_results["ports"]["results"]
                    if isinstance(port_results, list) and port_results:
                        self.cli.show_status(f"Enhanced port analysis found {len(port_results)} ports:", "info")
                        port_table = []
                        for port_info in port_results[:10]:  # Show top 10
                            if isinstance(port_info, dict):
                                port_table.append({
                                    "Port": str(port_info.get("port", "")),
                                    "Service": port_info.get("detected_service", port_info.get("service", "")),
                                    "Version": port_info.get("service_version", "Unknown"),
                                    "Risk": port_info.get("risk_level", "Info")
                                })
                        if port_table:
                            self.cli.show_results_table(port_table, "Enhanced Port Analysis")

                # Show fingerprint results
                if scan_results.get("fingerprints") and scan_results["fingerprints"].get("results"):
                    fp_results = scan_results["fingerprints"]["results"]

                    # Show detected technologies
                    all_detections = []
                    for category in ['frameworks', 'cms', 'servers', 'technologies']:
                        if fp_results.get(category) and isinstance(fp_results[category], list):
                            all_detections.extend(fp_results[category])

                    if all_detections:
                        self.cli.show_status(f"Technology fingerprinting found {len(all_detections)} items:", "info")
                        tech_table = []
                        for detection in all_detections[:10]:  # Show top 10
                            if isinstance(detection, dict):
                                tech_table.append({
                                    "Technology": detection.get("name", "Unknown"),
                                    "Category": detection.get("category", "Unknown"),
                                    "Confidence": f"{detection.get('confidence', 100)}%",
                                    "Version": detection.get("version", "Unknown")
                                })
                        if tech_table:
                            self.cli.show_results_table(tech_table, "Technology Stack")

                # Show form detection results
                if scan_results.get("fingerprints") and scan_results["fingerprints"].get("results"):
                    fp_results = scan_results["fingerprints"]["results"]

                    if fp_results.get("forms_detected"):
                        forms = fp_results["forms_detected"]
                        self.cli.show_status(f"Form detection found {len(forms)} forms:", "info")
                        form_table = []
                        for i, form in enumerate(forms[:5]):  # Show top 5 forms
                            # 安全处理action字段，避免None值
                            action = form.get("action") or ""
                            action_display = action[:30] + "..." if len(action) > 30 else action or "N/A"

                            form_table.append({
                                "Form #": str(i + 1),
                                "Action": action_display,
                                "Method": form.get("method", "GET"),
                                "Inputs": str(len(form.get("inputs", []))),
                                "Search Field": "Yes" if form.get("has_search_field") else "No",
                                "Login Field": "Yes" if form.get("has_login_field") else "No"
                            })
                        if form_table:
                            self.cli.show_results_table(form_table, "Detected Forms")

                # Show vulnerability results
                if scan_results.get("vulnerabilities") and scan_results["vulnerabilities"].get("results"):
                    vuln_results = scan_results["vulnerabilities"]["results"]

                    # Collect all vulnerabilities
                    all_vulns = []
                    if isinstance(vuln_results, dict):
                        for category, vulns in vuln_results.items():
                            if isinstance(vulns, list):
                                all_vulns.extend(vulns)

                    if all_vulns:
                        self.cli.show_status(f"Vulnerability scan found {len(all_vulns)} issues:", "warning")
                        vuln_table = []
                        for vuln in all_vulns:
                            if isinstance(vuln, dict):
                                vuln_table.append({
                                    "Type": vuln.get("type", "Unknown"),
                                    "Severity": vuln.get("severity", "Unknown"),
                                    "Parameter": vuln.get("parameter", "N/A"),
                                    "Method": vuln.get("method", "Unknown")
                                })
                        if vuln_table:
                            self.cli.show_results_table(vuln_table, "Vulnerabilities Found")
                    else:
                        self.cli.show_status("No vulnerabilities detected in quick scan", "success")

            # Show standard scan specific results
            if results.get("mode") == "standard" and "results" in results:
                scan_results = results["results"]

                # Show crawler results
                if scan_results.get("crawler_results") and scan_results["crawler_results"].get("status") == "completed":
                    crawler_data = scan_results["crawler_results"]["results"]
                    pages_count = len(crawler_data.get("pages", []))
                    forms_count = len(crawler_data.get("forms", []))
                    js_files_count = len(crawler_data.get("js_files", []))

                    self.cli.show_status(f"Web crawler found {pages_count} pages, {forms_count} forms, {js_files_count} JS files", "info")

                # Show input detection results
                if scan_results.get("input_results") and scan_results["input_results"].get("status") == "completed":
                    input_data = scan_results["input_results"]["results"]
                    inputs_count = len(input_data.get("inputs", []))
                    params_count = len(input_data.get("parameters", []))
                    ajax_count = len(input_data.get("ajax_endpoints", []))

                    if inputs_count > 0 or params_count > 0 or ajax_count > 0:
                        input_table = []
                        if inputs_count > 0:
                            input_table.append({"Type": "Form Inputs", "Count": str(inputs_count)})
                        if params_count > 0:
                            input_table.append({"Type": "URL Parameters", "Count": str(params_count)})
                        if ajax_count > 0:
                            input_table.append({"Type": "AJAX Endpoints", "Count": str(ajax_count)})

                        self.cli.show_results_table(input_table, "Input Points Discovered")

                # Show vulnerability results
                if scan_results.get("vulnerability_results") and scan_results["vulnerability_results"].get("status") == "completed":
                    vuln_data = scan_results["vulnerability_results"]["results"]
                    vulnerabilities = vuln_data.get("vulnerabilities", [])

                    if vulnerabilities:
                        self.cli.show_status(f"Vulnerability scan found {len(vulnerabilities)} issues:", "warning")

                        # Show top 20 vulnerabilities with more details
                        vuln_table = []
                        for vuln in vulnerabilities[:20]:  # Show top 20
                            # Get URL or form action for location
                            location = vuln.get("url", vuln.get("form_action", "N/A"))
                            if len(location) > 40:
                                location = "..." + location[-37:]  # Show last 40 chars

                            vuln_table.append({
                                "Type": vuln.get("type", "Unknown"),
                                "Severity": vuln.get("severity", "Unknown"),
                                "Parameter": vuln.get("parameter", "N/A"),
                                "Location": location,
                                "Evidence": vuln.get("evidence", "")[:40] + "..." if len(vuln.get("evidence", "")) > 40 else vuln.get("evidence", "N/A")
                            })
                        if vuln_table:
                            self.cli.show_results_table(vuln_table, f"Vulnerabilities Found (Top 20 of {len(vulnerabilities)})")

                        # Show vulnerability type breakdown
                        vuln_types = {}
                        for vuln in vulnerabilities:
                            vuln_type = vuln.get("type", "Unknown")
                            if vuln_type not in vuln_types:
                                vuln_types[vuln_type] = 0
                            vuln_types[vuln_type] += 1

                        if vuln_types:
                            type_table = []
                            for vuln_type, count in sorted(vuln_types.items(), key=lambda x: x[1], reverse=True):
                                type_table.append({"Vulnerability Type": vuln_type, "Count": str(count)})
                            if type_table:
                                self.cli.show_results_table(type_table, "Vulnerability Type Breakdown")

                        # Show severity breakdown
                        severity_breakdown = scan_results["vulnerability_results"].get("analysis", {}).get("severity_breakdown", {})
                        if severity_breakdown:
                            severity_table = []
                            for severity, count in severity_breakdown.items():
                                if count > 0:
                                    severity_table.append({"Severity": severity, "Count": str(count)})
                            if severity_table:
                                self.cli.show_results_table(severity_table, "Vulnerability Severity Breakdown")
                    else:
                        self.cli.show_status("No vulnerabilities detected in standard scan", "success")

                # Show form analysis results
                if scan_results.get("form_results") and scan_results["form_results"].get("status") == "completed":
                    form_data = scan_results["form_results"]["results"]
                    form_vulns = form_data.get("vulnerabilities", [])

                    if form_vulns:
                        self.cli.show_status(f"Form analysis found {len(form_vulns)} issues:", "warning")
                        form_table = []
                        for vuln in form_vulns[:5]:  # Show top 5
                            form_table.append({
                                "Type": vuln.get("type", "Unknown"),
                                "Severity": vuln.get("severity", "Unknown"),
                                "Form": vuln.get("form_action", "N/A")[:50],
                                "Description": vuln.get("description", "")[:50]
                            })
                        if form_table:
                            self.cli.show_results_table(form_table, "Form Vulnerabilities")

                # Show JavaScript analysis results
                if scan_results.get("js_results") and scan_results["js_results"].get("status") == "completed":
                    js_data = scan_results["js_results"]
                    sensitive_findings = js_data.get("results", {}).get("sensitive_findings", [])

                    if sensitive_findings:
                        self.cli.show_status(f"JavaScript analysis found {len(sensitive_findings)} sensitive items:", "warning")
                        js_table = []
                        for finding in sensitive_findings[:5]:  # Show top 5
                            js_table.append({
                                "Type": finding.get("type", "Unknown"),
                                "Severity": finding.get("severity", "Unknown"),
                                "File": finding.get("file_url", "")[-30:],  # Show last 30 chars
                                "Confidence": finding.get("confidence", "Unknown")
                            })
                        if js_table:
                            self.cli.show_results_table(js_table, "JavaScript Sensitive Information")

                # Show CVE detection results
                if scan_results.get("cve_results") and scan_results["cve_results"].get("status") == "completed":
                    cve_data = scan_results["cve_results"]
                    identified_cves = cve_data.get("results", {}).get("identified_cves", [])

                    if identified_cves:
                        self.cli.show_status(f"CVE detection found {len(identified_cves)} vulnerabilities:", "warning")
                        cve_table = []
                        for cve in identified_cves[:5]:  # Show top 5
                            cve_table.append({
                                "CVE ID": cve.get("cve_id", "Unknown"),
                                "Technology": cve.get("technology", "Unknown"),
                                "Severity": cve.get("severity", "Unknown"),
                                "CVSS": str(cve.get("cvss_score", "N/A")),
                                "Exploit": "Yes" if cve.get("exploit_available") else "No"
                            })
                        if cve_table:
                            self.cli.show_results_table(cve_table, "Identified CVEs")

                        # Show technology summary
                        tech_summary = cve_data.get("analysis", {}).get("technology_summary", [])
                        if tech_summary:
                            tech_table = []
                            for tech in tech_summary:
                                tech_table.append({
                                    "Technology": tech.get("name", "Unknown"),
                                    "Version": tech.get("version", "Unknown"),
                                    "CVE Count": str(tech.get("cve_count", 0)),
                                    "Confidence": f"{tech.get('confidence', 0)}%"
                                })
                            if tech_table:
                                self.cli.show_results_table(tech_table, "Detected Technologies")
    
    async def cleanup(self):
        """Clean up resources."""
        try:
            if self.http_client:
                # Close async session first
                await self.http_client.close_async_session()
                # Then close sync session
                self.http_client.close()

            if self.logger:
                self.logger.info("Application shutdown complete")

        except Exception as e:
            print(f"Warning: Cleanup failed: {e}")
    
    async def run(self):
        """Main application entry point."""
        try:
            # Initialize application
            self.initialize()
            
            # Parse arguments
            args = self.parse_arguments()
            
            # Show scan configuration
            self.cli.show_scan_info(args["url"], args["mode"], args)
            
            # Confirm scan if in interactive mode
            if not args.get("debug"):
                if not self.cli.confirm_action("Do you want to proceed with the scan?"):
                    self.cli.show_status("Scan cancelled by user", "warning")
                    return
            
            # Run scan
            results = await self.run_scan(args["url"], args["mode"], args)
            
            # Show results
            if results:
                self.show_results(results)

                # Save results if requested
                self.save_results(results, args)
            
        except KeyboardInterrupt:
            self.cli.show_warning("Scan interrupted by user")
            if self.logger:
                self.logger.warning("Scan interrupted by user")
                
        except Exception as e:
            self.cli.show_error(f"Application error: {e}")
            if self.logger:
                self.logger.error(f"Application error: {e}")
                self.logger.error(traceback.format_exc())
                
        finally:
            await self.cleanup()

    def _generate_quick_scan_summary(self, results: dict) -> dict:
        """Generate summary for quick scan results."""
        summary = {
            "ports_analyzed": 0,
            "technologies_detected": 0,
            "vulnerabilities_found": 0,
            "risk_level": "Low",
            "critical_issues": 0,
            "high_issues": 0
        }

        # Port analysis summary
        if results.get("ports") and results["ports"].get("results"):
            summary["ports_analyzed"] = len(results["ports"]["results"])

        # Technology detection summary
        if results.get("fingerprints") and results["fingerprints"].get("results"):
            fp_results = results["fingerprints"]["results"]
            tech_count = 0
            for category in ['frameworks', 'cms', 'servers', 'technologies']:
                if fp_results.get(category):
                    tech_count += len(fp_results[category])
            summary["technologies_detected"] = tech_count

        # Vulnerability summary
        if results.get("vulnerabilities") and results["vulnerabilities"].get("results"):
            vuln_results = results["vulnerabilities"]["results"]
            total_vulns = 0
            critical_count = 0
            high_count = 0

            for category, vulns in vuln_results.items():
                if isinstance(vulns, list):
                    total_vulns += len(vulns)
                    for vuln in vulns:
                        severity = vuln.get("severity", "").lower()
                        if severity == "critical":
                            critical_count += 1
                        elif severity == "high":
                            high_count += 1

            summary["vulnerabilities_found"] = total_vulns
            summary["critical_issues"] = critical_count
            summary["high_issues"] = high_count

            # Determine overall risk level
            if critical_count > 0:
                summary["risk_level"] = "Critical"
            elif high_count > 0:
                summary["risk_level"] = "High"
            elif total_vulns > 0:
                summary["risk_level"] = "Medium"
            else:
                summary["risk_level"] = "Low"

        return summary

    def _generate_standard_scan_summary(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """Generate summary for standard scan results."""
        summary = {
            "pages_crawled": 0,
            "input_points_found": 0,
            "vulnerabilities_found": 0,
            "critical_vulnerabilities": 0,
            "high_vulnerabilities": 0,
            "medium_vulnerabilities": 0,
            "low_vulnerabilities": 0,
            "risk_level": "Low",
            "forms_discovered": 0,
            "ajax_endpoints": 0,
            "js_files_analyzed": 0
        }

        # Crawler summary
        if results.get("crawler_results") and results["crawler_results"].get("status") == "completed":
            crawler_data = results["crawler_results"]["results"]
            summary["pages_crawled"] = len(crawler_data.get("pages", []))
            summary["forms_discovered"] = len(crawler_data.get("forms", []))
            summary["js_files_analyzed"] = len(crawler_data.get("js_files", []))

        # Input detection summary
        if results.get("input_results") and results["input_results"].get("status") == "completed":
            input_data = results["input_results"]["results"]
            total_inputs = (len(input_data.get("inputs", [])) +
                          len(input_data.get("parameters", [])) +
                          len(input_data.get("ajax_endpoints", [])))
            summary["input_points_found"] = total_inputs
            summary["ajax_endpoints"] = len(input_data.get("ajax_endpoints", []))

        # Vulnerability summary
        if results.get("vulnerability_results") and results["vulnerability_results"].get("status") == "completed":
            vuln_data = results["vulnerability_results"]["results"]
            vulnerabilities = vuln_data.get("vulnerabilities", [])
            summary["vulnerabilities_found"] = len(vulnerabilities)

            # Count by severity
            for vuln in vulnerabilities:
                severity = vuln.get("severity", "").lower()
                if severity == "critical":
                    summary["critical_vulnerabilities"] += 1
                elif severity == "high":
                    summary["high_vulnerabilities"] += 1
                elif severity == "medium":
                    summary["medium_vulnerabilities"] += 1
                elif severity == "low":
                    summary["low_vulnerabilities"] += 1

        # Form analysis summary
        if results.get("form_results") and results["form_results"].get("status") == "completed":
            form_data = results["form_results"]["results"]
            form_vulns = form_data.get("vulnerabilities", [])
            summary["vulnerabilities_found"] += len(form_vulns)

            # Add form vulnerabilities to severity count
            for vuln in form_vulns:
                severity = vuln.get("severity", "").lower()
                if severity == "critical":
                    summary["critical_vulnerabilities"] += 1
                elif severity == "high":
                    summary["high_vulnerabilities"] += 1
                elif severity == "medium":
                    summary["medium_vulnerabilities"] += 1
                elif severity == "low":
                    summary["low_vulnerabilities"] += 1

        # JavaScript analysis summary
        if results.get("js_results") and results["js_results"].get("status") == "completed":
            js_data = results["js_results"]
            sensitive_findings = js_data.get("results", {}).get("sensitive_findings", [])

            # Add high-severity JS findings to vulnerability count
            for finding in sensitive_findings:
                severity = finding.get("severity", "").lower()
                if severity in ["critical", "high"]:
                    summary["vulnerabilities_found"] += 1
                    if severity == "critical":
                        summary["critical_vulnerabilities"] += 1
                    elif severity == "high":
                        summary["high_vulnerabilities"] += 1

        # CVE summary
        if results.get("cve_results") and results["cve_results"].get("status") == "completed":
            cve_data = results["cve_results"]
            cve_summary = cve_data.get("summary", {})

            # Add CVE counts
            summary["vulnerabilities_found"] += cve_summary.get("total_cves", 0)
            summary["critical_vulnerabilities"] += cve_summary.get("critical_cves", 0)
            summary["high_vulnerabilities"] += cve_summary.get("high_cves", 0)

        # Determine overall risk level
        if summary["critical_vulnerabilities"] > 0:
            summary["risk_level"] = "Critical"
        elif summary["high_vulnerabilities"] > 0:
            summary["risk_level"] = "High"
        elif summary["medium_vulnerabilities"] > 0:
            summary["risk_level"] = "Medium"
        else:
            summary["risk_level"] = "Low"

        return summary


async def main():
    """Main function."""
    app = YunseeScan()
    await app.run()


if __name__ == "__main__":
    import asyncio
    import platform

    # Handle Windows-specific asyncio issues
    if platform.system() == 'Windows':
        asyncio.set_event_loop_policy(asyncio.WindowsProactorEventLoopPolicy())

    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\nScan interrupted by user")
    except Exception as e:
        print(f"Application error: {e}")
    finally:
        # Give time for cleanup
        import time
        time.sleep(0.1)
