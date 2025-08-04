"""
YunseeScan Tools - Information Gathering HTML Reporter

This module generates HTML reports specifically for information gathering results.
"""

import json
import time
from datetime import datetime
from pathlib import Path
from typing import Dict, Any, List, Optional
from urllib.parse import urlparse


class InfoGatheringHTMLReporter:
    """
    HTML report generator for information gathering module results.
    
    Features:
    - Directory scan results
    - File scan results  
    - Port scan results
    - Risk level categorization
    - Interactive filtering
    - Export capabilities
    """
    
    def __init__(self, logger=None):
        """Initialize the HTML reporter."""
        self.logger = logger
        
    def generate_report(self, results: Dict[str, Any], output_path: str) -> str:
        """
        Generate HTML report for information gathering results.
        
        Args:
            results: Dictionary containing scan results
            output_path: Path to save the HTML report
            
        Returns:
            Path to the generated HTML file
        """
        try:
            # Extract results
            directory_results = results.get('directories', [])
            file_results = results.get('files', [])
            port_results = results.get('ports', [])
            target_url = results.get('target_url', 'Unknown')
            
            # Generate HTML content
            html_content = self._generate_html_content(
                target_url, directory_results, file_results, port_results
            )
            
            # Ensure output directory exists
            output_file = Path(output_path)
            output_file.parent.mkdir(parents=True, exist_ok=True)
            
            # Write HTML file
            with open(output_file, 'w', encoding='utf-8') as f:
                f.write(html_content)
            
            if self.logger:
                self.logger.info(f"Information gathering HTML report saved to: {output_file}")
            
            return str(output_file)
            
        except Exception as e:
            if self.logger:
                self.logger.error(f"Failed to generate HTML report: {e}")
            raise
    
    def _generate_html_content(self, target_url: str, directory_results: List[Dict], 
                              file_results: List[Dict], port_results: List[Dict]) -> str:
        """Generate the complete HTML content."""
        
        # Calculate statistics
        stats = self._calculate_statistics(directory_results, file_results, port_results)
        
        # Generate HTML
        html = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>YunseeScan - 信息搜集报告</title>
    <style>
        {self._get_css_styles()}
    </style>
</head>
<body>
    <div class="container">
        {self._generate_header(target_url, stats)}
        {self._generate_summary_section(stats)}
        {self._generate_directory_section(directory_results)}
        {self._generate_file_section(file_results)}
        {self._generate_port_section(port_results)}
        {self._generate_footer()}
    </div>
    
    <script>
        {self._get_javascript()}
    </script>
</body>
</html>"""
        
        return html
    
    def _calculate_statistics(self, directory_results: List[Dict], 
                            file_results: List[Dict], port_results: List[Dict]) -> Dict[str, Any]:
        """Calculate summary statistics."""
        stats = {
            'total_directories': len(directory_results),
            'total_files': len(file_results),
            'total_ports': len(port_results),
            'critical_findings': 0,
            'high_findings': 0,
            'medium_findings': 0,
            'low_findings': 0,
            'scan_time': datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        }
        
        # Count findings by severity
        all_results = directory_results + file_results + port_results
        for result in all_results:
            severity = result.get('severity', 'Info').lower()
            if severity == 'critical':
                stats['critical_findings'] += 1
            elif severity == 'high':
                stats['high_findings'] += 1
            elif severity == 'medium':
                stats['medium_findings'] += 1
            elif severity in ['low', 'info']:
                stats['low_findings'] += 1
        
        return stats
    
    def _generate_header(self, target_url: str, stats: Dict[str, Any]) -> str:
        """Generate HTML header section."""
        return f"""
        <header class="header">
            <div class="header-content">
                <h1>🔍 YunseeScan 信息搜集报告</h1>
                <div class="target-info">
                    <h2>扫描目标: <span class="target-url">{target_url}</span></h2>
                    <p class="scan-time">生成时间: {stats['scan_time']}</p>
                </div>
            </div>
        </header>"""
    
    def _generate_summary_section(self, stats: Dict[str, Any]) -> str:
        """Generate summary statistics section."""
        return f"""
        <section class="summary-section">
            <h2>📊 扫描摘要</h2>
            <div class="stats-grid">
                <div class="stat-card">
                    <div class="stat-number">{stats['total_directories']}</div>
                    <div class="stat-label">发现目录</div>
                </div>
                <div class="stat-card">
                    <div class="stat-number">{stats['total_files']}</div>
                    <div class="stat-label">发现文件</div>
                </div>
                <div class="stat-card">
                    <div class="stat-number">{stats['total_ports']}</div>
                    <div class="stat-label">扫描端口</div>
                </div>
                <div class="stat-card critical">
                    <div class="stat-number">{stats['critical_findings']}</div>
                    <div class="stat-label">严重</div>
                </div>
                <div class="stat-card high">
                    <div class="stat-number">{stats['high_findings']}</div>
                    <div class="stat-label">高危</div>
                </div>
                <div class="stat-card medium">
                    <div class="stat-number">{stats['medium_findings']}</div>
                    <div class="stat-label">中危</div>
                </div>
                <div class="stat-card low">
                    <div class="stat-number">{stats['low_findings']}</div>
                    <div class="stat-label">低危/信息</div>
                </div>
            </div>
        </section>"""

    def _generate_directory_section(self, directory_results: List[Dict]) -> str:
        """Generate directory scan results section."""
        if not directory_results:
            return """
            <section class="results-section">
                <h2>📁 目录枚举</h2>
                <p class="no-results">未发现目录。</p>
            </section>"""
        
        rows = ""
        for i, result in enumerate(directory_results, 1):
            severity_class = result.get('severity', 'info').lower()
            rows += f"""
                <tr class="result-row {severity_class}">
                    <td>{i}</td>
                    <td><a href="{result.get('url', '')}" target="_blank">{result.get('url', '')}</a></td>
                    <td><span class="status-code status-{result.get('status_code', 0)}">{result.get('status_code', 'N/A')}</span></td>
                    <td><span class="severity-badge {severity_class}">{result.get('severity', 'Info')}</span></td>
                    <td>{result.get('content_length', 0)}</td>
                    <td>{result.get('response_time', 0):.3f}s</td>
                    <td>{result.get('description', '')}</td>
                </tr>"""
        
        return f"""
        <section class="results-section">
            <h2>📁 目录枚举结果</h2>
            <div class="filter-controls">
                <input type="text" id="dir-filter" placeholder="过滤目录..." onkeyup="filterTable('dir-table', this.value)">
                <select id="dir-severity-filter" onchange="filterBySeverity('dir-table', this.value)">
                    <option value="">所有严重程度</option>
                    <option value="critical">严重</option>
                    <option value="high">高危</option>
                    <option value="medium">中危</option>
                    <option value="low">低危</option>
                    <option value="info">信息</option>
                </select>
            </div>
            <div class="table-container">
                <table id="dir-table" class="results-table">
                    <thead>
                        <tr>
                            <th>#</th>
                            <th>URL</th>
                            <th>状态</th>
                            <th>严重程度</th>
                            <th>大小</th>
                            <th>响应时间</th>
                            <th>描述</th>
                        </tr>
                    </thead>
                    <tbody>
                        {rows}
                    </tbody>
                </table>
            </div>
        </section>"""

    def _generate_file_section(self, file_results: List[Dict]) -> str:
        """Generate file scan results section."""
        if not file_results:
            return """
            <section class="results-section">
                <h2>📄 文件枚举</h2>
                <p class="no-results">未发现文件。</p>
            </section>"""

        rows = ""
        for i, result in enumerate(file_results, 1):
            severity_class = result.get('severity', 'info').lower()
            file_type = result.get('type', 'unknown')
            category = result.get('category', 'Other Files')
            rows += f"""
                <tr class="result-row {severity_class}">
                    <td>{i}</td>
                    <td><a href="{result.get('url', '')}" target="_blank">{result.get('filename', '')}</a></td>
                    <td><span class="file-type {file_type}">{category}</span></td>
                    <td><span class="status-code status-{result.get('status_code', 0)}">{result.get('status_code', 'N/A')}</span></td>
                    <td><span class="severity-badge {severity_class}">{result.get('severity', 'Info')}</span></td>
                    <td>{result.get('content_length', 0)}</td>
                    <td>{result.get('response_time', 0):.3f}s</td>
                    <td>{result.get('description', '')}</td>
                </tr>"""

        return f"""
        <section class="results-section">
            <h2>📄 文件枚举结果</h2>
            <div class="filter-controls">
                <input type="text" id="file-filter" placeholder="过滤文件..." onkeyup="filterTable('file-table', this.value)">
                <select id="file-severity-filter" onchange="filterBySeverity('file-table', this.value)">
                    <option value="">所有严重程度</option>
                    <option value="critical">严重</option>
                    <option value="high">高危</option>
                    <option value="medium">中危</option>
                    <option value="low">低危</option>
                    <option value="info">信息</option>
                </select>
            </div>
            <div class="table-container">
                <table id="file-table" class="results-table">
                    <thead>
                        <tr>
                            <th>#</th>
                            <th>文件名</th>
                            <th>类别</th>
                            <th>状态</th>
                            <th>严重程度</th>
                            <th>大小</th>
                            <th>响应时间</th>
                            <th>描述</th>
                        </tr>
                    </thead>
                    <tbody>
                        {rows}
                    </tbody>
                </table>
            </div>
        </section>"""

    def _generate_port_section(self, port_results: List[Dict]) -> str:
        """Generate port scan results section."""
        if not port_results:
            return """
            <section class="results-section">
                <h2>🔌 端口扫描</h2>
                <p class="no-results">无端口扫描结果。</p>
            </section>"""

        rows = ""
        for i, result in enumerate(port_results, 1):
            state = result.get('state', 'unknown')
            service = result.get('service', 'unknown')
            rows += f"""
                <tr class="result-row">
                    <td>{i}</td>
                    <td>{result.get('port', 'N/A')}</td>
                    <td>{result.get('protocol', 'tcp')}</td>
                    <td><span class="port-state {state}">{state}</span></td>
                    <td>{service}</td>
                    <td>{result.get('version', '')}</td>
                    <td>{result.get('banner', '')}</td>
                </tr>"""

        return f"""
        <section class="results-section">
            <h2>🔌 端口扫描结果</h2>
            <div class="filter-controls">
                <input type="text" id="port-filter" placeholder="过滤端口..." onkeyup="filterTable('port-table', this.value)">
            </div>
            <div class="table-container">
                <table id="port-table" class="results-table">
                    <thead>
                        <tr>
                            <th>#</th>
                            <th>端口</th>
                            <th>协议</th>
                            <th>状态</th>
                            <th>服务</th>
                            <th>版本</th>
                            <th>横幅</th>
                        </tr>
                    </thead>
                    <tbody>
                        {rows}
                    </tbody>
                </table>
            </div>
        </section>"""

    def _generate_footer(self) -> str:
        """Generate HTML footer."""
        return """
        <footer class="footer">
            <p>由 YunseeScan 工具 - 信息搜集模块 生成</p>
            <p>报告生成时间: <span id="generation-time"></span></p>
        </footer>"""

    def _get_css_styles(self) -> str:
        """Get CSS styles for the HTML report."""
        return """
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }

        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            line-height: 1.6;
            color: #333;
            background-color: #f5f5f5;
        }

        .container {
            max-width: 1200px;
            margin: 0 auto;
            padding: 20px;
        }

        .header {
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 30px;
            border-radius: 10px;
            margin-bottom: 30px;
            box-shadow: 0 4px 6px rgba(0,0,0,0.1);
        }

        .header h1 {
            font-size: 2.5em;
            margin-bottom: 10px;
        }

        .target-url {
            color: #ffd700;
            font-weight: bold;
        }

        .scan-time {
            opacity: 0.9;
            font-size: 0.9em;
        }

        .summary-section {
            background: white;
            padding: 30px;
            border-radius: 10px;
            margin-bottom: 30px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }

        .summary-section h2 {
            color: #333;
            margin-bottom: 20px;
            font-size: 1.8em;
        }

        .stats-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
            gap: 20px;
        }

        .stat-card {
            background: #f8f9fa;
            padding: 20px;
            border-radius: 8px;
            text-align: center;
            border-left: 4px solid #007bff;
        }

        .stat-card.critical {
            border-left-color: #dc3545;
        }

        .stat-card.high {
            border-left-color: #fd7e14;
        }

        .stat-card.medium {
            border-left-color: #ffc107;
        }

        .stat-card.low {
            border-left-color: #28a745;
        }

        .stat-number {
            font-size: 2em;
            font-weight: bold;
            color: #333;
        }

        .stat-label {
            color: #666;
            font-size: 0.9em;
            margin-top: 5px;
        }

        .results-section {
            background: white;
            padding: 30px;
            border-radius: 10px;
            margin-bottom: 30px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }

        .results-section h2 {
            color: #333;
            margin-bottom: 20px;
            font-size: 1.8em;
        }

        .filter-controls {
            margin-bottom: 20px;
            display: flex;
            gap: 15px;
            flex-wrap: wrap;
        }

        .filter-controls input,
        .filter-controls select {
            padding: 10px;
            border: 1px solid #ddd;
            border-radius: 5px;
            font-size: 14px;
        }

        .filter-controls input {
            flex: 1;
            min-width: 200px;
        }

        .table-container {
            overflow-x: auto;
        }

        .results-table {
            width: 100%;
            border-collapse: collapse;
            margin-top: 10px;
        }

        .results-table th,
        .results-table td {
            padding: 12px;
            text-align: left;
            border-bottom: 1px solid #ddd;
        }

        .results-table th {
            background-color: #f8f9fa;
            font-weight: 600;
            color: #333;
        }

        .results-table tr:hover {
            background-color: #f5f5f5;
        }

        .severity-badge {
            padding: 4px 8px;
            border-radius: 4px;
            font-size: 0.8em;
            font-weight: bold;
            text-transform: uppercase;
        }

        .severity-badge.critical {
            background-color: #dc3545;
            color: white;
        }

        .severity-badge.high {
            background-color: #fd7e14;
            color: white;
        }

        .severity-badge.medium {
            background-color: #ffc107;
            color: #333;
        }

        .severity-badge.low,
        .severity-badge.info {
            background-color: #28a745;
            color: white;
        }

        .status-code {
            padding: 4px 8px;
            border-radius: 4px;
            font-weight: bold;
            font-family: monospace;
        }

        .status-200 { background-color: #d4edda; color: #155724; }
        .status-301, .status-302 { background-color: #d1ecf1; color: #0c5460; }
        .status-401, .status-403 { background-color: #f8d7da; color: #721c24; }
        .status-404 { background-color: #f5c6cb; color: #721c24; }
        .status-500 { background-color: #f8d7da; color: #721c24; }

        .file-type {
            padding: 4px 8px;
            border-radius: 4px;
            font-size: 0.8em;
            background-color: #e9ecef;
            color: #495057;
        }

        .port-state {
            padding: 4px 8px;
            border-radius: 4px;
            font-weight: bold;
            font-size: 0.8em;
        }

        .port-state.open {
            background-color: #d4edda;
            color: #155724;
        }

        .port-state.closed {
            background-color: #f8d7da;
            color: #721c24;
        }

        .port-state.filtered {
            background-color: #fff3cd;
            color: #856404;
        }

        .no-results {
            text-align: center;
            color: #666;
            font-style: italic;
            padding: 40px;
        }

        .footer {
            text-align: center;
            padding: 20px;
            color: #666;
            border-top: 1px solid #ddd;
            margin-top: 30px;
        }

        a {
            color: #007bff;
            text-decoration: none;
        }

        a:hover {
            text-decoration: underline;
        }

        @media (max-width: 768px) {
            .container {
                padding: 10px;
            }

            .header {
                padding: 20px;
            }

            .header h1 {
                font-size: 2em;
            }

            .stats-grid {
                grid-template-columns: repeat(2, 1fr);
            }

            .filter-controls {
                flex-direction: column;
            }

            .filter-controls input {
                min-width: auto;
            }
        }
        """

    def _get_javascript(self) -> str:
        """Get JavaScript code for the HTML report."""
        return """
        // Set generation time
        document.addEventListener('DOMContentLoaded', function() {
            document.getElementById('generation-time').textContent = new Date().toLocaleString();
        });

        // Filter table function
        function filterTable(tableId, filterValue) {
            const table = document.getElementById(tableId);
            const rows = table.getElementsByTagName('tbody')[0].getElementsByTagName('tr');

            for (let i = 0; i < rows.length; i++) {
                const row = rows[i];
                const cells = row.getElementsByTagName('td');
                let found = false;

                for (let j = 0; j < cells.length; j++) {
                    const cellText = cells[j].textContent || cells[j].innerText;
                    if (cellText.toLowerCase().indexOf(filterValue.toLowerCase()) > -1) {
                        found = true;
                        break;
                    }
                }

                row.style.display = found ? '' : 'none';
            }
        }

        // Filter by severity function
        function filterBySeverity(tableId, severityValue) {
            const table = document.getElementById(tableId);
            const rows = table.getElementsByTagName('tbody')[0].getElementsByTagName('tr');

            for (let i = 0; i < rows.length; i++) {
                const row = rows[i];
                if (severityValue === '') {
                    row.style.display = '';
                } else {
                    const hasClass = row.classList.contains(severityValue);
                    row.style.display = hasClass ? '' : 'none';
                }
            }
        }

        // Export functions
        function exportToCSV(tableId, filename) {
            const table = document.getElementById(tableId);
            const rows = table.querySelectorAll('tr');
            const csv = [];

            for (let i = 0; i < rows.length; i++) {
                const row = rows[i];
                const cols = row.querySelectorAll('td, th');
                const csvRow = [];

                for (let j = 0; j < cols.length; j++) {
                    csvRow.push('"' + cols[j].textContent.replace(/"/g, '""') + '"');
                }

                csv.push(csvRow.join(','));
            }

            const csvContent = csv.join('\\n');
            const blob = new Blob([csvContent], { type: 'text/csv' });
            const url = window.URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = filename;
            a.click();
            window.URL.revokeObjectURL(url);
        }

        // Add export buttons
        document.addEventListener('DOMContentLoaded', function() {
            const sections = document.querySelectorAll('.results-section');
            sections.forEach(function(section) {
                const table = section.querySelector('table');
                if (table) {
                    const controls = section.querySelector('.filter-controls');
                    if (controls) {
                        const exportBtn = document.createElement('button');
                        exportBtn.textContent = '导出CSV';
                        exportBtn.style.padding = '10px 15px';
                        exportBtn.style.backgroundColor = '#007bff';
                        exportBtn.style.color = 'white';
                        exportBtn.style.border = 'none';
                        exportBtn.style.borderRadius = '5px';
                        exportBtn.style.cursor = 'pointer';
                        exportBtn.onclick = function() {
                            const filename = table.id.replace('-table', '') + '_results.csv';
                            exportToCSV(table.id, filename);
                        };
                        controls.appendChild(exportBtn);
                    }
                }
            });
        });
        """
