"""
YunseeScan Tools - Report Generator

This module provides report generation utilities for YunseeScan Tools.
"""

import json
import yaml
import csv
import html
from pathlib import Path
from typing import Dict, List, Any, Optional
from datetime import datetime
import jinja2


class ReportGenerator:
    """
    Report generation utility class.
    
    This class provides methods for generating various types of reports
    from scan results in different formats.
    """
    
    def __init__(self, template_dir: str = "templates"):
        """
        Initialize the report generator.
        
        Args:
            template_dir: Directory containing report templates
        """
        self.template_dir = Path(template_dir)
        self.template_dir.mkdir(exist_ok=True)
        
        # Initialize Jinja2 environment
        self.jinja_env = jinja2.Environment(
            loader=jinja2.FileSystemLoader(str(self.template_dir)),
            autoescape=jinja2.select_autoescape(['html', 'xml'])
        )
        
        # Create default templates if they don't exist
        self._create_default_templates()
        self._create_quick_scan_template()
    
    def _create_default_templates(self):
        """Create default report templates."""
        # Enhanced HTML template with comprehensive vulnerability information
        html_template = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>YunseeScan 安全扫描报告</title>
    <style>
        * { box-sizing: border-box; }
        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            margin: 0; padding: 20px;
            background-color: #f5f5f5;
            line-height: 1.6;
        }
        .container { max-width: 1200px; margin: 0 auto; background: white; padding: 30px; border-radius: 10px; box-shadow: 0 0 20px rgba(0,0,0,0.1); }
        .header {
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white; padding: 30px; border-radius: 10px; margin-bottom: 30px; text-align: center;
        }
        .header h1 { margin: 0; font-size: 2.5em; font-weight: 300; }
        .header .subtitle { font-size: 1.2em; opacity: 0.9; margin-top: 10px; }
        .timestamp { color: rgba(255,255,255,0.8); font-size: 0.9em; margin-top: 15px; }

        .section { margin: 30px 0; }
        .section h2 {
            color: #333; border-bottom: 3px solid #667eea; padding-bottom: 10px;
            font-size: 1.8em; margin-bottom: 20px;
        }

        .summary-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(250px, 1fr)); gap: 20px; margin: 20px 0; }
        .summary-card {
            background: #f8f9fa; border-left: 4px solid #667eea; padding: 20px; border-radius: 5px;
            transition: transform 0.2s; cursor: pointer;
        }
        .summary-card:hover { transform: translateY(-2px); box-shadow: 0 4px 12px rgba(0,0,0,0.1); }
        .summary-card h3 { margin: 0 0 10px 0; color: #667eea; font-size: 1.1em; }
        .summary-card .value { font-size: 1.5em; font-weight: bold; color: #333; }

        .stats-table { width: 100%; border-collapse: collapse; margin: 20px 0; background: white; border-radius: 8px; overflow: hidden; }
        .stats-table th, .stats-table td { padding: 15px; text-align: left; border-bottom: 1px solid #eee; }
        .stats-table th { background: #667eea; color: white; font-weight: 600; }
        .stats-table tr:hover { background: #f8f9fa; }

        .vulnerability {
            border: 1px solid #ddd; margin: 15px 0; padding: 20px; border-radius: 8px;
            background: white; box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }
        .vuln-critical { border-left: 5px solid #dc3545; }
        .vuln-high { border-left: 5px solid #fd7e14; }
        .vuln-medium { border-left: 5px solid #ffc107; }
        .vuln-low { border-left: 5px solid #28a745; }
        .vuln-info { border-left: 5px solid #17a2b8; }

        .vuln-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 15px; }
        .vuln-title { font-size: 1.3em; font-weight: bold; color: #333; margin: 0; }
        .vuln-severity {
            padding: 5px 15px; border-radius: 20px; color: white; font-size: 0.9em; font-weight: bold;
            text-transform: uppercase;
        }
        .severity-critical { background: #dc3545; }
        .severity-high { background: #fd7e14; }
        .severity-medium { background: #ffc107; color: #333; }
        .severity-low { background: #28a745; }
        .severity-info { background: #17a2b8; }

        .vuln-details { display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 15px; }
        .detail-item { background: #f8f9fa; padding: 15px; border-radius: 5px; }
        .detail-label { font-weight: bold; color: #667eea; margin-bottom: 5px; }
        .detail-value { color: #333; word-break: break-all; }
        .code { background: #2d3748; color: #e2e8f0; padding: 10px; border-radius: 5px; font-family: 'Courier New', monospace; overflow-x: auto; }

        .js-sensitive { margin: 15px 0; padding: 15px; background: #fff3cd; border: 1px solid #ffeaa7; border-radius: 5px; }
        .js-file { margin: 10px 0; padding: 10px; background: white; border-radius: 5px; border-left: 3px solid #17a2b8; }

        .input-points { background: #e7f3ff; padding: 20px; border-radius: 8px; margin: 20px 0; }
        .input-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 15px; margin-top: 15px; }
        .input-card { background: white; padding: 15px; border-radius: 5px; border-left: 3px solid #667eea; }

        .toc { background: #f8f9fa; padding: 20px; border-radius: 8px; margin: 20px 0; }
        .toc ul { list-style: none; padding: 0; }
        .toc li { margin: 5px 0; }
        .toc a { color: #667eea; text-decoration: none; }
        .toc a:hover { text-decoration: underline; }

        @media (max-width: 768px) {
            .container { padding: 15px; }
            .summary-grid { grid-template-columns: 1fr; }
            .vuln-details { grid-template-columns: 1fr; }
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>YunseeScan 安全扫描报告</h1>
            <div class="subtitle">多阶段Web安全扫描工具</div>
            <p class="timestamp">报告生成时间: {{ scan_date }}</p>
        </div>

        <!-- 目录 -->
        <div class="section">
            <h2>📋 报告目录</h2>
            <div class="toc">
                <ul>
                    <li><a href="#summary">📊 扫描摘要</a></li>
                    <li><a href="#vulnerabilities">🔍 漏洞详情</a></li>
                    <li><a href="#js-sensitive">📄 JS敏感信息</a></li>
                    <li><a href="#input-points">🎯 输入点分析</a></li>
                    <li><a href="#statistics">📈 统计信息</a></li>
                </ul>
            </div>
        </div>

        <!-- 扫描摘要 -->
        <div class="section" id="summary">
            <h2>📊 扫描摘要</h2>
            <div class="summary-grid">
                <div class="summary-card">
                    <h3>目标URL</h3>
                    <div class="value">{{ target_url }}</div>
                </div>
                <div class="summary-card">
                    <h3>扫描模式</h3>
                    <div class="value">{{ scan_mode }}</div>
                </div>
                <div class="summary-card">
                    <h3>扫描状态</h3>
                    <div class="value">{{ scan_status }}</div>
                </div>
                <div class="summary-card">
                    <h3>扫描时长</h3>
                    <div class="value">{{ scan_duration }}秒</div>
                </div>
                <div class="summary-card">
                    <h3>发现漏洞</h3>
                    <div class="value">{{ vulnerability_count }}个</div>
                </div>
                <div class="summary-card">
                    <h3>JS敏感信息</h3>
                    <div class="value">{{ js_sensitive_count | default(0) }}个</div>
                </div>
                <div class="summary-card">
                    <h3>输入点</h3>
                    <div class="value">{{ input_points_count | default(0) }}个</div>
                </div>
                <div class="summary-card">
                    <h3>扫描页面</h3>
                    <div class="value">{{ pages_count | default(0) }}个</div>
                </div>
            </div>
        </div>

        <!-- 漏洞详情 -->
        {% if vulnerabilities %}
        <div class="section" id="vulnerabilities">
            <h2>🔍 漏洞详情 ({{ vulnerabilities|length }}个)</h2>
            {% for vuln in vulnerabilities %}
            <div class="vulnerability vuln-{{ vuln.severity.lower() }}">
                <div class="vuln-header">
                    <h3 class="vuln-title">{{ vuln.type }}</h3>
                    <span class="vuln-severity severity-{{ vuln.severity.lower() }}">{{ vuln.severity }}</span>
                </div>
                <div class="vuln-details">
                    {% if vuln.parameter %}
                    <div class="detail-item">
                        <div class="detail-label">漏洞参数</div>
                        <div class="detail-value">{{ vuln.parameter }}</div>
                    </div>
                    {% endif %}
                    {% if vuln.url %}
                    <div class="detail-item">
                        <div class="detail-label">漏洞页面</div>
                        <div class="detail-value">{{ vuln.url }}</div>
                    </div>
                    {% endif %}
                    {% if vuln.method %}
                    <div class="detail-item">
                        <div class="detail-label">请求方法</div>
                        <div class="detail-value">{{ vuln.method }}</div>
                    </div>
                    {% endif %}
                    {% if vuln.confidence %}
                    <div class="detail-item">
                        <div class="detail-label">置信度</div>
                        <div class="detail-value">{{ vuln.confidence }}</div>
                    </div>
                    {% endif %}
                    {% if vuln.payload %}
                    <div class="detail-item">
                        <div class="detail-label">测试Payload</div>
                        <div class="detail-value code">{{ vuln.payload }}</div>
                    </div>
                    {% endif %}
                    {% if vuln.evidence %}
                    <div class="detail-item">
                        <div class="detail-label">漏洞证据</div>
                        <div class="detail-value code">{{ vuln.evidence }}</div>
                    </div>
                    {% endif %}
                    {% if vuln.impact %}
                    <div class="detail-item">
                        <div class="detail-label">影响描述</div>
                        <div class="detail-value">{{ vuln.impact }}</div>
                    </div>
                    {% endif %}
                    {% if vuln.recommendation %}
                    <div class="detail-item">
                        <div class="detail-label">修复建议</div>
                        <div class="detail-value">{{ vuln.recommendation }}</div>
                    </div>
                    {% endif %}
                </div>
            </div>
            {% endfor %}
        </div>
        {% endif %}

        <!-- JS敏感信息 -->
        {% if js_sensitive_findings %}
        <div class="section" id="js-sensitive">
            <h2>📄 JavaScript敏感信息 ({{ js_sensitive_findings|length }}个)</h2>
            {% for finding in js_sensitive_findings %}
            <div class="js-sensitive">
                <div class="vuln-header">
                    <h4>{{ finding.type }}</h4>
                    <span class="vuln-severity severity-{{ finding.severity.lower() }}">{{ finding.severity }}</span>
                </div>
                <div class="js-file">
                    <div class="detail-label">文件位置</div>
                    <div class="detail-value">{{ finding.file_url }}</div>
                    {% if finding.line_number %}
                    <div class="detail-label">行号</div>
                    <div class="detail-value">第{{ finding.line_number }}行</div>
                    {% endif %}
                    <div class="detail-label">敏感内容</div>
                    <div class="detail-value code">{{ finding.value }}</div>
                    {% if finding.context %}
                    <div class="detail-label">上下文</div>
                    <div class="detail-value code">{{ finding.context }}</div>
                    {% endif %}
                </div>
            </div>
            {% endfor %}
        </div>
        {% endif %}

        <!-- 输入点分析 -->
        {% if input_points %}
        <div class="section" id="input-points">
            <h2>🎯 输入点分析 ({{ input_points|length }}个)</h2>
            <div class="input-points">
                <h3>发现的输入点</h3>
                <div class="input-grid">
                    {% for input in input_points %}
                    <div class="input-card">
                        <div class="detail-label">参数名称</div>
                        <div class="detail-value">{{ input.name }}</div>
                        <div class="detail-label">输入类型</div>
                        <div class="detail-value">{{ input.type }}</div>
                        <div class="detail-label">来源</div>
                        <div class="detail-value">{{ input.source }}</div>
                        {% if input.form_action %}
                        <div class="detail-label">表单地址</div>
                        <div class="detail-value">{{ input.form_action }}</div>
                        {% endif %}
                        <div class="detail-label">可测试</div>
                        <div class="detail-value">{{ '是' if input.testable else '否' }}</div>
                    </div>
                    {% endfor %}
                </div>
            </div>
        </div>
        {% endif %}

        <!-- 统计信息 -->
        <div class="section" id="statistics">
            <h2>📈 详细统计</h2>
            <table class="stats-table">
                <thead>
                    <tr>
                        <th>统计项目</th>
                        <th>数量</th>
                        <th>说明</th>
                    </tr>
                </thead>
                <tbody>
                    <tr>
                        <td>扫描页面数</td>
                        <td>{{ pages_count | default(0) }}</td>
                        <td>成功爬取并分析的页面数量</td>
                    </tr>
                    <tr>
                        <td>发现表单数</td>
                        <td>{{ forms_count | default(0) }}</td>
                        <td>页面中发现的HTML表单数量</td>
                    </tr>
                    <tr>
                        <td>JavaScript文件</td>
                        <td>{{ js_files_count | default(0) }}</td>
                        <td>发现并分析的JS文件数量</td>
                    </tr>
                    <tr>
                        <td>输入点总数</td>
                        <td>{{ input_points_count | default(0) }}</td>
                        <td>发现的所有输入点数量</td>
                    </tr>
                    <tr>
                        <td>可测试输入点</td>
                        <td>{{ testable_inputs_count | default(0) }}</td>
                        <td>可以进行漏洞测试的输入点</td>
                    </tr>
                    <tr>
                        <td>漏洞总数</td>
                        <td>{{ vulnerability_count }}</td>
                        <td>发现的所有安全漏洞数量</td>
                    </tr>
                    <tr>
                        <td>高危漏洞</td>
                        <td>{{ high_vulns_count | default(0) }}</td>
                        <td>严重程度为High/Critical的漏洞</td>
                    </tr>
                    <tr>
                        <td>JS敏感信息</td>
                        <td>{{ js_sensitive_count | default(0) }}</td>
                        <td>JavaScript中发现的敏感信息</td>
                    </tr>
                </tbody>
            </table>
        </div>

        <!-- 发现的URL -->
        {% if discovered_urls %}
        <div class="section">
            <h2>🌐 发现的URL ({{ discovered_urls|length }}个)</h2>
            <table class="stats-table">
                <thead>
                    <tr>
                        <th>URL</th>
                        <th>状态码</th>
                        <th>内容类型</th>
                        <th>内容长度</th>
                    </tr>
                </thead>
                <tbody>
                    {% for url in discovered_urls %}
                    <tr>
                        <td>{{ url.url }}</td>
                        <td>{{ url.status_code }}</td>
                        <td>{{ url.content_type }}</td>
                        <td>{{ url.content_length }}</td>
                    </tr>
                    {% endfor %}
                </tbody>
            </table>
        </div>
        {% endif %}

        <!-- 页脚 -->
        <div class="section">
            <div style="text-align: center; padding: 20px; color: #666; border-top: 1px solid #eee;">
                <p>📊 报告由 <strong>YunseeScan Tools v1.0</strong> 生成</p>
                <p>🔒 多阶段Web安全扫描工具 | 🕒 {{ scan_date }}</p>
            </div>
        </div>
    </div>
</body>
</html>"""
        
        # Save HTML template
        html_template_path = self.template_dir / "report.html.j2"
        if not html_template_path.exists():
            with open(html_template_path, 'w', encoding='utf-8') as f:
                f.write(html_template)
        
        # Markdown template
        md_template = """# YunseeScan 安全扫描报告

**生成时间:** {{ scan_date }}

## 扫描摘要

| 参数 | 值 |
|------|-----|
| 目标URL | {{ target_url }} |
| 扫描模式 | {{ scan_mode }} |
| 扫描状态 | {{ scan_status }} |
| 扫描时长 | {{ scan_duration }}秒 |
| 发现漏洞数 | {{ vulnerability_count }} |

{% if vulnerabilities %}
## 发现的漏洞

{% for vuln in vulnerabilities %}
### {{ vuln.type }}

- **严重程度:** {{ vuln.severity }}
- **描述:** {{ vuln.description }}
{% if vuln.url %}- **URL:** {{ vuln.url }}{% endif %}
{% if vuln.payload %}- **Payload:** `{{ vuln.payload }}`{% endif %}
{% if vuln.evidence %}- **证据:**
```
{{ vuln.evidence }}
```{% endif %}

---
{% endfor %}
{% endif %}

{% if discovered_urls %}
## 发现的URL

| URL | 状态码 | 内容类型 | 内容长度 |
|-----|--------|----------|----------|
{% for url in discovered_urls %}| {{ url.url }} | {{ url.status_code }} | {{ url.content_type }} | {{ url.content_length }} |
{% endfor %}
{% endif %}

---
*报告由 YunseeScan Tools 生成*
"""
        
        # Save Markdown template
        md_template_path = self.template_dir / "report.md.j2"
        if not md_template_path.exists():
            with open(md_template_path, 'w', encoding='utf-8') as f:
                f.write(md_template)
    
    def generate_html_report(self, scan_data: Dict[str, Any], output_path: str = None) -> str:
        """
        Generate HTML report from scan data.
        
        Args:
            scan_data: Scan result data
            output_path: Output file path
            
        Returns:
            Path to generated report
        """
        if output_path is None:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_path = f"output/reports/scan_report_{timestamp}.html"
        
        output_path = Path(output_path)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        
        # Choose template based on scan mode
        scan_mode = scan_data.get('mode', '').lower()
        if scan_mode == 'quick':
            template_data = self._prepare_quick_scan_template_data(scan_data)
            template = self.jinja_env.get_template("quick_scan_report.html.j2")
        else:
            template_data = self._prepare_enhanced_template_data(scan_data)
            template = self.jinja_env.get_template("report.html.j2")

        html_content = template.render(**template_data)
        
        # Save report
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write(html_content)
        
        return str(output_path)

    def _prepare_enhanced_template_data(self, scan_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Prepare comprehensive template data for HTML report generation.

        Args:
            scan_data: Raw scan result data

        Returns:
            Enhanced template data dictionary
        """
        # Extract basic scan information
        results = scan_data.get('results', {})

        # Handle nested results structure
        if 'results' in results:
            nested_results = results['results']
            # Use nested results for data extraction
            results = nested_results

        # Extract vulnerability scanner results - check both levels
        vuln_list = []
        vuln_stats = {}

        # Handle quick scan structure
        if 'vulnerabilities' in results and isinstance(results['vulnerabilities'], dict):
            vuln_results = results['vulnerabilities']
            # Quick scan vulnerability structure
            if 'results' in vuln_results and 'vulnerabilities' in vuln_results['results']:
                vuln_list = vuln_results['results']['vulnerabilities']
            elif 'vulnerabilities' in vuln_results:
                vuln_list = vuln_results['vulnerabilities']

            # Extract vulnerability statistics
            if 'statistics' in vuln_results:
                vuln_stats = vuln_results['statistics']
        else:
            # Standard scan structure
            vuln_results = results.get('vulnerability_results', {})
            if not vuln_results:
                # If not found, check if results itself contains vulnerability data
                vuln_results = results

            if vuln_results and ('results' in vuln_results or 'vulnerabilities' in vuln_results or 'statistics' in vuln_results):
                if 'results' in vuln_results and 'vulnerabilities' in vuln_results['results']:
                    vuln_list = vuln_results['results']['vulnerabilities']
                elif 'vulnerabilities' in vuln_results:
                    vuln_list = vuln_results['vulnerabilities']

                # Extract vulnerability statistics
                if 'statistics' in vuln_results:
                    vuln_stats = vuln_results['statistics']

        # Ensure vuln_list is a list
        if not isinstance(vuln_list, list):
            vuln_list = []

        # Extract JS sensitive information
        js_findings = []
        js_stats = {}

        # Check for JS results - try multiple possible locations
        js_results = results.get('js_results', {})
        if not js_results:
            # Check if JS results are directly in results
            if 'js_sensitive_findings' in results:
                js_findings = results['js_sensitive_findings']
            elif 'sensitive_findings' in results:
                js_findings = results['sensitive_findings']
        else:
            if 'results' in js_results and 'sensitive_findings' in js_results['results']:
                js_findings = js_results['results']['sensitive_findings']
            elif 'sensitive_findings' in js_results:
                js_findings = js_results['sensitive_findings']

            # Extract JS statistics
            if 'statistics' in js_results:
                js_stats = js_results['statistics']

        # Ensure js_findings is a list
        if not isinstance(js_findings, list):
            js_findings = []

        # Extract input points - try multiple possible locations
        input_points = []
        input_stats = {}
        input_results = results.get('input_results', {})
        if not input_results:
            # Check if input data is directly in results
            if 'inputs' in results:
                input_points = results['inputs']
            elif 'input_points' in results:
                input_points = results['input_points']
        else:
            if 'results' in input_results and 'inputs' in input_results['results']:
                input_points = input_results['results']['inputs']
            elif 'inputs' in input_results:
                input_points = input_results['inputs']

            # Extract input statistics
            if 'statistics' in input_results:
                input_stats = input_results['statistics']

        # Ensure input_points is a list
        if not isinstance(input_points, list):
            input_points = []

        # Extract crawler results and pages data
        crawler_data = {}
        pages_data = []
        if 'crawler_results' in results:
            crawler_results = results['crawler_results']
            if 'results' in crawler_results:
                crawler_data = crawler_results['results']
            else:
                crawler_data = crawler_results

        # Extract pages from results
        if 'results' in results and 'pages' in results['results']:
            pages_data = results['results']['pages']
        elif 'pages' in results:
            pages_data = results['pages']

        # Ensure pages_data is a list
        if not isinstance(pages_data, list):
            pages_data = []

        # Calculate comprehensive statistics
        total_vulns = len(vuln_list)
        if total_vulns == 0 and 'vulnerabilities_found' in vuln_stats:
            total_vulns = vuln_stats['vulnerabilities_found']

        # Safe vulnerability severity calculation
        high_vulns = 0
        for v in vuln_list:
            if isinstance(v, dict) and v.get('severity', '').lower() in ['high', 'critical']:
                high_vulns += 1

        # Safe testable inputs calculation
        testable_inputs = 0
        for i in input_points:
            if isinstance(i, dict) and i.get('testable', False):
                testable_inputs += 1

        # Extract comprehensive counts
        pages_count = len(pages_data)
        if pages_count == 0:
            pages_count = crawler_data.get('pages_discovered', 0)

        forms_count = crawler_data.get('forms_discovered', 0)
        if forms_count == 0:
            # Count forms from pages data
            forms_count = sum(len(page.get('forms', [])) for page in pages_data)

        # Extract JS files count from multiple sources
        js_files_count = js_stats.get('files_analyzed', 0)
        if js_files_count == 0:
            js_files_count = crawler_data.get('js_files_discovered', 0)
        if js_files_count == 0 and 'js_files' in crawler_data:
            js_files_count = len(crawler_data['js_files'])

        # Extract JS sensitive findings count
        js_sensitive_count = len(js_findings)
        if js_sensitive_count == 0 and 'sensitive_findings' in js_stats:
            js_sensitive_count = js_stats['sensitive_findings']
        # Also check summary data
        if js_sensitive_count == 0 and 'summary' in results.get('js_results', {}):
            js_sensitive_count = results['js_results']['summary'].get('total_findings', 0)

        # Extract input points count from multiple sources
        input_points_count = len(input_points)
        if input_points_count == 0 and 'inputs_discovered' in input_stats:
            input_points_count = input_stats['inputs_discovered']
        # Check for total inputs from input results
        if input_points_count == 0 and 'results' in results.get('input_results', {}):
            input_data = results['input_results']['results']
            total_inputs = (len(input_data.get('inputs', [])) +
                          len(input_data.get('parameters', [])) +
                          len(input_data.get('ajax_endpoints', [])))
            input_points_count = total_inputs

        testable_inputs_count = testable_inputs
        if testable_inputs_count == 0 and 'testable_inputs' in input_stats:
            testable_inputs_count = input_stats['testable_inputs']
        # Calculate testable inputs from input results
        if testable_inputs_count == 0 and 'results' in results.get('input_results', {}):
            input_data = results['input_results']['results']
            testable_count = 0
            for inp in input_data.get('inputs', []):
                if inp.get('testable', False):
                    testable_count += 1
            for param in input_data.get('parameters', []):
                if param.get('testable', False):
                    testable_count += 1
            testable_inputs_count = testable_count

        # Prepare comprehensive template data
        template_data = {
            # Basic scan information
            'scan_date': datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            'target_url': scan_data.get('target', 'Unknown'),
            'scan_mode': scan_data.get('mode', 'Unknown').upper(),
            'scan_status': scan_data.get('status', 'Unknown'),
            'scan_duration': f"{scan_data.get('duration', 0):.2f}",

            # Vulnerability information
            'vulnerabilities': vuln_list,
            'vulnerability_count': total_vulns,
            'high_vulns_count': high_vulns,

            # JS sensitive information
            'js_sensitive_findings': js_findings,
            'js_sensitive_count': js_sensitive_count,

            # Input points analysis
            'input_points': input_points,
            'input_points_count': input_points_count,
            'testable_inputs_count': testable_inputs_count,

            # Crawler statistics
            'pages_count': pages_count,
            'forms_count': forms_count,
            'js_files_count': js_files_count,

            # Additional discovered content
            'discovered_urls': results.get('discovered_urls', []),

            # Form analysis results
            'form_results': results.get('form_results', {}),

            # CVE detection results
            'cve_results': results.get('cve_results', {}),

            # Debug information (can be removed later)
            'debug_vuln_stats': vuln_stats,
            'debug_js_stats': js_stats,
            'debug_input_stats': input_stats,
        }

        return template_data

    def _prepare_quick_scan_template_data(self, scan_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Prepare template data specifically for quick scan reports.

        Args:
            scan_data: Quick scan result data

        Returns:
            Template data optimized for quick scan display
        """
        # Extract quick scan results
        results = scan_data.get('results', {})



        # Extract port scan results
        ports_data = []
        open_ports_count = 0

        # Navigate to the correct path: results.results.ports.results
        if 'results' in results and 'ports' in results['results']:
            port_results = results['results']['ports']
            if isinstance(port_results, dict) and 'results' in port_results:
                port_list = port_results['results']
                if isinstance(port_list, list):
                    # Process each port
                    for port_info in port_list:
                        if isinstance(port_info, dict) and port_info.get('status') == 'open':
                            # Clean banner text
                            banner = port_info.get('banner', '')
                            if banner:
                                # Remove control characters and limit length
                                banner = banner.replace('\r', '').replace('\n', ' ').strip()[:50]

                            ports_data.append({
                                'port': port_info.get('port', 'Unknown'),
                                'protocol': 'TCP',  # Default protocol
                                'service': port_info.get('service', 'Unknown'),
                                'version': banner if banner else 'Unknown',
                                'risk_level': port_info.get('severity', 'Info')
                            })
                    open_ports_count = len(ports_data)

        # Extract fingerprint results
        fingerprint_data = []
        technologies_count = 0
        all_techs = []

        # Navigate to the correct path: results.results.fingerprints.results
        if 'results' in results and 'fingerprints' in results['results']:
            fingerprint_results = results['results']['fingerprints']
            if isinstance(fingerprint_results, dict) and 'results' in fingerprint_results:
                fp_results = fingerprint_results['results']

                # Frameworks
                frameworks = fp_results.get('frameworks', [])
                if isinstance(frameworks, list):
                    for fw in frameworks:
                        if isinstance(fw, dict):
                            fingerprint_data.append({
                                'type': 'Framework',
                                'name': fw.get('name', 'Unknown'),
                                'version': fw.get('version', 'Unknown'),
                                'confidence': f"{fw.get('confidence', 'Unknown')}%"
                            })
                            all_techs.append(fw.get('name', 'Unknown'))

                # CMS
                cms_list = fp_results.get('cms', [])
                if isinstance(cms_list, list):
                    for cms in cms_list:
                        if isinstance(cms, dict):
                            fingerprint_data.append({
                                'type': 'CMS',
                                'name': cms.get('name', 'Unknown'),
                                'version': cms.get('version', 'Unknown'),
                                'confidence': f"{cms.get('confidence', 'Unknown')}%"
                            })
                            all_techs.append(cms.get('name', 'Unknown'))

                # Servers
                servers = fp_results.get('servers', [])
                if isinstance(servers, list):
                    for server in servers:
                        if isinstance(server, dict):
                            fingerprint_data.append({
                                'type': 'Server',
                                'name': server.get('name', 'Unknown'),
                                'version': server.get('version', 'Unknown'),
                                'confidence': f"{server.get('confidence', 'Unknown')}%"
                            })
                            all_techs.append(server.get('name', 'Unknown'))

                # Technologies
                technologies = fp_results.get('technologies', [])
                if isinstance(technologies, list):
                    for tech in technologies:
                        if isinstance(tech, dict):
                            fingerprint_data.append({
                                'type': 'Technology',
                                'name': tech.get('name', 'Unknown'),
                                'version': tech.get('version', 'Unknown'),
                                'confidence': f"{tech.get('confidence', 'Unknown')}%"
                            })
                            all_techs.append(tech.get('name', 'Unknown'))

                # JavaScript Libraries
                js_libraries = fp_results.get('javascript_libraries', [])
                if isinstance(js_libraries, list):
                    for js_lib in js_libraries:
                        if isinstance(js_lib, dict):
                            fingerprint_data.append({
                                'type': 'JavaScript Library',
                                'name': js_lib.get('name', 'Unknown'),
                                'version': js_lib.get('version', 'Unknown'),
                                'confidence': f"{js_lib.get('confidence', 'Unknown')}%"
                            })
                            all_techs.append(js_lib.get('name', 'Unknown'))

                technologies_count = len(all_techs)

        # Extract vulnerability results
        vulnerabilities = []
        vulnerabilities_count = 0
        vuln_results = results.get('vulnerabilities', {})
        if isinstance(vuln_results, dict) and 'results' in vuln_results:
            vuln_list = vuln_results['results'].get('vulnerabilities', [])
            if isinstance(vuln_list, list):
                for vuln in vuln_list:
                    if isinstance(vuln, dict):
                        vulnerabilities.append({
                            'type': vuln.get('type', 'Unknown'),
                            'severity': vuln.get('severity', 'Info'),
                            'description': vuln.get('description', 'No description'),
                            'url': vuln.get('url', 'N/A')
                        })
                vulnerabilities_count = len(vulnerabilities)

        # Determine risk level
        risk_level = "低风险"
        if vulnerabilities_count > 0:
            high_risk_vulns = [v for v in vulnerabilities if v.get('severity', '').lower() in ['high', 'critical']]
            if high_risk_vulns:
                risk_level = "高风险"
            else:
                medium_risk_vulns = [v for v in vulnerabilities if v.get('severity', '').lower() == 'medium']
                if medium_risk_vulns:
                    risk_level = "中风险"
                else:
                    risk_level = "低风险"

        # Prepare template data
        template_data = {
            # Basic scan information
            'scan_date': datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            'target_url': scan_data.get('target', 'Unknown'),
            'scan_mode': scan_data.get('mode', 'Unknown').upper(),
            'scan_status': scan_data.get('status', 'Unknown'),
            'scan_duration': f"{scan_data.get('duration', 0):.2f}",

            # Quick scan specific data
            'ports_data': ports_data,
            'open_ports_count': open_ports_count,
            'fingerprint_data': fingerprint_data,
            'technologies_count': technologies_count,
            'vulnerabilities': vulnerabilities,
            'vulnerabilities_count': vulnerabilities_count,
            'risk_level': risk_level,
            'all_technologies': list(set(all_techs))
        }

        return template_data

    def generate_markdown_report(self, scan_data: Dict[str, Any], output_path: str = None) -> str:
        """
        Generate Markdown report from scan data.
        
        Args:
            scan_data: Scan result data
            output_path: Output file path
            
        Returns:
            Path to generated report
        """
        if output_path is None:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_path = f"output/reports/scan_report_{timestamp}.md"
        
        output_path = Path(output_path)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        
        # Prepare template data
        template_data = {
            'scan_date': datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            'target_url': scan_data.get('target', 'Unknown'),
            'scan_mode': scan_data.get('mode', 'Unknown').upper(),
            'scan_status': scan_data.get('status', 'Unknown'),
            'scan_duration': f"{scan_data.get('duration', 0):.2f}",
            'vulnerability_count': len(scan_data.get('results', {}).get('vulnerabilities', [])),
            'vulnerabilities': scan_data.get('results', {}).get('vulnerabilities', []),
            'discovered_urls': scan_data.get('results', {}).get('discovered_urls', [])
        }
        
        # Render template
        template = self.jinja_env.get_template("report.md.j2")
        md_content = template.render(**template_data)
        
        # Save report
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write(md_content)
        
        return str(output_path)
    
    def generate_json_report(self, scan_data: Dict[str, Any], output_path: str = None) -> str:
        """
        Generate JSON report from scan data.
        
        Args:
            scan_data: Scan result data
            output_path: Output file path
            
        Returns:
            Path to generated report
        """
        if output_path is None:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_path = f"output/reports/scan_report_{timestamp}.json"
        
        output_path = Path(output_path)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        
        # Add metadata to scan data
        report_data = {
            'report_metadata': {
                'generated_at': datetime.now().isoformat(),
                'tool': 'YunseeScan Tools',
                'version': '1.0.0'
            },
            'scan_data': scan_data
        }
        
        # Save report
        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(report_data, f, indent=2, ensure_ascii=False, default=str)
        
        return str(output_path)
    
    def generate_yaml_report(self, scan_data: Dict[str, Any], output_path: str = None) -> str:
        """
        Generate YAML report from scan data.
        
        Args:
            scan_data: Scan result data
            output_path: Output file path
            
        Returns:
            Path to generated report
        """
        if output_path is None:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_path = f"output/reports/scan_report_{timestamp}.yaml"
        
        output_path = Path(output_path)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        
        # Add metadata to scan data
        report_data = {
            'report_metadata': {
                'generated_at': datetime.now().isoformat(),
                'tool': 'YunseeScan Tools',
                'version': '1.0.0'
            },
            'scan_data': scan_data
        }
        
        # Save report
        with open(output_path, 'w', encoding='utf-8') as f:
            yaml.dump(report_data, f, default_flow_style=False, allow_unicode=True)
        
        return str(output_path)
    
    def generate_csv_report(self, scan_data: Dict[str, Any], output_path: str = None) -> str:
        """
        Generate CSV report from scan data.
        
        Args:
            scan_data: Scan result data
            output_path: Output file path
            
        Returns:
            Path to generated report
        """
        if output_path is None:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_path = f"output/reports/scan_report_{timestamp}.csv"
        
        output_path = Path(output_path)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        
        # Prepare CSV data
        csv_data = []
        
        # Add scan summary
        csv_data.append({
            'Type': 'Scan Summary',
            'Target URL': scan_data.get('target', 'Unknown'),
            'Scan Mode': scan_data.get('mode', 'Unknown'),
            'Status': scan_data.get('status', 'Unknown'),
            'Duration (seconds)': f"{scan_data.get('duration', 0):.2f}",
            'Vulnerability Count': len(scan_data.get('results', {}).get('vulnerabilities', []))
        })
        
        # Add vulnerabilities
        vulnerabilities = scan_data.get('results', {}).get('vulnerabilities', [])
        for vuln in vulnerabilities:
            csv_data.append({
                'Type': 'Vulnerability',
                'Vulnerability Type': vuln.get('type', ''),
                'Severity': vuln.get('severity', ''),
                'Description': vuln.get('description', ''),
                'URL': vuln.get('url', ''),
                'Payload': vuln.get('payload', ''),
                'Evidence': vuln.get('evidence', '')
            })
        
        # Add discovered URLs
        discovered_urls = scan_data.get('results', {}).get('discovered_urls', [])
        for url_data in discovered_urls:
            csv_data.append({
                'Type': 'Discovered URL',
                'URL': url_data.get('url', ''),
                'Status Code': url_data.get('status_code', ''),
                'Content Type': url_data.get('content_type', ''),
                'Content Length': url_data.get('content_length', '')
            })
        
        # Save CSV report
        if csv_data:
            fieldnames = csv_data[0].keys()
            with open(output_path, 'w', newline='', encoding='utf-8') as f:
                writer = csv.DictWriter(f, fieldnames=fieldnames)
                writer.writeheader()
                writer.writerows(csv_data)
        
        return str(output_path)
    
    def generate_all_reports(self, scan_data: Dict[str, Any], output_dir: str = "output/reports") -> Dict[str, str]:
        """
        Generate all report formats from scan data.
        
        Args:
            scan_data: Scan result data
            output_dir: Output directory
            
        Returns:
            Dictionary mapping report types to file paths
        """
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        base_filename = f"scan_report_{timestamp}"
        
        reports = {}
        
        # Generate HTML report
        html_path = f"{output_dir}/{base_filename}.html"
        reports['html'] = self.generate_html_report(scan_data, html_path)
        
        # Generate Markdown report
        md_path = f"{output_dir}/{base_filename}.md"
        reports['markdown'] = self.generate_markdown_report(scan_data, md_path)
        
        # Generate JSON report
        json_path = f"{output_dir}/{base_filename}.json"
        reports['json'] = self.generate_json_report(scan_data, json_path)
        
        # Generate YAML report
        yaml_path = f"{output_dir}/{base_filename}.yaml"
        reports['yaml'] = self.generate_yaml_report(scan_data, yaml_path)
        
        # Generate CSV report
        csv_path = f"{output_dir}/{base_filename}.csv"
        reports['csv'] = self.generate_csv_report(scan_data, csv_path)
        
        return reports
    
    def __str__(self) -> str:
        """String representation of the report generator."""
        return f"ReportGenerator(template_dir='{self.template_dir}')"
    
    def __repr__(self) -> str:
        """String representation for debugging."""
        return f"ReportGenerator(template_dir='{self.template_dir}')"

    def _create_quick_scan_template(self):
        """Create quick scan specific HTML template."""
        quick_scan_template = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>YunseeScan 快速扫描报告</title>
    <style>
        * { box-sizing: border-box; }
        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            margin: 0; padding: 20px;
            background-color: #f5f5f5;
            line-height: 1.6;
        }
        .container { max-width: 1200px; margin: 0 auto; background: white; padding: 30px; border-radius: 10px; box-shadow: 0 0 20px rgba(0,0,0,0.1); }
        .header {
            background: linear-gradient(135deg, #28a745 0%, #20c997 100%);
            color: white; padding: 30px; border-radius: 10px; margin-bottom: 30px; text-align: center;
        }
        .header h1 { margin: 0; font-size: 2.5em; font-weight: 300; }
        .header .subtitle { font-size: 1.2em; opacity: 0.9; margin-top: 10px; }
        .timestamp { color: rgba(255,255,255,0.8); font-size: 0.9em; margin-top: 15px; }

        .section { margin: 30px 0; }
        .section h2 {
            color: #333; border-bottom: 3px solid #28a745; padding-bottom: 10px;
            font-size: 1.8em; margin-bottom: 20px;
        }

        .summary-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(250px, 1fr)); gap: 20px; margin: 20px 0; }
        .summary-card {
            background: #f8f9fa; border-left: 4px solid #28a745; padding: 20px; border-radius: 5px;
            transition: transform 0.2s; cursor: pointer;
        }
        .summary-card:hover { transform: translateY(-2px); box-shadow: 0 4px 12px rgba(0,0,0,0.1); }
        .summary-card h3 { margin: 0 0 10px 0; color: #28a745; font-size: 1.1em; }
        .summary-card .value { font-size: 1.5em; font-weight: bold; color: #333; }

        .ports-table, .fingerprint-table, .vuln-table {
            width: 100%; border-collapse: collapse; margin: 20px 0;
            background: white; border-radius: 8px; overflow: hidden;
        }
        .ports-table th, .ports-table td,
        .fingerprint-table th, .fingerprint-table td,
        .vuln-table th, .vuln-table td {
            padding: 15px; text-align: left; border-bottom: 1px solid #eee;
        }
        .ports-table th, .fingerprint-table th, .vuln-table th {
            background: #28a745; color: white; font-weight: 600;
        }
        .ports-table tr:hover, .fingerprint-table tr:hover, .vuln-table tr:hover {
            background: #f8f9fa;
        }

        .port-open { color: #28a745; font-weight: bold; }
        .port-closed { color: #dc3545; font-weight: bold; }
        .risk-high { color: #dc3545; font-weight: bold; }
        .risk-medium { color: #ffc107; font-weight: bold; }
        .risk-low { color: #28a745; font-weight: bold; }
        .risk-info { color: #17a2b8; font-weight: bold; }

        .tech-badge {
            display: inline-block; background: #e9ecef; color: #495057;
            padding: 4px 8px; border-radius: 4px; margin: 2px;
            font-size: 0.9em;
        }

        .no-data {
            text-align: center; color: #6c757d; font-style: italic;
            padding: 40px; background: #f8f9fa; border-radius: 8px;
        }
    </style>
</head>
<body>
    <div class="container">
        <!-- Header -->
        <div class="header">
            <h1>🚀 YunseeScan 快速扫描报告</h1>
            <div class="subtitle">快速安全评估结果</div>
            <div class="timestamp">生成时间: {{ scan_date }}</div>
        </div>

        <!-- 扫描摘要 -->
        <div class="section">
            <h2>📊 扫描摘要</h2>
            <div class="summary-grid">
                <div class="summary-card">
                    <h3>目标URL</h3>
                    <div class="value">{{ target_url }}</div>
                </div>
                <div class="summary-card">
                    <h3>扫描模式</h3>
                    <div class="value">{{ scan_mode }}</div>
                </div>
                <div class="summary-card">
                    <h3>扫描状态</h3>
                    <div class="value">{{ scan_status }}</div>
                </div>
                <div class="summary-card">
                    <h3>扫描时长</h3>
                    <div class="value">{{ scan_duration }}秒</div>
                </div>
                <div class="summary-card">
                    <h3>开放端口</h3>
                    <div class="value">{{ open_ports_count }}个</div>
                </div>
                <div class="summary-card">
                    <h3>识别技术</h3>
                    <div class="value">{{ technologies_count }}个</div>
                </div>
                <div class="summary-card">
                    <h3>发现漏洞</h3>
                    <div class="value">{{ vulnerabilities_count }}个</div>
                </div>
                <div class="summary-card">
                    <h3>风险等级</h3>
                    <div class="value">{{ risk_level }}</div>
                </div>
            </div>
        </div>

        <!-- 端口扫描结果 -->
        <div class="section">
            <h2>🔌 端口扫描结果</h2>
            {% if ports_data and ports_data|length > 0 %}
            <table class="ports-table">
                <thead>
                    <tr>
                        <th>端口</th>
                        <th>协议</th>
                        <th>服务</th>
                        <th>版本</th>
                        <th>状态</th>
                        <th>风险等级</th>
                    </tr>
                </thead>
                <tbody>
                    {% for port in ports_data %}
                    <tr>
                        <td>{{ port.port }}</td>
                        <td>{{ port.protocol|default('TCP') }}</td>
                        <td>{{ port.service|default('Unknown') }}</td>
                        <td>{{ port.version|default('Unknown') }}</td>
                        <td><span class="port-open">开放</span></td>
                        <td><span class="risk-{{ port.risk_level|default('info')|lower }}">{{ port.risk_level|default('Info') }}</span></td>
                    </tr>
                    {% endfor %}
                </tbody>
            </table>
            {% else %}
            <div class="no-data">未发现开放端口</div>
            {% endif %}
        </div>

        <!-- 指纹识别结果 -->
        <div class="section">
            <h2>🔍 指纹识别结果</h2>
            {% if fingerprint_data %}
            <table class="fingerprint-table">
                <thead>
                    <tr>
                        <th>类型</th>
                        <th>技术/框架</th>
                        <th>版本</th>
                        <th>置信度</th>
                    </tr>
                </thead>
                <tbody>
                    {% for tech in fingerprint_data %}
                    <tr>
                        <td>{{ tech.type|default('Unknown') }}</td>
                        <td>{{ tech.name|default('Unknown') }}</td>
                        <td>{{ tech.version|default('Unknown') }}</td>
                        <td>{{ tech.confidence|default('Unknown') }}</td>
                    </tr>
                    {% endfor %}
                </tbody>
            </table>
            {% else %}
            <div class="no-data">未识别到具体技术栈</div>
            {% endif %}
        </div>

        <!-- 漏洞扫描结果 -->
        <div class="section">
            <h2>🛡️ 漏洞扫描结果</h2>
            {% if vulnerabilities and vulnerabilities|length > 0 %}
            <table class="vuln-table">
                <thead>
                    <tr>
                        <th>漏洞类型</th>
                        <th>严重程度</th>
                        <th>描述</th>
                        <th>影响URL</th>
                    </tr>
                </thead>
                <tbody>
                    {% for vuln in vulnerabilities %}
                    <tr>
                        <td>{{ vuln.type|default('Unknown') }}</td>
                        <td><span class="risk-{{ vuln.severity|default('info')|lower }}">{{ vuln.severity|default('Info') }}</span></td>
                        <td>{{ vuln.description|default('No description') }}</td>
                        <td>{{ vuln.url|default('N/A') }}</td>
                    </tr>
                    {% endfor %}
                </tbody>
            </table>
            {% else %}
            <div class="no-data">✅ 未发现明显安全漏洞</div>
            {% endif %}
        </div>

        <!-- 技术栈总览 -->
        {% if all_technologies and all_technologies|length > 0 %}
        <div class="section">
            <h2>💻 检测到的技术栈</h2>
            <div style="margin: 20px 0;">
                {% for tech in all_technologies %}
                <span class="tech-badge">{{ tech }}</span>
                {% endfor %}
            </div>
        </div>
        {% endif %}

        <!-- 报告说明 -->
        <div class="section">
            <h2>📝 报告说明</h2>
            <p><strong>快速扫描模式</strong>专注于基础安全评估，包括：</p>
            <ul>
                <li>🔌 <strong>端口扫描</strong>: 检测常见端口的开放状态</li>
                <li>🔍 <strong>指纹识别</strong>: 识别Web服务器、框架和技术栈</li>
                <li>🛡️ <strong>基础漏洞扫描</strong>: 检测常见的Web安全漏洞</li>
            </ul>
            <p><em>注意：快速扫描提供基础安全评估，如需更全面的安全检测，建议使用标准扫描或深度扫描模式。</em></p>
        </div>

        <!-- Footer -->
        <div style="text-align: center; margin-top: 40px; padding-top: 20px; border-top: 1px solid #eee; color: #6c757d;">
            <p>报告由 <strong>YunseeScan Tools</strong> 生成 | 生成时间: {{ scan_date }}</p>
        </div>
    </div>
</body>
</html>"""

        # Save quick scan template
        quick_template_path = self.template_dir / "quick_scan_report.html.j2"
        if not quick_template_path.exists():
            with open(quick_template_path, 'w', encoding='utf-8') as f:
                f.write(quick_scan_template)