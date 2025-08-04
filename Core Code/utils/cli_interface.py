"""
YunseeScan Tools - Command Line Interface

This module provides a beautiful command line interface with ASCII art
banner and Rich library integration.
"""

import argparse
import sys
from typing import Dict, Any, Optional, List
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn
from rich.prompt import Prompt, Confirm
from rich.syntax import Syntax
from rich.layout import Layout
from rich.columns import Columns
from rich.align import Align

# Import logger
try:
    from core.logger import get_logger
except ImportError:
    # Fallback for direct execution
    def get_logger():
        import logging
        return logging.getLogger(__name__)


class CLIInterface:
    """
    Command line interface for YunseeScan Tools.
    
    This class provides a beautiful and interactive command line interface
    with ASCII art banner, progress bars, and rich formatting.
    """
    
    def __init__(self):
        """Initialize the CLI interface."""
        self.console = Console()
        self.logger = get_logger()
        
        # YunseeScan ASCII Art Banner
        self.banner = """
[bold cyan]
██╗   ██╗██╗   ██╗███╗   ██╗███████╗███████╗███████╗███████╗ ██████╗ █████╗ ███╗   ██╗
╚██╗ ██╔╝██║   ██║████╗  ██║██╔════╝██╔════╝██╔════╝██╔════╝██╔════╝██╔══██╗████╗  ██║
 ╚████╔╝ ██║   ██║██╔██╗ ██║███████╗███████╗███████╗███████╗██║     ███████║██╔██╗ ██║
  ╚██╔╝  ██║   ██║██║╚██╗██║    ║██║██║    ║██║    ║    ║██║██║     ██╔══██║██║╚██╗██║
   ██║   ╚██████╔╝██║ ╚████║███████║███████║███████║███████║╚██████╗██║  ██║██║ ╚████║
   ╚═╝    ╚═════╝ ╚═╝  ╚═══╝╚══════╝╚══════╝╚══════╝╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝
[/bold cyan]
[bold yellow]                    Multi-Stage Web Security Scanner v1.0[/bold yellow]
[dim]                    Comprehensive Vulnerability Assessment Tool[/dim]
"""
    
    def show_banner(self):
        """Display the YunseeScan banner."""
        self.console.print(self.banner)
        self.console.print()
    
    def show_version(self):
        """Display version information."""
        version_info = Panel(
            "[bold cyan]YunseeScan Tools v1.0[/bold cyan]\n"
            "[dim]Multi-Stage Web Security Scanner[/dim]\n"
            "[dim]Built with Python and Rich[/dim]",
            title="[bold white]Version Info[/bold white]",
            border_style="cyan"
        )
        self.console.print(version_info)
    
    def show_help(self):
        """Display help information."""
        help_text = """
[bold cyan]Usage:[/bold cyan]
    python main.py -m <mode> -u <target_url> [options]

[bold cyan]Required Arguments:[/bold cyan]
    [yellow]-m, --mode[/yellow]       Scan mode (required: info/quick/standard/deep)
    [yellow]-u, --url[/yellow]        Target URL to scan (required)

[bold cyan]Scan Modes:[/bold cyan]
    [green]info[/green]      - Information gathering (directories, files, subdomains)
    [green]quick[/green]     - Quick security assessment
    [green]standard[/green]  - Standard vulnerability scan
    [green]deep[/green]      - Deep comprehensive scan

[bold cyan]Optional Arguments:[/bold cyan]
    [yellow]-o, --output[/yellow]     Generate report (html/json/yaml/all, default: html)
    [yellow]--load[/yellow]           Load previous scan results
    [yellow]-w, --wordlist[/yellow]   Custom wordlist file
    [yellow]-t, --threads[/yellow]    Number of threads (default: 10)
    [yellow]--timeout[/yellow]        Request timeout in seconds
    [yellow]-v, --verbose[/yellow]    Verbose output
    [yellow]--debug[/yellow]          Debug mode
    [yellow]-q, --quiet[/yellow]      Quiet mode (disable progress bars)
    [yellow]-h, --help[/yellow]       Show this help message

[bold cyan]Examples:[/bold cyan]
    python main.py -m info -u http://example.com -o html
    python main.py -m standard -u http://example.com -o all
    python main.py -m deep -u http://example.com -w dicts/custom.txt -o json
"""
        help_panel = Panel(help_text, title="[bold white]Help[/bold white]", border_style="cyan")
        self.console.print(help_panel)
    
    def create_argument_parser(self) -> argparse.ArgumentParser:
        """Create and configure the argument parser."""
        parser = argparse.ArgumentParser(
            description="YunseeScan Tools - Multi-Stage Web Security Scanner",
            formatter_class=argparse.RawDescriptionHelpFormatter
        )
        
        # Scan mode (required option)
        parser.add_argument(
            "-m", "--mode",
            choices=["info", "quick", "standard", "deep"],
            required=True,
            help="Scan mode (required: info/quick/standard/deep)"
        )

        # Target URL (required option)
        parser.add_argument(
            "-u", "--url",
            required=True,
            help="Target URL to scan (required)"
        )
        
        # Output options
        parser.add_argument(
            "-o", "--output",
            metavar="FORMAT",
            nargs="?",
            const="html",
            choices=["html", "json", "yaml", "all"],
            help="Generate report in specified format (default: html). Options: html, json, yaml, all"
        )
        
        parser.add_argument(
            "--load",
            help="Load previous scan results"
        )
        
        # Dictionary options
        parser.add_argument(
            "-w", "--wordlist",
            help="Custom wordlist file"
        )
        
        # Performance options
        parser.add_argument(
            "-t", "--threads",
            type=int,
            default=10,
            help="Number of threads (default: 10)"
        )
        
        parser.add_argument(
            "--timeout",
            type=int,
            default=30,
            help="Request timeout in seconds (default: 30)"
        )
        
        # Output options
        parser.add_argument(
            "-v", "--verbose",
            action="store_true",
            help="Verbose output"
        )
        
        parser.add_argument(
            "--debug",
            action="store_true",
            help="Debug mode"
        )
        
        parser.add_argument(
            "-q", "--quiet",
            action="store_true",
            help="Quiet mode (disable progress bars)"
        )

        parser.add_argument(
            "--log-level",
            choices=["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"],
            help="Set log level (DEBUG, INFO, WARNING, ERROR, CRITICAL)"
        )

        return parser
    
    def parse_arguments(self) -> Dict[str, Any]:
        """Parse command line arguments."""
        parser = self.create_argument_parser()
        args = parser.parse_args()

        # Convert to dictionary
        result = vars(args)
        return result
    
    def show_scan_info(self, target: str, mode: str, options: Dict[str, Any]):
        """Display scan information."""
        info_table = Table(title="[bold white]Scan Configuration[/bold white]", border_style="cyan")
        info_table.add_column("Parameter", style="cyan", no_wrap=True)
        info_table.add_column("Value", style="white")
        
        info_table.add_row("Target URL", target)
        info_table.add_row("Scan Mode", mode.upper())
        info_table.add_row("Threads", str(options.get("threads", 10)))
        info_table.add_row("Timeout", f"{options.get('timeout', 30)}s")
        info_table.add_row("Output Enabled", "Yes" if options.get("output") else "No")
        info_table.add_row("Verbose", "Yes" if options.get("verbose") else "No")
        info_table.add_row("Debug", "Yes" if options.get("debug") else "No")
        info_table.add_row("Quiet Mode", "Yes" if options.get("quiet") else "No")
        
        if options.get("wordlist"):
            info_table.add_row("Custom Wordlist", options["wordlist"])
        
        if options.get("load"):
            info_table.add_row("Load Results", options["load"])
        
        self.console.print(info_table)
        self.console.print()
    
    def show_progress(self, description: str = "Processing..."):
        """Show a progress spinner."""
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=self.console
        ) as progress:
            task = progress.add_task(description, total=None)
            return progress, task
    
    def show_progress_bar(self, description: str, total: int):
        """Show a progress bar."""
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TaskProgressColumn(),
            console=self.console
        ) as progress:
            task = progress.add_task(description, total=total)
            return progress, task
    
    def show_status(self, message: str, style: str = "info"):
        """Show a status message."""
        style_map = {
            "info": "cyan",
            "success": "green",
            "warning": "yellow",
            "error": "red"
        }
        
        status_panel = Panel(
            message,
            title=f"[bold {style_map.get(style, 'white')}]Status[/bold {style_map.get(style, 'white')}]",
            border_style=style_map.get(style, "white")
        )
        self.console.print(status_panel)
    
    def show_results_table(self, results: List[Dict[str, Any]], title: str = "Scan Results"):
        """Display results in a table format."""
        if not results:
            self.console.print("[yellow]No results to display[/yellow]")
            return
        
        # Get column names from first result
        columns = list(results[0].keys())
        
        table = Table(title=f"[bold white]{title}[/bold white]", border_style="cyan")
        
        # Add columns
        for col in columns:
            table.add_column(col, style="cyan", no_wrap=True)
        
        # Add rows
        for result in results:
            row_data = [str(result.get(col, "")) for col in columns]
            table.add_row(*row_data)
        
        self.console.print(table)
    
    def show_vulnerability_report(self, vulnerabilities: List[Dict[str, Any]]):
        """Display vulnerability report."""
        if not vulnerabilities:
            self.console.print("[green]No vulnerabilities found![/green]")
            return
        
        report_table = Table(title="[bold red]Vulnerability Report[/bold red]", border_style="red")
        report_table.add_column("Type", style="red", no_wrap=True)
        report_table.add_column("URL", style="white")
        report_table.add_column("Severity", style="yellow")
        report_table.add_column("Details", style="cyan")
        
        for vuln in vulnerabilities:
            severity_color = {
                "Critical": "red",
                "High": "bright_red",
                "Medium": "yellow",
                "Low": "green",
                "Info": "blue"
            }.get(vuln.get("severity", "Medium"), "yellow")
            
            report_table.add_row(
                vuln.get("type", "Unknown"),
                vuln.get("url", ""),
                f"[{severity_color}]{vuln.get('severity', 'Medium')}[/{severity_color}]",
                vuln.get("details", "")
            )
        
        self.console.print(report_table)
    
    def confirm_action(self, message: str) -> bool:
        """Ask for user confirmation."""
        return Confirm.ask(message)
    
    def get_user_input(self, message: str, default: str = "") -> str:
        """Get user input."""
        return Prompt.ask(message, default=default)
    
    def show_error(self, error: str):
        """Display an error message."""
        error_panel = Panel(
            f"[red]{error}[/red]",
            title="[bold red]Error[/bold red]",
            border_style="red"
        )
        self.console.print(error_panel)
    
    def show_success(self, message: str):
        """Display a success message."""
        success_panel = Panel(
            f"[green]{message}[/green]",
            title="[bold green]Success[/bold green]",
            border_style="green"
        )
        self.console.print(success_panel)
    
    def show_warning(self, message: str):
        """Display a warning message."""
        warning_panel = Panel(
            f"[yellow]{message}[/yellow]",
            title="[bold yellow]Warning[/bold yellow]",
            border_style="yellow"
        )
        self.console.print(warning_panel)
    
    def show_code_snippet(self, code: str, language: str = "python"):
        """Display a code snippet with syntax highlighting."""
        syntax = Syntax(code, language, theme="monokai")
        self.console.print(syntax)
    
    def clear_screen(self):
        """Clear the console screen."""
        self.console.clear()
    
    def print_separator(self, char: str = "=", length: int = 80):
        """Print a separator line."""
        self.console.print(char * length, style="dim")
    
    def __str__(self) -> str:
        """String representation of the CLI interface."""
        return "CLIInterface(console=Rich.Console)"


# Global CLI interface instance
_cli_instance = None


def get_cli() -> CLIInterface:
    """Get the global CLI interface instance."""
    global _cli_instance
    if _cli_instance is None:
        _cli_instance = CLIInterface()
    return _cli_instance 