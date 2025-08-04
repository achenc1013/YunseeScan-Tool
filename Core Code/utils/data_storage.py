"""
YunseeScan Tools - Data Storage

This module provides data storage and management utilities for YunseeScan Tools.
"""

import json
import csv
import yaml
import sqlite3
import pickle
from pathlib import Path
from typing import Dict, List, Any, Optional, Union
from datetime import datetime
import os


class DataStorage:
    """
    Data storage and management utility class.
    
    This class provides methods for storing and retrieving scan results,
    configuration data, and other application data in various formats.
    """
    
    def __init__(self, base_path: str = "output/data"):
        """
        Initialize the data storage.
        
        Args:
            base_path: Base directory for data storage
        """
        self.base_path = Path(base_path)
        self.base_path.mkdir(parents=True, exist_ok=True)
        
        # Create subdirectories
        (self.base_path / "json").mkdir(exist_ok=True)
        (self.base_path / "csv").mkdir(exist_ok=True)
        (self.base_path / "yaml").mkdir(exist_ok=True)
        (self.base_path / "sqlite").mkdir(exist_ok=True)
        (self.base_path / "pickle").mkdir(exist_ok=True)
    
    def save_json(self, data: Dict[str, Any], filename: str) -> str:
        """
        Save data to JSON file.
        
        Args:
            data: Data to save
            filename: Output filename
            
        Returns:
            Path to saved file
        """
        file_path = self.base_path / "json" / filename
        if not filename.endswith('.json'):
            file_path = file_path.with_suffix('.json')
        
        with open(file_path, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2, ensure_ascii=False, default=str)
        
        return str(file_path)
    
    def load_json(self, filename: str) -> Dict[str, Any]:
        """
        Load data from JSON file.
        
        Args:
            filename: Input filename
            
        Returns:
            Loaded data
        """
        file_path = self.base_path / "json" / filename
        if not filename.endswith('.json'):
            file_path = file_path.with_suffix('.json')
        
        if not file_path.exists():
            raise FileNotFoundError(f"JSON file not found: {file_path}")
        
        with open(file_path, 'r', encoding='utf-8') as f:
            return json.load(f)
    
    def save_csv(self, data: List[Dict[str, Any]], filename: str) -> str:
        """
        Save data to CSV file.
        
        Args:
            data: List of dictionaries to save
            filename: Output filename
            
        Returns:
            Path to saved file
        """
        file_path = self.base_path / "csv" / filename
        if not filename.endswith('.csv'):
            file_path = file_path.with_suffix('.csv')
        
        if not data:
            return str(file_path)
        
        fieldnames = data[0].keys()
        
        with open(file_path, 'w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(data)
        
        return str(file_path)
    
    def load_csv(self, filename: str) -> List[Dict[str, Any]]:
        """
        Load data from CSV file.
        
        Args:
            filename: Input filename
            
        Returns:
            List of dictionaries
        """
        file_path = self.base_path / "csv" / filename
        if not filename.endswith('.csv'):
            file_path = file_path.with_suffix('.csv')
        
        if not file_path.exists():
            raise FileNotFoundError(f"CSV file not found: {file_path}")
        
        data = []
        with open(file_path, 'r', newline='', encoding='utf-8') as f:
            reader = csv.DictReader(f)
            for row in reader:
                data.append(row)
        
        return data
    
    def save_yaml(self, data: Dict[str, Any], filename: str) -> str:
        """
        Save data to YAML file.
        
        Args:
            data: Data to save
            filename: Output filename
            
        Returns:
            Path to saved file
        """
        file_path = self.base_path / "yaml" / filename
        if not filename.endswith(('.yml', '.yaml')):
            file_path = file_path.with_suffix('.yaml')
        
        with open(file_path, 'w', encoding='utf-8') as f:
            yaml.dump(data, f, default_flow_style=False, allow_unicode=True)
        
        return str(file_path)
    
    def load_yaml(self, filename: str) -> Dict[str, Any]:
        """
        Load data from YAML file.
        
        Args:
            filename: Input filename
            
        Returns:
            Loaded data
        """
        file_path = self.base_path / "yaml" / filename
        if not filename.endswith(('.yml', '.yaml')):
            file_path = file_path.with_suffix('.yaml')
        
        if not file_path.exists():
            raise FileNotFoundError(f"YAML file not found: {file_path}")
        
        with open(file_path, 'r', encoding='utf-8') as f:
            return yaml.safe_load(f)
    
    def save_pickle(self, data: Any, filename: str) -> str:
        """
        Save data to pickle file.
        
        Args:
            data: Data to save
            filename: Output filename
            
        Returns:
            Path to saved file
        """
        file_path = self.base_path / "pickle" / filename
        if not filename.endswith('.pkl'):
            file_path = file_path.with_suffix('.pkl')
        
        with open(file_path, 'wb') as f:
            pickle.dump(data, f)
        
        return str(file_path)
    
    def load_pickle(self, filename: str) -> Any:
        """
        Load data from pickle file.
        
        Args:
            filename: Input filename
            
        Returns:
            Loaded data
        """
        file_path = self.base_path / "pickle" / filename
        if not filename.endswith('.pkl'):
            file_path = file_path.with_suffix('.pkl')
        
        if not file_path.exists():
            raise FileNotFoundError(f"Pickle file not found: {file_path}")
        
        with open(file_path, 'rb') as f:
            return pickle.load(f)
    
    def init_sqlite_db(self, db_name: str = "yunseescan.db") -> str:
        """
        Initialize SQLite database.
        
        Args:
            db_name: Database filename
            
        Returns:
            Path to database file
        """
        db_path = self.base_path / "sqlite" / db_name
        
        conn = sqlite3.connect(db_path)
        cursor = conn.cursor()
        
        # Create tables
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS scan_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target_url TEXT NOT NULL,
                scan_mode TEXT NOT NULL,
                scan_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                status TEXT NOT NULL,
                duration REAL,
                results TEXT,
                error_message TEXT
            )
        ''')
        
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS vulnerabilities (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER,
                vulnerability_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                description TEXT,
                url TEXT,
                payload TEXT,
                evidence TEXT,
                FOREIGN KEY (scan_id) REFERENCES scan_results (id)
            )
        ''')
        
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS discovered_urls (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER,
                url TEXT NOT NULL,
                status_code INTEGER,
                content_type TEXT,
                content_length INTEGER,
                discovered_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (scan_id) REFERENCES scan_results (id)
            )
        ''')
        
        conn.commit()
        conn.close()
        
        return str(db_path)
    
    def save_scan_result(self, db_path: str, scan_data: Dict[str, Any]) -> int:
        """
        Save scan result to SQLite database.
        
        Args:
            db_path: Path to database file
            scan_data: Scan result data
            
        Returns:
            ID of inserted record
        """
        conn = sqlite3.connect(db_path)
        cursor = conn.cursor()
        
        cursor.execute('''
            INSERT INTO scan_results 
            (target_url, scan_mode, status, duration, results, error_message)
            VALUES (?, ?, ?, ?, ?, ?)
        ''', (
            scan_data.get('target'),
            scan_data.get('mode'),
            scan_data.get('status'),
            scan_data.get('duration'),
            json.dumps(scan_data.get('results', {})),
            scan_data.get('error')
        ))
        
        scan_id = cursor.lastrowid
        
        # Save vulnerabilities if any
        vulnerabilities = scan_data.get('results', {}).get('vulnerabilities', [])
        for vuln in vulnerabilities:
            cursor.execute('''
                INSERT INTO vulnerabilities 
                (scan_id, vulnerability_type, severity, description, url, payload, evidence)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            ''', (
                scan_id,
                vuln.get('type'),
                vuln.get('severity'),
                vuln.get('description'),
                vuln.get('url'),
                vuln.get('payload'),
                vuln.get('evidence')
            ))
        
        # Save discovered URLs if any
        discovered_urls = scan_data.get('results', {}).get('discovered_urls', [])
        for url_data in discovered_urls:
            cursor.execute('''
                INSERT INTO discovered_urls 
                (scan_id, url, status_code, content_type, content_length)
                VALUES (?, ?, ?, ?, ?)
            ''', (
                scan_id,
                url_data.get('url'),
                url_data.get('status_code'),
                url_data.get('content_type'),
                url_data.get('content_length')
            ))
        
        conn.commit()
        conn.close()
        
        return scan_id
    
    def get_scan_results(self, db_path: str, limit: int = 100) -> List[Dict[str, Any]]:
        """
        Get scan results from database.
        
        Args:
            db_path: Path to database file
            limit: Maximum number of results to return
            
        Returns:
            List of scan results
        """
        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        cursor.execute('''
            SELECT * FROM scan_results 
            ORDER BY scan_date DESC 
            LIMIT ?
        ''', (limit,))
        
        results = []
        for row in cursor.fetchall():
            result = dict(row)
            result['results'] = json.loads(result['results']) if result['results'] else {}
            results.append(result)
        
        conn.close()
        return results
    
    def cleanup_old_files(self, days: int = 30):
        """
        Clean up old files.
        
        Args:
            days: Number of days to keep files
        """
        cutoff_time = datetime.now().timestamp() - (days * 24 * 60 * 60)
        
        for subdir in ['json', 'csv', 'yaml', 'pickle']:
            dir_path = self.base_path / subdir
            if dir_path.exists():
                for file_path in dir_path.iterdir():
                    if file_path.is_file():
                        if file_path.stat().st_mtime < cutoff_time:
                            file_path.unlink()
    
    def get_storage_info(self) -> Dict[str, Any]:
        """
        Get storage information.
        
        Returns:
            Dictionary with storage statistics
        """
        info = {
            'base_path': str(self.base_path),
            'total_size': 0,
            'file_counts': {},
            'subdirectories': {}
        }
        
        for subdir in ['json', 'csv', 'yaml', 'sqlite', 'pickle']:
            dir_path = self.base_path / subdir
            if dir_path.exists():
                files = list(dir_path.iterdir())
                file_count = len([f for f in files if f.is_file()])
                total_size = sum(f.stat().st_size for f in files if f.is_file())
                
                info['file_counts'][subdir] = file_count
                info['subdirectories'][subdir] = {
                    'path': str(dir_path),
                    'file_count': file_count,
                    'total_size': total_size
                }
                info['total_size'] += total_size
        
        return info
    
    def __str__(self) -> str:
        """String representation of the data storage."""
        return f"DataStorage(base_path='{self.base_path}')"
    
    def __repr__(self) -> str:
        """String representation for debugging."""
        return f"DataStorage(base_path='{self.base_path}')" 