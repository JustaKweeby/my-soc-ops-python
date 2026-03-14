"""Log analysis module for SOC operations."""

import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Union

import pandas as pd
from loguru import logger


@dataclass
class LogEntry:
    """Represents a parsed log entry."""
    timestamp: datetime
    level: str
    source: str
    message: str
    metadata: Dict[str, str]


class LogAnalyzer:
    """Analyzes security logs for patterns and anomalies."""

    def __init__(self, config: Optional[Dict] = None):
        """Initialize the log analyzer.

        Args:
            config: Optional configuration dictionary
        """
        self.config = config or {}
        self._patterns = self._load_patterns()

    def _load_patterns(self) -> Dict[str, re.Pattern]:
        """Load regex patterns for log parsing."""
        return {
            'syslog': re.compile(
                r'(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+'
                r'(?P<hostname>\w+)\s+'
                r'(?P<process>\w+)\[(?P<pid>\d+)\]:\s+'
                r'(?P<message>.+)'
            ),
            'apache': re.compile(
                r'(?P<ip>\d+\.\d+\.\d+\.\d+)\s+'
                r'-\s+'
                r'(?P<user>\S+)\s+'
                r'\[(?P<timestamp>[^\]]+)\]\s+'
                r'"(?P<request>[^"]+)"\s+'
                r'(?P<status>\d+)\s+'
                r'(?P<size>\d+)'
            ),
            'security_event': re.compile(
                r'(?i)(failed|unauthorized|breach|attack|malware|virus|exploit)'
            )
        }

    def parse_file(self, file_path: Union[str, Path]) -> List[LogEntry]:
        """Parse a log file and return structured entries.

        Args:
            file_path: Path to the log file

        Returns:
            List of parsed LogEntry objects
        """
        file_path = Path(file_path)
        if not file_path.exists():
            raise FileNotFoundError(f"Log file not found: {file_path}")

        entries = []
        with open(file_path, encoding='utf-8', errors='ignore') as f:
            for line_num, line in enumerate(f, 1):
                try:
                    entry = self._parse_line(line.strip())
                    if entry:
                        entries.append(entry)
                except Exception as e:
                    logger.warning(f"Failed to parse line {line_num}: {e}")

        logger.info(f"Parsed {len(entries)} log entries from {file_path}")
        return entries

    def _parse_line(self, line: str) -> Optional[LogEntry]:
        """Parse a single log line."""
        # Try different patterns
        for pattern_name, pattern in self._patterns.items():
            if pattern_name == 'security_event':
                continue

            match = pattern.search(line)
            if match:
                return self._create_entry_from_match(match, pattern_name, line)

        # If no pattern matches, create a basic entry
        return LogEntry(
            timestamp=datetime.now(),
            level='INFO',
            source='unknown',
            message=line,
            metadata={}
        )

    def _create_entry_from_match(self, match: re.Match, pattern_name: str, raw_line: str) -> LogEntry:
        """Create a LogEntry from a regex match."""
        groups = match.groupdict()

        # Parse timestamp
        timestamp_str = groups.get('timestamp', '')
        try:
            if pattern_name == 'apache':
                # Apache timestamp format: 01/Jan/2024:12:34:56 +0000
                timestamp = datetime.strptime(timestamp_str, '%d/%b/%Y:%H:%M:%S %z')
            else:
                timestamp = datetime.now()
        except ValueError:
            timestamp = datetime.now()

        return LogEntry(
            timestamp=timestamp,
            level=self._determine_level(raw_line),
            source=pattern_name,
            message=raw_line,
            metadata=groups
        )

    def _determine_level(self, line: str) -> str:
        """Determine the log level from the content."""
        line_lower = line.lower()
        if any(word in line_lower for word in ['error', 'err', 'fail', 'critical']):
            return 'ERROR'
        elif any(word in line_lower for word in ['warn', 'warning']):
            return 'WARNING'
        elif any(word in line_lower for word in ['debug']):
            return 'DEBUG'
        else:
            return 'INFO'

    def detect_anomalies(self, entries: List[LogEntry]) -> List[Dict]:
        """Detect anomalies in log entries.

        Args:
            entries: List of log entries to analyze

        Returns:
            List of detected anomalies
        """
        anomalies = []

        # Simple anomaly detection based on patterns
        security_pattern = self._patterns['security_event']

        for entry in entries:
            if security_pattern.search(entry.message):
                anomalies.append({
                    'type': 'security_event',
                    'entry': entry,
                    'severity': 'high',
                    'description': 'Potential security event detected'
                })

        # Check for unusual frequency
        if len(entries) > 1000:  # Arbitrary threshold
            anomalies.append({
                'type': 'high_volume',
                'count': len(entries),
                'severity': 'medium',
                'description': 'Unusually high log volume detected'
            })

        return anomalies

    def to_dataframe(self, entries: List[LogEntry]) -> pd.DataFrame:
        """Convert log entries to a pandas DataFrame for analysis.

        Args:
            entries: List of log entries

        Returns:
            DataFrame with log data
        """
        data = []
        for entry in entries:
            data.append({
                'timestamp': entry.timestamp,
                'level': entry.level,
                'source': entry.source,
                'message': entry.message,
                **entry.metadata
            })

        return pd.DataFrame(data)
