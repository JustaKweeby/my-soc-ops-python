"""Tests for the log analyzer module."""

import pytest
import tempfile
from pathlib import Path
from datetime import datetime
from soc_ops.analyzer import LogAnalyzer, LogEntry


class TestLogAnalyzer:
    """Test cases for LogAnalyzer."""

    @pytest.fixture
    def analyzer(self):
        """Create a LogAnalyzer instance."""
        return LogAnalyzer()

    @pytest.fixture
    def sample_log_content(self):
        """Sample log content for testing."""
        return """Jan  1 12:00:00 server sshd[1234]: Failed password for user from 192.168.1.100
Jan  1 12:01:00 server sshd[1234]: Accepted password for user from 192.168.1.101
Jan  1 12:02:00 server kernel: [ 1234.567890] CPU0: Core temperature above threshold
"""

    @pytest.fixture
    def temp_log_file(self, sample_log_content):
        """Create a temporary log file."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.log', delete=False) as f:
            f.write(sample_log_content)
            temp_path = f.name

        yield temp_path
        Path(temp_path).unlink()

    def test_parse_file(self, analyzer, temp_log_file):
        """Test parsing a log file."""
        entries = analyzer.parse_file(temp_log_file)

        assert len(entries) == 3
        assert all(isinstance(entry, LogEntry) for entry in entries)

        # Check first entry
        first_entry = entries[0]
        assert "Failed password" in first_entry.message
        assert first_entry.level == "ERROR"  # Should detect error level

    def test_detect_anomalies(self, analyzer):
        """Test anomaly detection."""
        # Create some log entries
        entries = [
            LogEntry(
                timestamp=datetime.now(),
                level="ERROR",
                source="sshd",
                message="Failed password for invalid user hacker from 10.0.0.1",
                metadata={}
            ),
            LogEntry(
                timestamp=datetime.now(),
                level="INFO",
                source="kernel",
                message="Normal system message",
                metadata={}
            )
        ]

        anomalies = analyzer.detect_anomalies(entries)

        # Should detect security event
        assert len(anomalies) >= 1
        assert any(a['type'] == 'security_event' for a in anomalies)

    def test_to_dataframe(self, analyzer):
        """Test conversion to DataFrame."""
        entries = [
            LogEntry(
                timestamp=datetime(2024, 1, 1, 12, 0, 0),
                level="INFO",
                source="test",
                message="Test message",
                metadata={"key": "value"}
            )
        ]

        df = analyzer.to_dataframe(entries)

        assert len(df) == 1
        assert df.iloc[0]['level'] == "INFO"
        assert df.iloc[0]['message'] == "Test message"
        assert df.iloc[0]['key'] == "value"  # Metadata should be included

    def test_empty_file(self, analyzer):
        """Test parsing an empty file."""
        with tempfile.NamedTemporaryFile(mode='w', delete=False) as f:
            temp_path = f.name

        try:
            entries = analyzer.parse_file(temp_path)
            assert len(entries) == 0
        finally:
            Path(temp_path).unlink()

    def test_nonexistent_file(self, analyzer):
        """Test parsing a nonexistent file."""
        with pytest.raises(FileNotFoundError):
            analyzer.parse_file("/nonexistent/file.log")