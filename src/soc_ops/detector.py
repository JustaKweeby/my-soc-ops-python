"""Threat detection module using machine learning and rule-based approaches."""

import re
from typing import Dict, List, Optional, Tuple, Union
from dataclasses import dataclass
from datetime import datetime, timedelta
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
import pandas as pd
from loguru import logger


@dataclass
class Threat:
    """Represents a detected threat."""
    id: str
    type: str
    severity: str
    confidence: float
    description: str
    timestamp: datetime
    indicators: List[str]
    source: str


@dataclass
class DetectionRule:
    """Represents a threat detection rule."""
    name: str
    pattern: re.Pattern
    severity: str
    description: str
    category: str


class ThreatDetector:
    """Detects security threats using multiple approaches."""

    def __init__(self, config: Optional[Dict] = None):
        """Initialize the threat detector.

        Args:
            config: Optional configuration dictionary
        """
        self.config = config or {}
        self._rules = self._load_detection_rules()
        self._ml_model = None
        self._scaler = StandardScaler()

    def _load_detection_rules(self) -> List[DetectionRule]:
        """Load predefined detection rules."""
        return [
            DetectionRule(
                name="sql_injection",
                pattern=re.compile(r'(?i)(union\s+select|select.*from.*where|drop\s+table|\'?\s*or\s+\d+\s*=\s*\d+)'),
                severity="high",
                description="Potential SQL injection attempt",
                category="injection"
            ),
            DetectionRule(
                name="xss_attempt",
                pattern=re.compile(r'(?i)(<script|<iframe|<object|<embed|javascript:|vbscript:|onload=|onerror=)'),
                severity="high",
                description="Potential cross-site scripting (XSS) attempt",
                category="injection"
            ),
            DetectionRule(
                name="brute_force",
                pattern=re.compile(r'(?i)(failed.*login|authentication.*fail|invalid.*password)'),
                severity="medium",
                description="Multiple failed authentication attempts",
                category="brute_force"
            ),
            DetectionRule(
                name="malware_signature",
                pattern=re.compile(r'(?i)(trojan|virus|malware|ransomware|backdoor)'),
                severity="critical",
                description="Malware signature detected",
                category="malware"
            ),
            DetectionRule(
                name="reconnaissance",
                pattern=re.compile(r'(?i)(nmap|nikto|dirbuster|sqlmap|nessus)'),
                severity="medium",
                description="Reconnaissance tool detected",
                category="recon"
            ),
            DetectionRule(
                name="data_exfiltration",
                pattern=re.compile(r'(?i)(large.*upload|data.*export|backup.*download)'),
                severity="high",
                description="Potential data exfiltration attempt",
                category="exfiltration"
            )
        ]

    def scan_text(self, text: str, source: str = "unknown") -> List[Threat]:
        """Scan text content for threats using rule-based detection.

        Args:
            text: Text content to scan
            source: Source of the text

        Returns:
            List of detected threats
        """
        threats = []
        threat_id_counter = 0

        for rule in self._rules:
            matches = rule.pattern.findall(text)
            if matches:
                confidence = min(len(matches) * 0.1, 1.0)  # Simple confidence calculation

                threat = Threat(
                    id=f"threat_{threat_id_counter}",
                    type=rule.category,
                    severity=rule.severity,
                    confidence=confidence,
                    description=rule.description,
                    timestamp=datetime.now(),
                    indicators=matches[:5],  # Limit indicators
                    source=source
                )
                threats.append(threat)
                threat_id_counter += 1

        return threats

    def scan_logs(self, log_entries: List) -> List[Threat]:
        """Scan log entries for threats.

        Args:
            log_entries: List of log entries (can be dicts or objects with message attribute)

        Returns:
            List of detected threats
        """
        threats = []

        for entry in log_entries:
            # Extract message from entry
            if hasattr(entry, 'message'):
                message = entry.message
                source = getattr(entry, 'source', 'unknown')
            elif isinstance(entry, dict) and 'message' in entry:
                message = entry['message']
                source = entry.get('source', 'unknown')
            else:
                continue

            # Scan the message
            entry_threats = self.scan_text(message, source)
            threats.extend(entry_threats)

        return threats

    def train_anomaly_detector(self, normal_data: pd.DataFrame) -> None:
        """Train the anomaly detection model on normal data.

        Args:
            normal_data: DataFrame with normal behavior data
        """
        if normal_data.empty:
            logger.warning("No training data provided for anomaly detection")
            return

        # Prepare features for ML
        features = self._extract_features(normal_data)

        # Scale features
        scaled_features = self._scaler.fit_transform(features)

        # Train isolation forest
        self._ml_model = IsolationForest(
            contamination=0.1,  # Expected proportion of anomalies
            random_state=42
        )
        self._ml_model.fit(scaled_features)

        logger.info("Anomaly detection model trained successfully")

    def detect_anomalies(self, data: pd.DataFrame) -> List[Dict]:
        """Detect anomalies in data using machine learning.

        Args:
            data: DataFrame with data to analyze

        Returns:
            List of anomaly detections
        """
        if self._ml_model is None:
            logger.warning("Anomaly detection model not trained")
            return []

        features = self._extract_features(data)
        scaled_features = self._scaler.transform(features)

        # Predict anomalies (-1 for anomaly, 1 for normal)
        predictions = self._ml_model.predict(scaled_features)
        scores = self._ml_model.decision_function(scaled_features)

        anomalies = []
        for i, (pred, score) in enumerate(zip(predictions, scores)):
            if pred == -1:  # Anomaly detected
                anomaly = {
                    'index': i,
                    'score': score,
                    'severity': 'medium' if abs(score) > 0.5 else 'low',
                    'description': f'Anomaly detected with score {score:.3f}',
                    'data_point': data.iloc[i].to_dict() if hasattr(data, 'iloc') else {}
                }
                anomalies.append(anomaly)

        return anomalies

    def _extract_features(self, data: pd.DataFrame) -> np.ndarray:
        """Extract numerical features from data for ML.

        Args:
            data: Input DataFrame

        Returns:
            Feature matrix
        """
        features = []

        # Simple feature extraction - this would be expanded based on data type
        if 'timestamp' in data.columns:
            # Time-based features
            timestamps = pd.to_datetime(data['timestamp'])
            features.append((timestamps - timestamps.min()).dt.total_seconds().values)

        if 'level' in data.columns:
            # Log level as numerical
            level_map = {'DEBUG': 0, 'INFO': 1, 'WARNING': 2, 'ERROR': 3, 'CRITICAL': 4}
            levels = data['level'].map(level_map).fillna(1).values
            features.append(levels)

        if 'message' in data.columns:
            # Message length
            lengths = data['message'].str.len().fillna(0).values
            features.append(lengths)

        if not features:
            # Fallback: use row indices as features
            features.append(np.arange(len(data)))

        return np.column_stack(features) if len(features) > 1 else np.array(features).T

    def get_threat_summary(self, threats: List[Threat]) -> Dict:
        """Generate a summary of detected threats.

        Args:
            threats: List of detected threats

        Returns:
            Summary statistics
        """
        if not threats:
            return {'total_threats': 0, 'severity_breakdown': {}, 'category_breakdown': {}}

        severity_counts = {}
        category_counts = {}

        for threat in threats:
            severity_counts[threat.severity] = severity_counts.get(threat.severity, 0) + 1
            category_counts[threat.type] = category_counts.get(threat.type, 0) + 1

        return {
            'total_threats': len(threats),
            'severity_breakdown': severity_counts,
            'category_breakdown': category_counts,
            'high_severity_count': severity_counts.get('high', 0) + severity_counts.get('critical', 0)
        }