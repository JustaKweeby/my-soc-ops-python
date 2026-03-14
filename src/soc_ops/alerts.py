"""Alert management module for SOC operations."""

import json
import smtplib
from dataclasses import dataclass
from datetime import datetime, timedelta
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from pathlib import Path
from typing import Dict, List, Optional, Union

import requests
from loguru import logger


@dataclass
class Alert:
    """Represents a security alert."""
    id: str
    title: str
    description: str
    severity: str
    source: str
    timestamp: datetime
    threat_id: Optional[str] = None
    metadata: Optional[Dict] = None

    def to_dict(self) -> Dict:
        """Convert alert to dictionary."""
        return {
            'id': self.id,
            'title': self.title,
            'description': self.description,
            'severity': self.severity,
            'source': self.source,
            'timestamp': self.timestamp.isoformat(),
            'threat_id': self.threat_id,
            'metadata': self.metadata or {}
        }


class AlertChannel:
    """Base class for alert notification channels."""

    def send(self, alert: Alert) -> bool:
        """Send an alert through this channel.

        Args:
            alert: The alert to send

        Returns:
            True if successful, False otherwise
        """
        raise NotImplementedError


class EmailChannel(AlertChannel):
    """Email notification channel."""

    def __init__(self, smtp_server: str, smtp_port: int, username: str, password: str,
                 from_email: str, to_emails: List[str]):
        """Initialize email channel.

        Args:
            smtp_server: SMTP server address
            smtp_port: SMTP server port
            username: SMTP username
            password: SMTP password
            from_email: Sender email address
            to_emails: List of recipient email addresses
        """
        self.smtp_server = smtp_server
        self.smtp_port = smtp_port
        self.username = username
        self.password = password
        self.from_email = from_email
        self.to_emails = to_emails

    def send(self, alert: Alert) -> bool:
        """Send alert via email."""
        try:
            msg = MIMEMultipart()
            msg['From'] = self.from_email
            msg['To'] = ', '.join(self.to_emails)
            msg['Subject'] = f"[{alert.severity.upper()}] {alert.title}"

            body = f"""
SOC Alert Notification

Title: {alert.title}
Severity: {alert.severity.upper()}
Source: {alert.source}
Time: {alert.timestamp}

Description:
{alert.description}

{json.dumps(alert.metadata, indent=2) if alert.metadata else ''}
            """
            msg.attach(MIMEText(body, 'plain'))

            server = smtplib.SMTP(self.smtp_server, self.smtp_port)
            server.starttls()
            server.login(self.username, self.password)
            text = msg.as_string()
            server.sendmail(self.from_email, self.to_emails, text)
            server.quit()

            logger.info(f"Alert {alert.id} sent via email")
            return True

        except Exception as e:
            logger.error(f"Failed to send email alert: {e}")
            return False


class WebhookChannel(AlertChannel):
    """Webhook notification channel."""

    def __init__(self, webhook_url: str, headers: Optional[Dict[str, str]] = None):
        """Initialize webhook channel.

        Args:
            webhook_url: Webhook URL to send alerts to
            headers: Optional HTTP headers
        """
        self.webhook_url = webhook_url
        self.headers = headers or {'Content-Type': 'application/json'}

    def send(self, alert: Alert) -> bool:
        """Send alert via webhook."""
        try:
            payload = alert.to_dict()
            response = requests.post(
                self.webhook_url,
                json=payload,
                headers=self.headers,
                timeout=10
            )
            response.raise_for_status()

            logger.info(f"Alert {alert.id} sent via webhook")
            return True

        except Exception as e:
            logger.error(f"Failed to send webhook alert: {e}")
            return False


class FileChannel(AlertChannel):
    """File-based alert storage channel."""

    def __init__(self, file_path: Union[str, Path], format: str = 'json'):
        """Initialize file channel.

        Args:
            file_path: Path to the alert log file
            format: Output format ('json' or 'txt')
        """
        self.file_path = Path(file_path)
        self.format = format

    def send(self, alert: Alert) -> bool:
        """Write alert to file."""
        try:
            self.file_path.parent.mkdir(parents=True, exist_ok=True)

            with open(self.file_path, 'a', encoding='utf-8') as f:
                if self.format == 'json':
                    f.write(json.dumps(alert.to_dict()) + '\n')
                else:
                    f.write(f"[{alert.timestamp}] {alert.severity.upper()}: {alert.title} - {alert.description}\n")

            logger.info(f"Alert {alert.id} written to file")
            return True

        except Exception as e:
            logger.error(f"Failed to write alert to file: {e}")
            return False


class AlertManager:
    """Manages security alerts and notifications."""

    SEVERITY_LEVELS = {
        'low': 1,
        'medium': 2,
        'high': 3,
        'critical': 4
    }

    def __init__(self, config: Optional[Dict] = None):
        """Initialize the alert manager.

        Args:
            config: Optional configuration dictionary
        """
        self.config = config or {}
        self._channels: List[AlertChannel] = []
        self._alerts: List[Alert] = []
        self._escalation_rules: List[Dict] = []
        self._alert_counter = 0

    def add_channel(self, channel: AlertChannel) -> None:
        """Add a notification channel.

        Args:
            channel: Alert channel to add
        """
        self._channels.append(channel)
        logger.info(f"Added alert channel: {type(channel).__name__}")

    def create_alert(self, title: str, description: str, severity: str,
                    source: str, threat_id: Optional[str] = None,
                    metadata: Optional[Dict] = None) -> Alert:
        """Create a new alert.

        Args:
            title: Alert title
            description: Alert description
            severity: Alert severity (low, medium, high, critical)
            source: Alert source
            threat_id: Optional associated threat ID
            metadata: Optional additional metadata

        Returns:
            Created Alert object
        """
        if severity not in self.SEVERITY_LEVELS:
            raise ValueError(f"Invalid severity level: {severity}")

        alert = Alert(
            id=f"alert_{self._alert_counter}",
            title=title,
            description=description,
            severity=severity,
            source=source,
            timestamp=datetime.now(),
            threat_id=threat_id,
            metadata=metadata
        )

        self._alerts.append(alert)
        self._alert_counter += 1

        logger.info(f"Created alert {alert.id}: {title}")
        return alert

    def send_alert(self, alert: Alert) -> bool:
        """Send an alert through all configured channels.

        Args:
            alert: Alert to send

        Returns:
            True if at least one channel succeeded
        """
        success = False

        for channel in self._channels:
            if channel.send(alert):
                success = True

        if success:
            logger.info(f"Alert {alert.id} sent successfully")
        else:
            logger.error(f"Failed to send alert {alert.id} through any channel")

        return success

    def process_threats(self, threats: List) -> int:
        """Process threats and create/send alerts.

        Args:
            threats: List of threat objects (must have attributes: type, severity, description, source, id)

        Returns:
            Number of alerts created
        """
        alerts_created = 0

        for threat in threats:
            # Convert threat to alert
            alert = self.create_alert(
                title=f"Threat Detected: {threat.type}",
                description=threat.description,
                severity=threat.severity,
                source=threat.source,
                threat_id=getattr(threat, 'id', None),
                metadata={
                    'confidence': getattr(threat, 'confidence', 0.0),
                    'indicators': getattr(threat, 'indicators', [])
                }
            )

            # Send the alert
            self.send_alert(alert)
            alerts_created += 1

        return alerts_created

    def get_alerts(self, severity: Optional[str] = None,
                  source: Optional[str] = None,
                  limit: Optional[int] = None) -> List[Alert]:
        """Get alerts with optional filtering.

        Args:
            severity: Filter by severity level
            source: Filter by source
            limit: Maximum number of alerts to return

        Returns:
            List of matching alerts
        """
        alerts = self._alerts

        if severity:
            alerts = [a for a in alerts if a.severity == severity]

        if source:
            alerts = [a for a in alerts if a.source == source]

        if limit:
            alerts = alerts[-limit:]  # Get most recent

        return alerts

    def get_alert_summary(self) -> Dict:
        """Get a summary of alerts.

        Returns:
            Summary statistics
        """
        if not self._alerts:
            return {'total_alerts': 0, 'severity_breakdown': {}}

        severity_counts = {}
        for alert in self._alerts:
            severity_counts[alert.severity] = severity_counts.get(alert.severity, 0) + 1

        return {
            'total_alerts': len(self._alerts),
            'severity_breakdown': severity_counts,
            'active_channels': len(self._channels)
        }

    def clear_alerts(self, older_than_days: Optional[int] = None) -> int:
        """Clear old alerts.

        Args:
            older_than_days: Clear alerts older than this many days (None for all)

        Returns:
            Number of alerts cleared
        """
        if older_than_days is None:
            cleared = len(self._alerts)
            self._alerts.clear()
        else:
            cutoff = datetime.now() - timedelta(days=older_than_days)
            original_count = len(self._alerts)
            self._alerts = [a for a in self._alerts if a.timestamp >= cutoff]
            cleared = original_count - len(self._alerts)

        logger.info(f"Cleared {cleared} alerts")
        return cleared