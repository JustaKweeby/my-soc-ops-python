"""SOC Operations Python Tools.

A comprehensive toolkit for security operations center (SOC) tasks including
log analysis, threat detection, and automated incident response.
"""

__version__ = "0.1.0"
__author__ = "SOC Team"
__email__ = "soc@example.com"

from .alerts import AlertManager
from .analyzer import LogAnalyzer
from .detector import ThreatDetector

__all__ = ["LogAnalyzer", "ThreatDetector", "AlertManager"]
