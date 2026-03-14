---
name: soc-ops-workspace
description: "SOC Operations Python Tools - Security-focused development guidelines for threat detection, log analysis, and incident response automation."
---

# SOC Operations Workspace Instructions

## Mandatory Development Checklist
Before any code changes:
- **Lint**: Run `flake8` and `black --check` to ensure code style compliance
- **Build**: Run `pip install -e .` to verify package builds correctly
- **Test**: Run `pytest` to ensure all tests pass

## Guidelines
- **Security**: Never hardcode secrets; validate inputs; avoid exposing sensitive data in errors
- **Code Quality**: Use type hints, logging module, docstrings, and unit tests
- **Data Handling**: Handle PII/logs carefully; prefer structured formats; optimize for large datasets
- **SOC Practices**: Reference MITRE ATT&CK; support automated alerting; consider compliance (GDPR, HIPAA)
- **Dependencies**: Use pyproject.toml deps; pandas/numpy for data, scikit-learn for ML, requests for networking, matplotlib for visualization

Ensure all changes align with SOC security best practices.