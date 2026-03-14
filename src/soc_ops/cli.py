"""Command-line interface for SOC Operations tools."""

import json
from pathlib import Path
from typing import Optional

import click
from loguru import logger

from soc_ops import AlertManager, LogAnalyzer, ThreatDetector
from soc_ops.alerts import EmailChannel, FileChannel, WebhookChannel


@click.group()
@click.option('--verbose', '-v', is_flag=True, help='Enable verbose logging')
@click.option('--config', type=click.Path(exists=True), help='Configuration file path')
def cli(verbose: bool, config: Optional[str]):
    """SOC Operations Python Tools - Command Line Interface"""
    if verbose:
        logger.add(lambda msg: click.echo(msg, err=True), level="DEBUG")
    else:
        logger.add(lambda msg: click.echo(msg, err=True), level="INFO")

    # Load configuration if provided
    if config:
        click.echo(f"Loading configuration from: {config}")
        # TODO: Load and apply configuration


@cli.command()
@click.argument('log_file', type=click.Path(exists=True))
@click.option('--output', '-o', type=click.Path(), help='Output file for parsed logs')
@click.option('--format', type=click.Choice(['json', 'csv']), default='json', help='Output format')
def analyze(log_file: str, output: Optional[str], format: str):
    """Analyze a log file for security events and anomalies."""
    click.echo(f"Analyzing log file: {log_file}")

    try:
        analyzer = LogAnalyzer()

        # Parse the log file
        entries = analyzer.parse_file(log_file)
        click.echo(f"Parsed {len(entries)} log entries")

        # Detect anomalies
        anomalies = analyzer.detect_anomalies(entries)
        if anomalies:
            click.echo(f"Detected {len(anomalies)} anomalies:")
            for anomaly in anomalies:
                click.echo(f"  - {anomaly['type']}: {anomaly['description']}")

        # Convert to DataFrame for analysis
        df = analyzer.to_dataframe(entries)

        # Output results
        if output:
            output_path = Path(output)
            if format == 'json':
                result = {
                    'entries': [entry.__dict__ for entry in entries],
                    'anomalies': anomalies,
                    'summary': {
                        'total_entries': len(entries),
                        'anomalies_count': len(anomalies),
                        'time_range': {
                            'start': df['timestamp'].min().isoformat() if not df.empty else None,
                            'end': df['timestamp'].max().isoformat() if not df.empty else None
                        }
                    }
                }
                with open(output_path, 'w') as f:
                    json.dump(result, f, indent=2, default=str)
            else:
                df.to_csv(output_path, index=False)

            click.echo(f"Results saved to: {output_path}")
        else:
            # Print summary to console
            click.echo(f"Log analysis complete. Found {len(anomalies)} potential issues.")

    except Exception as e:
        click.echo(f"Error analyzing log file: {e}", err=True)
        raise click.Abort() from None


@cli.command()
@click.argument('input_data', type=click.Path(exists=True))
@click.option('--model', type=click.Path(), help='Path to trained model (optional)')
@click.option('--output', '-o', type=click.Path(), help='Output file for threats')
def detect(input_data: str, model: Optional[str], output: Optional[str]):
    """Detect threats in log data or text files."""
    click.echo(f"Detecting threats in: {input_data}")

    try:
        detector = ThreatDetector()

        input_path = Path(input_data)

        if input_path.suffix.lower() == '.json':
            # Load JSON data
            with open(input_path) as f:
                data = json.load(f)

            if isinstance(data, list):
                threats = detector.scan_logs(data)
            else:
                threats = detector.scan_text(json.dumps(data))
        else:
            # Assume text file
            with open(input_path) as f:
                text = f.read()
            threats = detector.scan_text(text, source=input_path.name)

        click.echo(f"Detected {len(threats)} potential threats")

        # Display threats
        for threat in threats:
            click.echo(f"[{threat.severity.upper()}] {threat.type}: {threat.description}")
            if threat.indicators:
                click.echo(f"  Indicators: {', '.join(threat.indicators[:3])}")

        # Save results if requested
        if output:
            result = {
                'threats': [threat.__dict__ for threat in threats],
                'summary': detector.get_threat_summary(threats)
            }
            output_path = Path(output)
            with open(output_path, 'w') as f:
                json.dump(result, f, indent=2, default=str)
            click.echo(f"Threat analysis saved to: {output_path}")

    except Exception as e:
        click.echo(f"Error detecting threats: {e}", err=True)
        raise click.Abort() from None


@cli.command()
@click.option('--email', is_flag=True, help='Configure email notifications')
@click.option('--webhook', type=str, help='Configure webhook URL')
@click.option('--file', type=click.Path(), help='Configure file output')
@click.option('--test', is_flag=True, help='Send a test alert')
def alerts(email: bool, webhook: str, file: Optional[str], test: bool):
    """Configure and test alert notifications."""
    manager = AlertManager()

    if email:
        # Interactive email configuration
        click.echo("Configuring email notifications...")
        smtp_server = click.prompt("SMTP server")
        smtp_port = click.prompt("SMTP port", type=int, default=587)
        username = click.prompt("Username")
        password = click.prompt("Password", hide_input=True)
        from_email = click.prompt("From email")
        to_emails = click.prompt("To emails (comma-separated)").split(',')

        channel = EmailChannel(smtp_server, smtp_port, username, password,
                              from_email, [email.strip() for email in to_emails])
        manager.add_channel(channel)
        click.echo("Email channel configured")

    if webhook:
        channel = WebhookChannel(webhook)
        manager.add_channel(channel)
        click.echo("Webhook channel configured")

    if file:
        channel = FileChannel(file)
        manager.add_channel(channel)
        click.echo(f"File channel configured: {file}")

    if test:
        # Send a test alert
        alert = manager.create_alert(
            title="Test Alert",
            description="This is a test alert to verify notification channels",
            severity="low",
            source="cli"
        )
        if manager.send_alert(alert):
            click.echo("Test alert sent successfully")
        else:
            click.echo("Failed to send test alert", err=True)

    if not any([email, webhook, file, test]):
        click.echo("No configuration options provided. Use --help for available options.")


@cli.command()
@click.option('--port', '-p', default=8000, help='Port to run the dashboard on')
@click.option('--host', default='localhost', help='Host to bind the dashboard to')
def dashboard(port: int, host: str):
    """Start the SOC dashboard web interface."""
    click.echo(f"Starting SOC dashboard on {host}:{port}")
    click.echo("Dashboard not yet implemented - coming soon!")
    # TODO: Implement web dashboard


@cli.command()
def version():
    """Show version information."""
    from soc_ops import __version__
    click.echo(f"SOC Operations Python Tools v{__version__}")


if __name__ == '__main__':
    cli()