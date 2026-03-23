"""CLI for env-sync: sync environment variables securely."""

import os
import sys

import click
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich import box

from . import __version__
from .vault import init_vault, vault_exists, load_vault
from .sync import parse_env_file, diff_env, push_to_vault, pull_from_vault
from .hierarchy import resolve_environment, get_layer_diff, list_environments
from .sharing import export_bundle_to_file, import_bundle_from_file
from .audit import get_audit_log, detect_leaks_in_files, validate_env_schema
from .exporters import export_from_vault, EXPORTERS

console = Console()


def _get_password(prompt: str = "Vault password: ") -> str:
    """Get password from env var or prompt."""
    password = os.environ.get("ENV_SYNC_PASSWORD")
    if password:
        return password
    return click.prompt(prompt, hide_input=True)


@click.group()
@click.version_option(version=__version__)
def cli():
    """Env Sync - Sync environment variables across repos and environments securely."""
    pass


@cli.command()
def init():
    """Initialize an encrypted env-sync vault."""
    if vault_exists():
        console.print("[red]Vault already initialized in this directory.[/red]")
        sys.exit(1)

    password = click.prompt("Set vault password", hide_input=True, confirmation_prompt=True)

    path = init_vault(password)
    console.print(f"[green]Vault initialized at {path}/[/green]")
    console.print("  Created: vault.enc, salt, meta.json")
    console.print("\n  Default environments: base, development, staging, production")
    console.print("\n  [dim]Add .env-sync/ to .gitignore (or share vault.enc securely)[/dim]")


@cli.command()
@click.option("--env", "environment", default="base", help="Target environment layer.")
@click.option("--file", "env_file", default=".env", help="Path to .env file.")
@click.option("--force", is_flag=True, help="Overwrite existing values.")
def push(environment, env_file, force):
    """Push local .env to the encrypted vault."""
    if not vault_exists():
        console.print("[red]Vault not initialized. Run 'env-sync init' first.[/red]")
        sys.exit(1)

    if not os.path.exists(env_file):
        console.print(f"[red]File not found: {env_file}[/red]")
        sys.exit(1)

    password = _get_password()

    try:
        result = push_to_vault(password, env_file, environment, force=force)
    except ValueError as e:
        console.print(f"[red]Error: {e}[/red]")
        sys.exit(1)

    console.print(f"[green]Pushed to vault ({environment}):[/green]")
    console.print(f"  Added: {result['added']}")
    console.print(f"  Updated: {result['updated']}")
    if result['skipped']:
        console.print(
            f"  [yellow]Skipped: {result['skipped']} (use --force to overwrite)[/yellow]"
        )


@cli.command()
@click.option("--env", "environment", default="development", help="Environment to pull.")
@click.option("--file", "env_file", default=".env", help="Output .env file path.")
def pull(environment, env_file):
    """Pull environment variables from vault to local .env."""
    if not vault_exists():
        console.print("[red]Vault not initialized. Run 'env-sync init' first.[/red]")
        sys.exit(1)

    password = _get_password()

    try:
        result = pull_from_vault(password, env_file, environment)
    except ValueError as e:
        console.print(f"[red]Error: {e}[/red]")
        sys.exit(1)

    console.print(f"[green]Pulled {result['variables_written']} variables ({environment}) to {result['file']}[/green]")


@cli.command()
@click.option("--env", "environment", default="development", help="Environment to compare.")
@click.option("--file", "env_file", default=".env", help="Local .env file.")
def diff(environment, env_file):
    """Show differences between local .env and vault."""
    if not vault_exists():
        console.print("[red]Vault not initialized.[/red]")
        sys.exit(1)

    password = _get_password()

    try:
        vault_data = load_vault(password)
    except ValueError as e:
        console.print(f"[red]Error: {e}[/red]")
        sys.exit(1)

    vault_env = resolve_environment(vault_data, environment)
    local_env = parse_env_file(env_file)

    result = diff_env(local_env, vault_env)

    table = Table(title=f"Diff: {env_file} vs vault ({environment})", box=box.ROUNDED)
    table.add_column("Status", width=10)
    table.add_column("Key")
    table.add_column("Local")
    table.add_column("Vault")

    for key, value in sorted(result["added_local"].items()):
        table.add_row("[green]+ local[/green]", key, _mask(value), "-")

    for key, value in sorted(result["added_vault"].items()):
        table.add_row("[cyan]+ vault[/cyan]", key, "-", _mask(value))

    for key, vals in sorted(result["modified"].items()):
        table.add_row(
            "[yellow]modified[/yellow]",
            key,
            _mask(vals["local"]),
            _mask(vals["vault"]),
        )

    for key, value in sorted(result["unchanged"].items()):
        table.add_row("[dim]same[/dim]", key, _mask(value), _mask(value))

    console.print(table)

    console.print(
        f"\n  Local only: {len(result['added_local'])} | "
        f"Vault only: {len(result['added_vault'])} | "
        f"Modified: {len(result['modified'])} | "
        f"Same: {len(result['unchanged'])}"
    )


@cli.command()
@click.argument("recipient")
@click.option("--env", "environment", default="development", help="Environment to share.")
@click.option("--output", "-o", default=None, help="Output bundle file.")
def share(recipient, environment, output):
    """Export encrypted env bundle for a team member."""
    if not vault_exists():
        console.print("[red]Vault not initialized.[/red]")
        sys.exit(1)

    vault_password = _get_password("Vault password: ")
    sharing_password = click.prompt(
        "Set sharing password (share with recipient)",
        hide_input=True,
        confirmation_prompt=True,
    )

    output_path = output or f"env-bundle-{recipient}.enc"

    try:
        result = export_bundle_to_file(
            vault_password, sharing_password, output_path,
            environment, recipient,
        )
    except ValueError as e:
        console.print(f"[red]Error: {e}[/red]")
        sys.exit(1)

    console.print(f"[green]Bundle exported for {recipient}:[/green]")
    console.print(f"  File: {result['file']}")
    console.print(f"  Environment: {result['environment']}")
    console.print(f"  Size: {result['size_bytes']} bytes")
    console.print(f"\n  [dim]Share the file AND the sharing password with {recipient}[/dim]")


@cli.command("import")
@click.argument("bundle_file", type=click.Path(exists=True))
@click.option("--file", "env_file", default=".env", help="Output .env file.")
def import_cmd(bundle_file, env_file):
    """Import an encrypted env bundle from a teammate."""
    sharing_password = click.prompt("Sharing password", hide_input=True)

    try:
        result = import_bundle_from_file(bundle_file, sharing_password, env_file)
    except ValueError as e:
        console.print(f"[red]Error: {e}[/red]")
        sys.exit(1)

    console.print(f"[green]Bundle imported:[/green]")
    console.print(f"  Variables: {result['variables_imported']}")
    console.print(f"  Environment: {result['environment']}")
    console.print(f"  Output: {result['output_file']}")


@cli.command()
def audit():
    """Show audit trail and check for leaked secrets."""
    if not vault_exists():
        console.print("[red]Vault not initialized.[/red]")
        sys.exit(1)

    # Show audit log
    entries = get_audit_log()

    if entries:
        table = Table(title="Audit Log (Recent)", box=box.SIMPLE)
        table.add_column("Time")
        table.add_column("Action")
        table.add_column("Environment")
        table.add_column("Count", justify="right")
        table.add_column("User")

        for entry in entries[:20]:
            ts = entry.get("timestamp", "?")
            if len(ts) > 19:
                ts = ts[:19]
            table.add_row(
                ts,
                entry.get("action", "?"),
                entry.get("environment", "?"),
                str(entry.get("count", "?")),
                entry.get("user", "?"),
            )

        console.print(table)
    else:
        console.print("[dim]No audit entries yet.[/dim]")

    # Scan for leaks
    console.print("\n[bold]Scanning for leaked secrets...[/bold]")
    findings = detect_leaks_in_files()

    if findings:
        console.print(f"\n[red]Found {len(findings)} potential leak(s):[/red]")
        for f in findings[:20]:
            console.print(
                f"  [red]![/red] {f['file']}:{f['line']} - "
                f"{f['pattern_name']}: {f['match_preview']}"
            )
    else:
        console.print("[green]  No leaked secrets detected.[/green]")


@cli.command()
@click.option("--env", "environment", default="development", help="Environment to export.")
@click.option("--format", "fmt", type=click.Choice(list(EXPORTERS.keys())), required=True, help="Export format.")
@click.option("--output", "-o", default=None, help="Output file path.")
def export(environment, fmt, output):
    """Export environment to various formats."""
    if not vault_exists():
        console.print("[red]Vault not initialized.[/red]")
        sys.exit(1)

    password = _get_password()

    try:
        content = export_from_vault(password, fmt, environment, output)
    except ValueError as e:
        console.print(f"[red]Error: {e}[/red]")
        sys.exit(1)

    console.print(f"[green]Exported {environment} as {fmt}[/green]")


def _mask(value: str, visible: int = 4) -> str:
    """Mask a value for display, showing only first/last chars."""
    if len(value) <= 8:
        return value[:2] + "*" * (len(value) - 2)
    return value[:visible] + "..." + value[-visible:]


def main():
    """Entry point."""
    cli()


if __name__ == "__main__":
    main()
