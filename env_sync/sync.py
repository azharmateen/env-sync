"""Sync engine: compare local .env with vault, push/pull/merge."""

import os
import re
from datetime import datetime, timezone
from typing import Optional

from .vault import load_vault, save_vault, load_meta, save_meta
from .hierarchy import resolve_environment


def parse_env_file(path: str) -> dict[str, str]:
    """Parse a .env file into a dict.

    Handles:
    - KEY=VALUE
    - KEY="VALUE" (quoted)
    - KEY='VALUE' (single-quoted)
    - # comments
    - Empty lines
    - export KEY=VALUE
    """
    env_vars = {}

    if not os.path.exists(path):
        return env_vars

    with open(path) as f:
        for line in f:
            line = line.strip()

            # Skip empty lines and comments
            if not line or line.startswith("#"):
                continue

            # Remove 'export ' prefix
            if line.startswith("export "):
                line = line[7:]

            # Split on first =
            if "=" not in line:
                continue

            key, value = line.split("=", 1)
            key = key.strip()
            value = value.strip()

            # Remove quotes
            if (value.startswith('"') and value.endswith('"')) or (
                value.startswith("'") and value.endswith("'")
            ):
                value = value[1:-1]

            env_vars[key] = value

    return env_vars


def write_env_file(path: str, env_vars: dict[str, str]) -> None:
    """Write a dict to a .env file."""
    lines = []
    for key in sorted(env_vars.keys()):
        value = env_vars[key]
        # Quote values with spaces or special chars
        if " " in value or '"' in value or "'" in value or "#" in value:
            value = f'"{value}"'
        lines.append(f"{key}={value}")

    with open(path, "w") as f:
        f.write("\n".join(lines) + "\n")


def diff_env(
    local: dict[str, str], vault: dict[str, str]
) -> dict:
    """Compare local .env with vault and return differences.

    Returns:
        {
            'added_local': {key: value},   # In local but not vault
            'added_vault': {key: value},   # In vault but not local
            'modified': {key: {'local': val, 'vault': val}},  # Different values
            'unchanged': {key: value},     # Same in both
        }
    """
    local_keys = set(local.keys())
    vault_keys = set(vault.keys())

    added_local = {k: local[k] for k in local_keys - vault_keys}
    added_vault = {k: vault[k] for k in vault_keys - local_keys}

    modified = {}
    unchanged = {}

    for key in local_keys & vault_keys:
        if local[key] != vault[key]:
            modified[key] = {"local": local[key], "vault": vault[key]}
        else:
            unchanged[key] = local[key]

    return {
        "added_local": added_local,
        "added_vault": added_vault,
        "modified": modified,
        "unchanged": unchanged,
    }


def push_to_vault(
    password: str,
    env_path: str = ".env",
    environment: str = "base",
    project_root: Optional[str] = None,
    force: bool = False,
) -> dict:
    """Push local .env changes to the vault.

    Args:
        password: Vault password.
        env_path: Path to local .env file.
        environment: Target environment layer.
        project_root: Project root.
        force: Overwrite vault values without confirmation.

    Returns:
        Summary dict with counts of added/updated/skipped.
    """
    local_env = parse_env_file(env_path)
    vault_data = load_vault(password, project_root)

    if environment not in vault_data:
        vault_data[environment] = {}

    env_layer = vault_data[environment]

    added = 0
    updated = 0
    skipped = 0

    for key, value in local_env.items():
        if key not in env_layer:
            env_layer[key] = value
            added += 1
        elif env_layer[key] != value:
            if force:
                env_layer[key] = value
                updated += 1
            else:
                skipped += 1
        # else: unchanged

    vault_data[environment] = env_layer

    # Record audit entry
    _record_audit(vault_data, "push", environment, added + updated, project_root)

    save_vault(vault_data, password, project_root)

    return {"added": added, "updated": updated, "skipped": skipped}


def pull_from_vault(
    password: str,
    env_path: str = ".env",
    environment: str = "development",
    project_root: Optional[str] = None,
) -> dict:
    """Pull environment variables from vault to local .env.

    Uses hierarchy resolution: base -> environment overrides.

    Returns:
        Summary dict with counts.
    """
    vault_data = load_vault(password, project_root)
    resolved = resolve_environment(vault_data, environment)

    write_env_file(env_path, resolved)

    _record_audit(vault_data, "pull", environment, len(resolved), project_root)
    save_vault(vault_data, password, project_root)

    return {
        "variables_written": len(resolved),
        "environment": environment,
        "file": env_path,
    }


def _record_audit(
    vault_data: dict,
    action: str,
    environment: str,
    count: int,
    project_root: Optional[str] = None,
) -> None:
    """Record an audit entry in vault metadata."""
    meta = load_meta(project_root)

    if "audit_log" not in meta:
        meta["audit_log"] = []

    meta["audit_log"].append({
        "action": action,
        "environment": environment,
        "count": count,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "user": os.environ.get("USER", os.environ.get("USERNAME", "unknown")),
    })

    # Keep last 100 entries
    meta["audit_log"] = meta["audit_log"][-100:]

    save_meta(meta, project_root)
