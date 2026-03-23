"""Audit trail: track changes, detect leaked vars, validate against schema."""

import os
import re
from datetime import datetime, timezone
from typing import Optional

from .vault import load_vault, load_meta


# Patterns that indicate potentially leaked secrets
LEAK_PATTERNS = [
    (re.compile(r"sk-[a-zA-Z0-9]{20,}"), "OpenAI API key"),
    (re.compile(r"sk-ant-[a-zA-Z0-9]{20,}"), "Anthropic API key"),
    (re.compile(r"AIza[a-zA-Z0-9_-]{35}"), "Google API key"),
    (re.compile(r"ghp_[a-zA-Z0-9]{36}"), "GitHub personal access token"),
    (re.compile(r"gho_[a-zA-Z0-9]{36}"), "GitHub OAuth token"),
    (re.compile(r"aws[_-]?secret[_-]?access[_-]?key", re.IGNORECASE), "AWS secret key reference"),
    (re.compile(r"AKIA[A-Z0-9]{16}"), "AWS access key ID"),
    (re.compile(r"xox[bpsa]-[a-zA-Z0-9-]+"), "Slack token"),
    (re.compile(r"-----BEGIN (RSA |EC |DSA )?PRIVATE KEY-----"), "Private key"),
    (re.compile(r"mongodb(\+srv)?://[^\s]+"), "MongoDB connection string"),
    (re.compile(r"postgres(ql)?://[^\s]+"), "PostgreSQL connection string"),
    (re.compile(r"mysql://[^\s]+"), "MySQL connection string"),
    (re.compile(r"redis://[^\s]+"), "Redis connection string"),
]


def get_audit_log(project_root: Optional[str] = None) -> list[dict]:
    """Get the audit log from metadata.

    Returns list of audit entries sorted newest first.
    """
    meta = load_meta(project_root)
    entries = meta.get("audit_log", [])
    return list(reversed(entries))


def detect_leaks_in_files(
    search_paths: Optional[list[str]] = None,
    exclude_patterns: Optional[list[str]] = None,
) -> list[dict]:
    """Scan files for potentially leaked secrets.

    Args:
        search_paths: Directories to scan (default: current directory).
        exclude_patterns: File patterns to exclude.

    Returns:
        List of {file, line, pattern_name, match_preview} dicts.
    """
    if not search_paths:
        search_paths = ["."]

    if not exclude_patterns:
        exclude_patterns = [
            ".git", "node_modules", "__pycache__", ".venv", "venv",
            ".env-sync", ".env", "*.enc", "*.pyc",
        ]

    findings = []

    for search_dir in search_paths:
        for root, dirs, files in os.walk(search_dir):
            # Filter excluded dirs
            dirs[:] = [
                d for d in dirs
                if d not in exclude_patterns
                and not any(d.endswith(p.lstrip("*")) for p in exclude_patterns if p.startswith("*"))
            ]

            for filename in files:
                # Skip excluded files
                if any(
                    filename == p or filename.endswith(p.lstrip("*"))
                    for p in exclude_patterns
                    if not p.startswith(".")
                ):
                    continue

                filepath = os.path.join(root, filename)

                try:
                    with open(filepath, "r", errors="replace") as f:
                        for line_num, line in enumerate(f, 1):
                            for pattern, name in LEAK_PATTERNS:
                                match = pattern.search(line)
                                if match:
                                    # Mask the finding
                                    matched = match.group()
                                    preview = matched[:8] + "..." + matched[-4:] if len(matched) > 16 else matched[:8] + "..."
                                    findings.append({
                                        "file": filepath,
                                        "line": line_num,
                                        "pattern_name": name,
                                        "match_preview": preview,
                                    })
                except (IOError, OSError):
                    continue

    return findings


def detect_leaks_in_vault(
    password: str,
    project_root: Optional[str] = None,
) -> list[dict]:
    """Check vault values for patterns that look like they contain nested secrets.

    E.g., a DATABASE_URL containing a password that's also stored separately.

    Returns list of findings.
    """
    vault_data = load_vault(password, project_root)
    findings = []

    for env_name, env_vars in vault_data.items():
        if not isinstance(env_vars, dict):
            continue

        for key, value in env_vars.items():
            if not isinstance(value, str):
                continue

            for pattern, name in LEAK_PATTERNS:
                if pattern.search(value):
                    findings.append({
                        "environment": env_name,
                        "key": key,
                        "pattern_name": name,
                        "warning": f"Value of {key} contains what looks like a {name}",
                    })

    return findings


def validate_env_schema(
    env_vars: dict[str, str],
    schema: dict,
) -> list[dict]:
    """Validate environment variables against a schema.

    Schema format:
    {
        "DATABASE_URL": {"required": true, "pattern": "^postgres://"},
        "PORT": {"required": true, "type": "integer", "min": 1, "max": 65535},
        "DEBUG": {"required": false, "enum": ["true", "false", "0", "1"]},
    }

    Returns list of validation error dicts.
    """
    errors = []

    for key, rules in schema.items():
        value = env_vars.get(key)

        # Required check
        if rules.get("required") and (value is None or value == ""):
            errors.append({
                "key": key,
                "error": "required",
                "message": f"Required variable '{key}' is missing or empty",
            })
            continue

        if value is None:
            continue

        # Type check
        var_type = rules.get("type")
        if var_type == "integer":
            try:
                int_val = int(value)
                if "min" in rules and int_val < rules["min"]:
                    errors.append({
                        "key": key,
                        "error": "min",
                        "message": f"'{key}' value {int_val} is below minimum {rules['min']}",
                    })
                if "max" in rules and int_val > rules["max"]:
                    errors.append({
                        "key": key,
                        "error": "max",
                        "message": f"'{key}' value {int_val} exceeds maximum {rules['max']}",
                    })
            except ValueError:
                errors.append({
                    "key": key,
                    "error": "type",
                    "message": f"'{key}' should be an integer but got '{value}'",
                })

        # Pattern check
        pattern = rules.get("pattern")
        if pattern:
            if not re.match(pattern, value):
                errors.append({
                    "key": key,
                    "error": "pattern",
                    "message": f"'{key}' does not match pattern '{pattern}'",
                })

        # Enum check
        enum = rules.get("enum")
        if enum and value not in enum:
            errors.append({
                "key": key,
                "error": "enum",
                "message": f"'{key}' value '{value}' not in allowed values {enum}",
            })

    return errors
