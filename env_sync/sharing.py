"""Team sharing: export encrypted env bundle for specific user, import bundles."""

import base64
import json
import os
from datetime import datetime, timezone
from typing import Optional

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

from .vault import load_vault
from .hierarchy import resolve_environment


def _derive_sharing_key(password: str, salt: bytes) -> bytes:
    """Derive key from sharing password."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=600_000,
    )
    return kdf.derive(password.encode())


def export_bundle(
    vault_password: str,
    sharing_password: str,
    environment: str = "development",
    recipient: str = "teammate",
    keys: Optional[list[str]] = None,
    project_root: Optional[str] = None,
) -> str:
    """Export an encrypted env bundle for a team member.

    Args:
        vault_password: Password to decrypt the vault.
        sharing_password: Password to encrypt the bundle (share this with recipient).
        environment: Which environment to export.
        recipient: Name of the recipient (for audit).
        keys: Specific keys to include (None = all).
        project_root: Project root.

    Returns:
        Base64-encoded encrypted bundle string.
    """
    vault_data = load_vault(vault_password, project_root)
    resolved = resolve_environment(vault_data, environment)

    # Filter keys if specified
    if keys:
        resolved = {k: v for k, v in resolved.items() if k in keys}

    bundle_data = {
        "environment": environment,
        "variables": resolved,
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "recipient": recipient,
        "variable_count": len(resolved),
    }

    plaintext = json.dumps(bundle_data).encode()

    # Encrypt with sharing password
    salt = os.urandom(32)
    key = _derive_sharing_key(sharing_password, salt)
    nonce = os.urandom(12)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)

    # Pack: salt (32) + nonce (12) + ciphertext
    packed = salt + nonce + ciphertext

    # Base64 encode for easy sharing
    return base64.b64encode(packed).decode()


def import_bundle(
    bundle_b64: str,
    sharing_password: str,
    output_path: str = ".env",
) -> dict:
    """Import an encrypted env bundle.

    Args:
        bundle_b64: Base64-encoded encrypted bundle.
        sharing_password: Password to decrypt the bundle.
        output_path: Path to write the .env file.

    Returns:
        Summary dict.
    """
    packed = base64.b64decode(bundle_b64)

    if len(packed) < 44:
        raise ValueError("Invalid bundle format.")

    salt = packed[:32]
    nonce = packed[32:44]
    ciphertext = packed[44:]

    key = _derive_sharing_key(sharing_password, salt)

    try:
        aesgcm = AESGCM(key)
        plaintext = aesgcm.decrypt(nonce, ciphertext, None)
    except Exception:
        raise ValueError("Incorrect password or corrupted bundle.")

    bundle_data = json.loads(plaintext.decode())

    variables = bundle_data.get("variables", {})

    # Write to .env file
    lines = []
    for key_name in sorted(variables.keys()):
        value = variables[key_name]
        if " " in str(value) or '"' in str(value):
            value = f'"{value}"'
        lines.append(f"{key_name}={value}")

    with open(output_path, "w") as f:
        f.write("\n".join(lines) + "\n")

    return {
        "environment": bundle_data.get("environment"),
        "variables_imported": len(variables),
        "exported_at": bundle_data.get("exported_at"),
        "recipient": bundle_data.get("recipient"),
        "output_file": output_path,
    }


def export_bundle_to_file(
    vault_password: str,
    sharing_password: str,
    output_path: str,
    environment: str = "development",
    recipient: str = "teammate",
    keys: Optional[list[str]] = None,
    project_root: Optional[str] = None,
) -> dict:
    """Export bundle and save to file.

    Returns summary dict.
    """
    bundle = export_bundle(
        vault_password, sharing_password, environment,
        recipient, keys, project_root,
    )

    with open(output_path, "w") as f:
        f.write(bundle)

    return {
        "file": output_path,
        "environment": environment,
        "recipient": recipient,
        "size_bytes": len(bundle),
    }


def import_bundle_from_file(
    bundle_path: str,
    sharing_password: str,
    output_path: str = ".env",
) -> dict:
    """Import bundle from file.

    Returns summary dict.
    """
    with open(bundle_path) as f:
        bundle_b64 = f.read().strip()

    return import_bundle(bundle_b64, sharing_password, output_path)
