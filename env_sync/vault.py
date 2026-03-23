"""Encrypted vault: store env vars in AES-256-GCM encrypted file, PBKDF2 key derivation."""

import base64
import json
import os
from datetime import datetime, timezone
from typing import Optional

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes


VAULT_DIR = ".env-sync"
VAULT_FILE = "vault.enc"
SALT_FILE = "salt"
META_FILE = "meta.json"


def _derive_key(password: str, salt: bytes) -> bytes:
    """Derive AES-256 key from password using PBKDF2."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=600_000,
    )
    return kdf.derive(password.encode())


def _get_vault_dir(project_root: Optional[str] = None) -> str:
    root = project_root or os.getcwd()
    return os.path.join(root, VAULT_DIR)


def _get_vault_path(project_root: Optional[str] = None) -> str:
    return os.path.join(_get_vault_dir(project_root), VAULT_FILE)


def _get_salt_path(project_root: Optional[str] = None) -> str:
    return os.path.join(_get_vault_dir(project_root), SALT_FILE)


def _get_meta_path(project_root: Optional[str] = None) -> str:
    return os.path.join(_get_vault_dir(project_root), META_FILE)


def init_vault(password: str, project_root: Optional[str] = None) -> str:
    """Initialize a new encrypted vault.

    Creates .env-sync/ directory with:
    - salt: random salt for key derivation
    - vault.enc: encrypted (initially empty) vault
    - meta.json: metadata

    Returns path to vault directory.
    """
    vault_dir = _get_vault_dir(project_root)

    if os.path.exists(vault_dir):
        raise FileExistsError(f"Vault already initialized at {vault_dir}")

    os.makedirs(vault_dir, exist_ok=True)

    # Generate salt
    salt = os.urandom(32)
    salt_path = _get_salt_path(project_root)
    with open(salt_path, "wb") as f:
        f.write(salt)

    # Create initial empty vault
    save_vault({}, password, project_root)

    # Metadata
    meta = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "version": 1,
        "environments": ["base", "development", "staging", "production"],
    }
    meta_path = _get_meta_path(project_root)
    with open(meta_path, "w") as f:
        json.dump(meta, f, indent=2)

    return vault_dir


def vault_exists(project_root: Optional[str] = None) -> bool:
    """Check if vault is initialized."""
    return os.path.exists(_get_vault_path(project_root))


def _load_salt(project_root: Optional[str] = None) -> bytes:
    salt_path = _get_salt_path(project_root)
    if not os.path.exists(salt_path):
        raise FileNotFoundError("Salt file not found. Run 'env-sync init' first.")
    with open(salt_path, "rb") as f:
        return f.read()


def save_vault(
    data: dict, password: str, project_root: Optional[str] = None
) -> None:
    """Encrypt and save vault data.

    Args:
        data: Dict of environment variables (can be nested by environment).
        password: Master password for encryption.
        project_root: Project root directory.
    """
    salt = _load_salt(project_root)
    key = _derive_key(password, salt)

    plaintext = json.dumps(data, indent=2).encode()

    # AES-256-GCM encryption
    nonce = os.urandom(12)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)

    # Store as: nonce (12 bytes) + ciphertext
    vault_path = _get_vault_path(project_root)
    with open(vault_path, "wb") as f:
        f.write(nonce + ciphertext)


def load_vault(password: str, project_root: Optional[str] = None) -> dict:
    """Decrypt and load vault data.

    Args:
        password: Master password.
        project_root: Project root directory.

    Returns:
        Dict of environment variables.

    Raises:
        ValueError: If password is incorrect.
    """
    vault_path = _get_vault_path(project_root)
    if not os.path.exists(vault_path):
        raise FileNotFoundError("Vault not found. Run 'env-sync init' first.")

    salt = _load_salt(project_root)
    key = _derive_key(password, salt)

    with open(vault_path, "rb") as f:
        raw = f.read()

    if len(raw) < 12:
        raise ValueError("Vault file is corrupted.")

    nonce = raw[:12]
    ciphertext = raw[12:]

    try:
        aesgcm = AESGCM(key)
        plaintext = aesgcm.decrypt(nonce, ciphertext, None)
    except Exception:
        raise ValueError("Incorrect password or corrupted vault.")

    return json.loads(plaintext.decode())


def load_meta(project_root: Optional[str] = None) -> dict:
    """Load vault metadata."""
    meta_path = _get_meta_path(project_root)
    if not os.path.exists(meta_path):
        return {}
    with open(meta_path) as f:
        return json.load(f)


def save_meta(meta: dict, project_root: Optional[str] = None) -> None:
    """Save vault metadata."""
    meta_path = _get_meta_path(project_root)
    with open(meta_path, "w") as f:
        json.dump(meta, f, indent=2)
