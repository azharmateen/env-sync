# env-sync

[![Built with Claude Code](https://img.shields.io/badge/Built%20with-Claude%20Code-blue?logo=anthropic&logoColor=white)](https://claude.ai/code)


Sync environment variables across repos, environments, and team members securely.

## Features

- **Encrypted vault**: AES-256-GCM encryption with PBKDF2 key derivation (600K iterations)
- **Hierarchical environments**: base -> development/staging/production with inheritance
- **Push/pull sync**: compare local .env with vault, merge changes
- **Team sharing**: export encrypted bundles for team members with separate password
- **Audit trail**: track who changed what and when
- **Leak detection**: scan codebase for accidentally committed secrets
- **Multiple export formats**: .env, Docker Compose, Kubernetes Secret YAML, Terraform tfvars, Vercel JSON, shell script

## Installation

```bash
pip install -e .
```

## Quick Start

```bash
# Initialize vault
env-sync init
# Enter and confirm master password

# Push local .env to vault (base layer)
env-sync push --env base --file .env

# Push environment-specific overrides
env-sync push --env production --file .env.production

# Pull resolved environment (inherits from base)
env-sync pull --env development

# Show diff between local and vault
env-sync diff --env staging

# Share with a teammate
env-sync share alice --env development
# Creates env-bundle-alice.enc

# Import shared bundle (on teammate's machine)
env-sync import env-bundle-alice.enc

# View audit trail + leak scan
env-sync audit

# Export to Kubernetes Secret
env-sync export --env production --format k8s -o secrets.yaml
```

## Environment Hierarchy

```
base (shared defaults)
  |-- development (local dev overrides)
  |-- staging (staging-specific)
  |-- production (production secrets)
```

Each environment inherits all variables from `base` and can override any of them.

## Export Formats

| Format | Command | Output |
|--------|---------|--------|
| .env | `--format dotenv` | Standard .env file |
| Docker | `--format docker` | Docker Compose env_file |
| Kubernetes | `--format k8s` | Secret YAML with base64 values |
| Terraform | `--format terraform` | .tfvars file |
| Vercel | `--format vercel` | Vercel env JSON |
| Shell | `--format shell` | Bash export script |

## Security

- Vault encryption: AES-256-GCM (authenticated encryption)
- Key derivation: PBKDF2-HMAC-SHA256, 600,000 iterations
- Sharing: separate password per bundle, same encryption
- Leak detection: 12+ patterns for common API keys and connection strings

## Environment Variable

Set `ENV_SYNC_PASSWORD` to skip the password prompt:
```bash
export ENV_SYNC_PASSWORD=my-vault-password
env-sync pull --env production
```

## License

MIT
