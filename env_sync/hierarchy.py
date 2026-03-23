"""Hierarchical envs: base -> development -> staging -> production with inheritance."""

from typing import Optional


# Default hierarchy: each level inherits from its parent
DEFAULT_HIERARCHY = {
    "base": None,
    "development": "base",
    "staging": "base",
    "production": "base",
}


def get_inheritance_chain(
    environment: str,
    hierarchy: Optional[dict[str, Optional[str]]] = None,
) -> list[str]:
    """Get the inheritance chain for an environment (bottom-up).

    E.g., for "staging" with default hierarchy: ["staging", "base"]

    Returns list from most specific to most general.
    """
    if hierarchy is None:
        hierarchy = DEFAULT_HIERARCHY

    chain = []
    current = environment

    # Prevent infinite loops
    visited = set()

    while current:
        if current in visited:
            break
        visited.add(current)
        chain.append(current)
        current = hierarchy.get(current)

    return chain


def resolve_environment(
    vault_data: dict,
    environment: str,
    hierarchy: Optional[dict[str, Optional[str]]] = None,
) -> dict[str, str]:
    """Resolve environment variables with hierarchy inheritance.

    Variables from more specific environments override less specific ones.

    Args:
        vault_data: Full vault data with nested environment dicts.
        environment: Target environment to resolve.
        hierarchy: Custom hierarchy map (default: base -> dev/staging/prod).

    Returns:
        Flat dict of resolved key-value pairs.
    """
    chain = get_inheritance_chain(environment, hierarchy)

    # Apply from most general to most specific (reversed chain)
    resolved = {}
    for env_name in reversed(chain):
        env_vars = vault_data.get(env_name, {})
        if isinstance(env_vars, dict):
            resolved.update(env_vars)

    return resolved


def get_layer_diff(
    vault_data: dict,
    environment: str,
    hierarchy: Optional[dict[str, Optional[str]]] = None,
) -> dict:
    """Show what a specific layer adds/overrides compared to its parent.

    Returns:
        {
            'inherited': {key: value},   # From parent
            'added': {key: value},       # New in this layer
            'overridden': {key: {'parent': val, 'current': val}},
        }
    """
    if hierarchy is None:
        hierarchy = DEFAULT_HIERARCHY

    parent = hierarchy.get(environment)

    current_vars = vault_data.get(environment, {})
    parent_resolved = resolve_environment(vault_data, parent) if parent else {}

    inherited = {}
    added = {}
    overridden = {}

    current_keys = set(current_vars.keys()) if isinstance(current_vars, dict) else set()
    parent_keys = set(parent_resolved.keys())

    for key in parent_keys - current_keys:
        inherited[key] = parent_resolved[key]

    for key in current_keys - parent_keys:
        added[key] = current_vars[key]

    for key in current_keys & parent_keys:
        if current_vars[key] != parent_resolved[key]:
            overridden[key] = {
                "parent": parent_resolved[key],
                "current": current_vars[key],
            }
        else:
            inherited[key] = current_vars[key]

    return {
        "inherited": inherited,
        "added": added,
        "overridden": overridden,
    }


def list_environments(vault_data: dict) -> list[str]:
    """List all environments that have data in the vault."""
    return [
        k for k in vault_data.keys()
        if isinstance(vault_data[k], dict) and k != "_audit"
    ]
