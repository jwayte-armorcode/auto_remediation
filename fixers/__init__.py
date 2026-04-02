"""Fixer registry — ordered list of deterministic fixers."""

from .dependency import DependencyFixer

# Fixers are tried in order; first can_fix() match wins.
ALL_FIXERS = [
    DependencyFixer(),
]


def find_fixer(finding: dict):
    """Return the first fixer that can handle this finding, or None."""
    for fixer in ALL_FIXERS:
        if fixer.can_fix(finding):
            return fixer
    return None
