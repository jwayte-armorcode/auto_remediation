"""Base class for deterministic fixers."""

from abc import ABC, abstractmethod


class FixResult:
    """Result of a fix attempt."""
    def __init__(self, file_path: str, original: str, fixed: str, description: str):
        self.file_path = file_path
        self.original = original
        self.fixed = fixed
        self.description = description

    @property
    def changed(self) -> bool:
        return self.original != self.fixed


class BaseFixer(ABC):
    """Abstract base for deterministic vulnerability fixers."""

    name: str = "base"

    @abstractmethod
    def can_fix(self, finding: dict) -> bool:
        """Return True if this fixer can handle the given finding."""
        ...

    @abstractmethod
    def get_fix(self, finding: dict, file_content: str):
        """Generate a fix. Returns FixResult or None if fix cannot be applied."""
        ...

    def get_target_file(self, finding: dict):
        """Extract the file path that needs fixing from the finding data."""
        # ArmorCode findings may store file path in various fields depending on tool
        for key in ("filePath", "file_path", "fileName", "file_name", "location", "path"):
            val = finding.get(key)
            if val:
                return val
        # Check nested asset details
        asset = finding.get("assetDetails", {})
        if isinstance(asset, dict):
            for key in ("filePath", "path", "fileName"):
                val = asset.get(key)
                if val:
                    return val
        return None
