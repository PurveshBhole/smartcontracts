"""Exception hierarchy. Errors carry enough context to be recorded in result JSON."""


class PatchWardenError(Exception):
    """Base class for all patchwarden errors."""


class ConfigError(PatchWardenError):
    pass


class ToolUnavailableError(PatchWardenError):
    """An external tool (forge, halmos, solc, node, ...) is missing or unusable."""

    def __init__(self, tool: str, detail: str):
        super().__init__(f"{tool}: {detail}")
        self.tool = tool
        self.detail = detail


class DatasetError(PatchWardenError):
    pass


class TaskNotFoundError(PatchWardenError):
    pass


class PropertyError(PatchWardenError):
    """A property specification is malformed or cannot be compiled for its target."""


class UnsupportedFeatureError(PatchWardenError):
    """The target uses a feature that Phase 1 cannot model faithfully."""


class LeakageError(PatchWardenError):
    """Ground-truth information was about to reach a blind-mode detector input."""
