"""Error taxonomy. Every rejection carries a human-actionable message."""


class SecurityBastardError(Exception):
    """Base class; message is safe to return to the submitter/caller."""


class ContractError(SecurityBastardError):
    """The submission violates the Ingestion Contract."""

    def __init__(self, message: str, path: str = ""):
        self.path = path
        super().__init__(f"{path}: {message}" if path else message)


class PolicyError(SecurityBastardError):
    """A Finding Type definition is invalid or ungoverned."""


class SeverityError(SecurityBastardError):
    """Native severity could not be normalized (ADR 0010: reject, never guess)."""


class ActionError(SecurityBastardError):
    """A lifecycle action (snooze/extend/dispute/...) is not permitted."""


class NotFoundError(SecurityBastardError):
    """Referenced finding does not exist."""
