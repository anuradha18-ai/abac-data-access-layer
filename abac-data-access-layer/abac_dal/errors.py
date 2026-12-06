"""Exception hierarchy for the ABAC data access layer."""


class AbacError(Exception):
    """Base class for all errors raised by this package."""


class PolicyLoadError(AbacError):
    """A policy document is malformed or internally inconsistent."""


class CatalogError(AbacError):
    """The data catalog definition is malformed."""


class ObligationError(AbacError):
    """An obligation attached to a matching policy could not be resolved."""


class InvalidQueryError(AbacError):
    """A permitted request asked for something the data layer cannot serve."""
