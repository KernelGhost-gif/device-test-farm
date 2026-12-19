class DTFError(Exception):
    """Base error for expected Device Test Farm failures."""


class ValidationError(DTFError):
    pass


class AuthenticationError(DTFError):
    pass


class NotFoundError(DTFError):
    pass


class ConflictError(DTFError):
    pass


class PolicyError(DTFError):
    pass
