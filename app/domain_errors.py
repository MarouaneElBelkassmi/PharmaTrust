"""Domain exceptions shared by modules. Mapped to uniform HTTP bodies in gateway/errors.py."""


class Conflict(Exception):
    """The request conflicts with the current state."""


class InvalidRequest(Exception):
    """Well-formed but unacceptable request (mismatched modality, missing CSR)."""


class PolicyViolation(Exception):
    """A policy forbids the action (for example the alternative method while biometrics work)."""
