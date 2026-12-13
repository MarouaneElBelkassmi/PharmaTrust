class AcquisitionError(Exception):
    """The capture cannot be used (blurry, no face...). Never decide on a bad sample.

    `reasons` are capture-quality hints for the operator; they reveal nothing about identity.
    """

    def __init__(self, reasons):
        self.reasons = list(reasons)
        super().__init__(",".join(self.reasons))


class BiometricUnavailable(Exception):
    """A biometric backend is down or not installed: the alternative method applies."""
