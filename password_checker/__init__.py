"""Password strength and breach checks (no plaintext leaves the machine)."""

from .breach import BreachResult, check_password
from .strength import StrengthReport, evaluate

__all__ = ["BreachResult", "check_password", "StrengthReport", "evaluate"]
__version__ = "1.0.0"
