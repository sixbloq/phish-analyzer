"""An offline email phishing analyzer."""

from .analyzer import Report, analyze_email, analyze_file
from .parser import ParsedEmail, parse_email

__version__ = "0.1.0"
__all__ = [
    "ParsedEmail",
    "Report",
    "analyze_email",
    "analyze_file",
    "parse_email",
    "__version__",
]
