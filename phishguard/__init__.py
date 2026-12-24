"""PhishGuard URL CLI — offline heuristic phishing URL risk analyzer."""

from .analyzer import Finding, UrlAnalysis, analyze_url

__all__ = ["Finding", "UrlAnalysis", "analyze_url"]
__version__ = "1.0.0"
