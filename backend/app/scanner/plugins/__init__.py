"""Importing this package registers every built-in plugin."""

from app.scanner.plugins import email_security, exposure, http_headers, tls_cert

__all__ = ["email_security", "exposure", "http_headers", "tls_cert"]
