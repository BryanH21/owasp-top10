# OWASP A10:2021 - Server-Side Request Forgery (SSRF) — SECURE VERSION
# Fix: Validate the URL against a strict allowlist of permitted schemes and hostnames
# before making any outbound request. Disable redirects to prevent bouncing
# from an allowed host to an internal address.

import requests
from urllib.parse import urlparse

ALLOWED_HOSTS = {'api.trusted.com', 'data.partner.org'}

def fetch_url(url: str) -> str:
    parsed = urlparse(url)

    # Reject any non-HTTPS scheme (blocks file://, gopher://, ftp://, http://, etc.)
    if parsed.scheme != 'https':
        raise ValueError("Only HTTPS URLs are permitted.")

    # Enforce hostname allowlist — blocks 169.254.169.254, localhost, 10.x.x.x, etc.
    if parsed.hostname not in ALLOWED_HOSTS:
        raise ValueError(f"Host not permitted: {parsed.hostname}")

    # allow_redirects=False prevents an allowlisted URL from redirecting to an internal target
    response = requests.get(url, timeout=5, allow_redirects=False)
    response.raise_for_status()
    return response.text
