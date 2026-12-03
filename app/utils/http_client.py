"""
HTTP client with timeout, retry logic, and safe HTML sampling.
"""

import logging
import ssl
import threading
import time
import requests
import urllib3
from urllib.parse import urlparse
from requests.adapters import HTTPAdapter
from requests.exceptions import ProxyError
from urllib3.util.retry import Retry
from .validators import resolve_public_addresses, ssrf_guard_or_raise

log = logging.getLogger(__name__)

DEFAULT_HEADERS = {
    "User-Agent": "SecuritryScanner/2.0 (Educational; Authorized Use Only)",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.5",
}

# Maximum HTML bytes to read for tech fingerprinting (40 KB)
HTML_SAMPLE_BYTES = 40_960


class PinnedPublicHTTPAdapter(HTTPAdapter):
    """Connect to a validated public IP while preserving HTTP Host and TLS SNI."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._pools: dict[tuple[str, str, int, str], urllib3.connectionpool.HTTPConnectionPool] = {}
        self._pool_lock = threading.Lock()

    def get_connection(self, url, proxies=None):
        if proxies and any(proxies.get(key) for key in ("http", "https")):
            raise ProxyError("Proxy use is disabled for validated scanner requests.")

        parsed = urlparse(url)
        scheme = parsed.scheme.lower()
        hostname = parsed.hostname
        if scheme not in ("http", "https") or not hostname:
            raise ValueError("Only HTTP(S) targets with a hostname are supported.")

        port = parsed.port or (443 if scheme == "https" else 80)
        address = resolve_public_addresses(hostname)[0]
        key = (scheme, hostname.lower(), port, address)
        with self._pool_lock:
            pool = self._pools.get(key)
            if pool is None:
                if scheme == "https":
                    pool = urllib3.HTTPSConnectionPool(
                        address,
                        port=port,
                        server_hostname=hostname,
                        assert_hostname=hostname,
                        cert_reqs=ssl.CERT_REQUIRED,
                    )
                else:
                    pool = urllib3.HTTPConnectionPool(address, port=port)
                self._pools[key] = pool
        return pool

    def send(self, request, **kwargs):
        parsed = urlparse(request.url)
        if parsed.netloc:
            # The socket connects to the pinned IP; the server still receives
            # the requested hostname for virtual hosting.
            request.headers["Host"] = parsed.netloc
        return super().send(request, **kwargs)

    def close(self):
        with self._pool_lock:
            pools, self._pools = self._pools, {}
        for pool in pools.values():
            pool.close()
        super().close()


def _make_session(max_retries: int = 2) -> requests.Session:
    """Create a requests.Session with a retry adapter."""
    session = requests.Session()
    retry = Retry(
        total=max_retries,
        backoff_factor=0.3,
        status_forcelist=[429, 500, 502, 503, 504],
        allowed_methods=["GET", "HEAD"],
    )
    adapter = PinnedPublicHTTPAdapter(max_retries=retry)
    session.trust_env = False
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    session.headers.update(DEFAULT_HEADERS)
    return session


def fetch_url(url: str, timeout: tuple = (4, 10), max_retries: int = 2) -> dict:
    """
    Fetch a URL and return a structured dict with response metadata.

    Returns
    -------
    dict with keys:
        final_url, status_code, response_headers,
        elapsed_ms, html_sample, error
    """
    info: dict = {
        "final_url": None,
        "status_code": None,
        "response_headers": {},
        "elapsed_ms": None,
        "html_sample": None,
        "error": None,
    }

    try:
        session = _make_session(max_retries=max_retries)
        start = time.perf_counter()

        target_host = urlparse(url).hostname
        if not target_host:
            raise ValueError("Target URL must include a hostname.")
        # Validate immediately before the request and refuse redirects so a
        # public target cannot redirect the scanner into a private network.
        ssrf_guard_or_raise(target_host)
        response = session.get(
            url,
            timeout=timeout,
            allow_redirects=False,
            stream=True,
        )

        info["final_url"] = response.url
        info["status_code"] = response.status_code
        info["response_headers"] = dict(response.headers)
        info["elapsed_ms"] = int((time.perf_counter() - start) * 1000)

        # Read first 40 KB for fingerprinting — don't load the full page
        chunk = response.raw.read(HTML_SAMPLE_BYTES, decode_content=True)
        try:
            encoding = response.encoding or "utf-8"
            info["html_sample"] = chunk.decode(encoding, errors="replace")
        except (UnicodeDecodeError, LookupError):
            info["html_sample"] = chunk.decode("utf-8", errors="replace")

        log.debug("Fetched %s → %s (%d ms)", url, response.status_code, info["elapsed_ms"])

    except ValueError as exc:
        info["error"] = str(exc)
        log.warning("Unsafe target blocked for %s", url)
    except requests.exceptions.Timeout:
        info["error"] = "Request timed out."
        log.warning("Timeout fetching %s", url)
    except requests.exceptions.TooManyRedirects:
        info["error"] = "Too many redirects."
        log.warning("Too many redirects for %s", url)
    except requests.exceptions.SSLError as exc:
        info["error"] = f"SSL error: {exc}"
        log.warning("SSL error for %s: %s", url, exc)
    except requests.exceptions.ConnectionError as exc:
        info["error"] = f"Connection error: {type(exc).__name__}"
        log.warning("Connection error for %s: %s", url, exc)
    except requests.exceptions.RequestException as exc:
        info["error"] = f"Request failed: {type(exc).__name__}"
        log.warning("Request failed for %s: %s", url, exc)
    finally:
        try:
            session.close()
        except Exception:
            pass

    return info
