"""Network access for `ghidra-mcp setup`, behind a small interface that tests replace.

Only the standard library is used. TLS verification is never disabled: certificates come from
the platform trust store through `ssl.create_default_context()` (on Windows this reads the system
"ROOT"/"CA" stores, which is what makes machines with a TLS-inspecting antivirus work as long as
its root certificate is installed in Windows). If the optional `truststore` package happens to
be installed it is used instead; it is not a dependency.
"""

from __future__ import annotations

import hashlib
import json
import ssl
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable, Protocol

USER_AGENT = "ghidra-mcp-setup"
TIMEOUT = 30.0
CHUNK = 1 << 20
MAX_TEXT_BYTES = 4 << 20  # API answers and checksum files are small; refuse anything larger

ProgressCallback = Callable[[int, "int | None"], None]


class NetError(RuntimeError):
    """A network operation failed. The message is short and meant for the end user."""


class Net(Protocol):
    def get_json(self, url: str) -> Any: ...

    def get_text(self, url: str) -> str: ...

    def download(
        self,
        url: str,
        dest: Path,
        expected_size: int | None = None,
        progress: ProgressCallback | None = None,
    ) -> str:
        """Streams `url` into the new file `dest` and returns its SHA-256 (hex). On any failure
        `dest` is removed before the error is raised."""
        ...


def make_ssl_context() -> ssl.SSLContext:
    try:  # optional, never required
        import truststore  # type: ignore[import-not-found]

        return truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    except Exception:  # noqa: BLE001 - fall back to the stdlib context
        return ssl.create_default_context()


class _HttpsOnlyRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        if not newurl.lower().startswith("https://"):
            raise NetError(f"refusing a redirect to a non-HTTPS URL: {newurl}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class UrllibNet:
    """The real implementation (urllib, HTTPS only, certificates verified)."""

    def __init__(self, context: ssl.SSLContext | None = None, timeout: float = TIMEOUT):
        self._timeout = timeout
        self._opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=context or make_ssl_context()),
            _HttpsOnlyRedirects(),
        )

    def _open(self, url: str, accept: str):
        if not url.lower().startswith("https://"):
            raise NetError(f"refusing a non-HTTPS URL: {url}")
        request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": accept})
        try:
            return self._opener.open(request, timeout=self._timeout)
        except urllib.error.HTTPError as e:
            hint = ""
            if e.code in (403, 429) and "api.github.com" in url:
                hint = " (GitHub API rate limit? try again later)"
            raise NetError(f"{url}: HTTP {e.code}{hint}") from e
        except ssl.SSLCertVerificationError as e:
            raise NetError(
                f"{url}: TLS certificate not trusted ({e.verify_message}). Make sure the root "
                "certificate of your proxy/antivirus is in the system trust store; verification "
                "is never disabled"
            ) from e
        except (urllib.error.URLError, OSError) as e:
            raise NetError(f"{url}: {getattr(e, 'reason', e)}") from e

    def get_text(self, url: str) -> str:
        with self._open(url, "*/*") as response:
            raw = response.read(MAX_TEXT_BYTES + 1)
        if len(raw) > MAX_TEXT_BYTES:
            raise NetError(f"{url}: answer is unexpectedly large")
        return raw.decode("utf-8", errors="replace")

    def get_json(self, url: str) -> Any:
        text = self.get_text(url)
        try:
            return json.loads(text)
        except ValueError as e:
            raise NetError(f"{url}: answer is not valid JSON") from e

    def download(
        self,
        url: str,
        dest: Path,
        expected_size: int | None = None,
        progress: ProgressCallback | None = None,
    ) -> str:
        if dest.exists():
            raise NetError(f"{dest} already exists")
        digest = hashlib.sha256()
        received = 0
        try:
            with self._open(url, "application/octet-stream") as response, open(dest, "xb") as out:
                while True:
                    chunk = response.read(CHUNK)
                    if not chunk:
                        break
                    received += len(chunk)
                    if expected_size is not None and received > expected_size:
                        raise NetError(f"{url}: more data than announced ({expected_size} bytes)")
                    digest.update(chunk)
                    out.write(chunk)
                    if progress is not None:
                        progress(received, expected_size)
            if expected_size is not None and received != expected_size:
                raise NetError(f"{url}: truncated download ({received} of {expected_size} bytes)")
        except BaseException as e:
            dest.unlink(missing_ok=True)
            if isinstance(e, (NetError, KeyboardInterrupt)):
                raise
            if isinstance(e, OSError):
                raise NetError(f"{url}: {e}") from e
            raise
        return digest.hexdigest()
