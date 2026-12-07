"""Unit tests for SSRF-hardened HTTPS GET/POST fetcher and retry behavior."""

from __future__ import annotations

import io
import json
import sys
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, List

_PROJECT_ROOT = str(Path(__file__).resolve().parent.parent)
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

from src.fetcher import (
    FetchError,
    NotFoundError,
    SafeHttpFetcher,
    SSRFBlockedError,
    validate_public_https_url,
)


class _DummyResponse:
    def __init__(self, payload: bytes, status: int = 200) -> None:
        self._buf = io.BytesIO(payload)
        self.status = status

    def read(self, amt: int = -1) -> bytes:
        return self._buf.read(amt)

    def __enter__(self) -> "_DummyResponse":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        return None


class _MockOpener(urllib.request.OpenerDirector):
    def __init__(self, outcomes: List[Any]) -> None:
        super().__init__()
        self._outcomes = list(outcomes)
        self.calls = 0
        self.last_request = None

    def open(self, fullurl: Any, data: Any = None, timeout: Any = None) -> Any:
        self.calls += 1
        self.last_request = fullurl
        outcome = self._outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


class TestSafeHttpFetcher(unittest.TestCase):
    def test_blocks_http_non_allowlisted_and_ip_literals(self) -> None:
        public_dns = lambda host, port: ["104.16.25.34"]

        with self.assertRaises(SSRFBlockedError):
            validate_public_https_url(
                "http://registry.npmjs.org/express",
                dns_resolver=public_dns,
            )

        with self.assertRaises(SSRFBlockedError):
            validate_public_https_url(
                "https://evil.example.com/pypi/fastapi/json",
                dns_resolver=public_dns,
            )

        with self.assertRaises(SSRFBlockedError):
            validate_public_https_url(
                "https://169.254.169.254/latest/meta-data/",
                dns_resolver=public_dns,
            )

        with self.assertRaises(SSRFBlockedError):
            validate_public_https_url(
                "https://pypi.org:8443/pypi/fastapi/json",
                dns_resolver=public_dns,
            )

        with self.assertRaises(SSRFBlockedError):
            validate_public_https_url(
                "https://user:pass@api.osv.dev/v1/query",
                dns_resolver=public_dns,
            )

    def test_blocks_private_loopback_metadata_and_cgnat_dns_resolutions(self) -> None:
        blocked_ips = [
            "127.0.0.1",
            "10.0.0.5",
            "172.16.10.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "::1",
            "fe80::1",
            "::ffff:127.0.0.1",
        ]
        for ip in blocked_ips:
            with self.subTest(ip=ip):
                with self.assertRaises(SSRFBlockedError):
                    validate_public_https_url(
                        "https://api.osv.dev/v1/query",
                        dns_resolver=lambda host, port, _ip=ip: [_ip],
                    )

    def test_allows_all_four_official_public_hosts(self) -> None:
        public_dns = lambda host, port: ["151.101.0.223"]
        urls = [
            "https://registry.npmjs.org/@modelcontextprotocol%2Fsdk",
            "https://api.npmjs.org/downloads/range/last-month/express",
            "https://pypi.org/pypi/fastapi/json",
            "https://api.osv.dev/v1/query",
        ]
        for url in urls:
            with self.subTest(url=url):
                self.assertEqual(
                    validate_public_https_url(url, dns_resolver=public_dns),
                    url,
                )

    def test_retries_transient_503_and_supports_post_json(self) -> None:
        err_503 = urllib.error.HTTPError(
            url="https://api.osv.dev/v1/query",
            code=503,
            msg="Service Unavailable",
            hdrs={},
            fp=None,
        )
        ok_body = json.dumps({"vulns": [{"id": "GHSA-1234"}]}).encode("utf-8")
        opener = _MockOpener([err_503, _DummyResponse(ok_body)])
        slept: List[float] = []

        fetcher = SafeHttpFetcher(
            max_retries=2,
            backoff_seconds=0.1,
            dns_resolver=lambda host, port: ["34.117.186.192"],
            sleep_fn=slept.append,
            opener_factory=lambda: opener,
        )
        data = fetcher.post_json(
            "https://api.osv.dev/v1/query",
            {"package": {"name": "lodash", "ecosystem": "npm"}, "version": "4.17.20"},
        )
        self.assertEqual(data["vulns"][0]["id"], "GHSA-1234")
        self.assertEqual(opener.calls, 2)
        self.assertEqual(len(slept), 1)
        self.assertEqual(opener.last_request.get_method(), "POST")

    def test_404_raises_not_found_without_retry_and_enforces_size_limit(self) -> None:
        err_404 = urllib.error.HTTPError(
            url="https://pypi.org/pypi/nonexistent-pkg/json",
            code=404,
            msg="Not Found",
            hdrs={},
            fp=None,
        )
        opener_404 = _MockOpener([err_404])
        fetcher = SafeHttpFetcher(
            max_retries=2,
            dns_resolver=lambda host, port: ["151.101.0.223"],
            sleep_fn=lambda _: None,
            opener_factory=lambda: opener_404,
        )
        with self.assertRaises(NotFoundError):
            fetcher.get_json("https://pypi.org/pypi/nonexistent-pkg/json")
        self.assertEqual(opener_404.calls, 1)

        huge = b'{"x": "' + (b"a" * 5000) + b'"}'
        opener_big = _MockOpener([_DummyResponse(huge)])
        capped_fetcher = SafeHttpFetcher(
            max_retries=0,
            max_response_bytes=1024,
            dns_resolver=lambda host, port: ["151.101.0.223"],
            opener_factory=lambda: opener_big,
        )
        with self.assertRaises(FetchError):
            capped_fetcher.get_json("https://registry.npmjs.org/huge-pkg")


if __name__ == "__main__":
    unittest.main()
