# Simple smoke test to real world websites
import os

from cycurl import requests

PROXY = os.environ.get("CYCURL_TEST_PROXY")
URLS = [
    "https://www.google.com",
    "https://www.apple.com",
]


def test_without_impersonate():
    for url in URLS:
        r = requests.get(url, proxy=PROXY)
        assert r.status_code == 200


def test_with_impersonate():
    for url in URLS:
        r = requests.get(url, impersonate="chrome", proxy=PROXY)
        assert r.status_code == 200


async def test_async():
    async with requests.AsyncSession(proxy=PROXY) as s:
        for url in URLS:
            r = await s.get(url)
            assert r.status_code == 200
