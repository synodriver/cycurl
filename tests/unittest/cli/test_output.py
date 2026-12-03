import argparse

import pytest

from cycurl import _curl as m
from cycurl.cli.output import (
    _http_ver_label,
    _sanitize_filename,
    determine_print_spec,
)


@pytest.mark.parametrize(
    "version, expected",
    [
        (m.CURL_HTTP_VERSION_1_0, "1.0"),
        (m.CURL_HTTP_VERSION_1_1, "1.1"),
        (m.CURL_HTTP_VERSION_2_0, "2"),
        (m.CURL_HTTP_VERSION_2TLS, "2"),
        (m.CURL_HTTP_VERSION_2_PRIOR_KNOWLEDGE, "2"),
        (m.CURL_HTTP_VERSION_3, "3"),
        (m.CURL_HTTP_VERSION_3ONLY, "3"),
        (999, "1.1"),
    ],
)
def test_http_ver_label(version, expected):
    r = argparse.Namespace(http_version=version)
    assert _http_ver_label(r) == expected


def _make_args(**overrides):
    defaults = dict(
        print_spec=None,
        verbose=False,
        headers_only=False,
        body_only=False,
        download=False,
        quiet=False,
    )
    defaults.update(overrides)
    return argparse.Namespace(**defaults)


@pytest.mark.parametrize(
    "overrides, expected",
    [
        (dict(print_spec="Hh"), "Hh"),
        (dict(quiet=True), ""),
        (dict(verbose=True), "HhBb"),
        (dict(headers_only=True), "h"),
        (dict(body_only=True), "b"),
        (dict(download=True), "h"),
    ],
)
def test_determine_print_spec(overrides, expected):
    assert determine_print_spec(_make_args(**overrides)) == expected


@pytest.mark.parametrize(
    "input, expected",
    [
        ("report.pdf", "report.pdf"),
        ("../../etc/passwd", "passwd"),
        ("C:\\Users\\test\\file.txt", "file.txt"),
        ("file name (1).txt", "file_name__1_.txt"),
        ("file\x00name.txt", "filename.txt"),
        ("", "download"),
        ("???", "___"),
    ],
)
def test_sanitize_filename(input, expected):
    assert _sanitize_filename(input) == expected
