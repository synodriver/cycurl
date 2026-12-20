import base64
import gc
import json
import os
import weakref
from importlib import import_module
from io import BytesIO
from typing import cast
from unittest import mock

import pytest
import trustme

from cycurl import *
from cycurl._curl import _default_cacert

#######################################################################################
# testing setopt
#######################################################################################


def test_get(server):
    c = Curl()
    c.setopt(CURLOPT_URL, str(server.url).encode())
    c.perform()


def test_post(server):
    c = Curl()
    url = str(server.url.copy_with(path="/echo_body"))
    c.setopt(CURLOPT_URL, url.encode())
    c.setopt(CURLOPT_POST, 1)
    c.setopt(CURLOPT_POSTFIELDS, b"foo=bar")
    buffer = BytesIO()
    c.setopt(CURLOPT_WRITEDATA, buffer)
    c.perform()
    assert buffer.getvalue() == b"foo=bar"


def test_put(server):
    c = Curl()
    c.setopt(CURLOPT_URL, str(server.url).encode())
    c.setopt(CURLOPT_CUSTOMREQUEST, b"PUT")
    c.perform()


def test_delete(server):
    c = Curl()
    c.setopt(CURLOPT_URL, str(server.url).encode())
    c.setopt(CURLOPT_CUSTOMREQUEST, b"DELETE")
    c.perform()


def test_post_data_with_size(server):
    c = Curl()
    url = str(server.url.copy_with(path="/echo_body"))
    c.setopt(CURLOPT_URL, url.encode())
    c.setopt(CURLOPT_CUSTOMREQUEST, b"POST")
    c.setopt(CURLOPT_POSTFIELDS, b"\0" * 7)
    c.setopt(CURLOPT_POSTFIELDSIZE, 7)
    buffer = BytesIO()
    c.setopt(CURLOPT_WRITEDATA, buffer)
    c.perform()
    assert buffer.getvalue() == b"\0" * 7


def test_headers(server):
    c = Curl()
    url = str(server.url.copy_with(path="/echo_headers"))
    c.setopt(CURLOPT_URL, url.encode())
    c.setopt(CURLOPT_HTTPHEADER, [b"Foo: bar"])
    buffer = BytesIO()
    c.setopt(CURLOPT_WRITEDATA, buffer)
    c.perform()
    headers = json.loads(buffer.getvalue().decode())
    assert headers["Foo"][0] == "bar"

    # https://github.com/lexiforest/curl_cffi/issues/16
    c.setopt(CURLOPT_HTTPHEADER, [b"Foo: baz"])
    buffer = BytesIO()
    c.setopt(CURLOPT_WRITEDATA, buffer)
    c.perform()
    headers = json.loads(buffer.getvalue().decode())
    assert headers["Foo"][0] == "baz"


def test_protocol_specific_header_lists():
    c = Curl()
    try:
        c.setopt(CURLOPT_HTTP3_HTTPHEADER, [b"X-H3: yes"])
        c.setopt(CURLOPT_WS_HTTPHEADER, [b"X-WS: yes"])

        # assert _wrapper.ffi.string(c._http3_headers.data) == b"X-H3: yes" # not work for cython
        # assert _wrapper.ffi.string(c._ws_headers.data) == b"X-WS: yes"

        c.clean_handles_and_buffers()

        # assert c._http3_headers == _wrapper.ffi.NULL
        # assert c._ws_headers == _wrapper.ffi.NULL
    finally:
        c.close()


def test_proxy_headers(server):
    # XXX: only tests that proxy header is not present for target server, should add
    # tests that verifies proxy headers are sent to proxy server.
    c = Curl()
    url = str(server.url.copy_with(path="/echo_headers"))
    c.setopt(CURLOPT_URL, url.encode())
    c.setopt(CURLOPT_PROXYHEADER, [b"Foo: bar"])
    buffer = BytesIO()
    c.setopt(CURLOPT_WRITEDATA, buffer)
    c.perform()
    headers = json.loads(buffer.getvalue().decode())
    assert "Foo" not in headers

    # https://github.com/lexiforest/curl_cffi/issues/16
    c.setopt(CURLOPT_PROXYHEADER, [b"Foo: baz"])
    buffer = BytesIO()
    c.setopt(CURLOPT_WRITEDATA, buffer)
    c.perform()
    headers = json.loads(buffer.getvalue().decode())
    assert "Foo" not in headers


def test_http3_proxy_type():
    c = Curl()
    c.setopt(CURLOPT_PROXYTYPE, CURLPROXY_HTTPS3)


def test_write_function_memory_leak(server):
    c = Curl()
    for _ in range(10):
        url = str(server.url.copy_with(path="/echo_headers"))
        c.setopt(CURLOPT_URL, url.encode())
        c.setopt(CURLOPT_HTTPHEADER, [b"Foo: bar"])
        buffer = BytesIO()
        c.setopt(CURLOPT_WRITEDATA, buffer)
        c.perform()
    ref = weakref.ref(buffer)
    del buffer
    assert ref() is None


def test_write_function(server):
    c = Curl()
    url = str(server.url.copy_with(path="/echo_body"))
    c.setopt(CURLOPT_URL, url.encode())
    c.setopt(CURLOPT_POST, 1)
    c.setopt(CURLOPT_POSTFIELDS, b"foo=bar")

    buffer = BytesIO()

    def write(data: bytes):
        buffer.write(data)
        return len(data)

    c.setopt(CURLOPT_WRITEFUNCTION, write)
    c.perform()
    assert buffer.getvalue() == b"foo=bar"


def test_write_function_keyboard_interrupt(server):
    c = Curl()
    c.setopt(CURLOPT_URL, str(server.url).encode())

    def write(data: bytes):
        raise KeyboardInterrupt

    c.setopt(CURLOPT_WRITEFUNCTION, write)
    with pytest.raises(KeyboardInterrupt):
        c.perform()


def test_debug_function_exception(server):
    c = Curl()
    c.setopt(CURLOPT_URL, str(server.url).encode())
    c.setopt(CURLOPT_WRITEDATA, BytesIO())
    c.setopt(CURLOPT_VERBOSE, 1)

    def debug(type_: int, data: bytes):
        raise ValueError("debug callback failed")

    c.setopt(CURLOPT_DEBUGFUNCTION, debug)
    with pytest.raises(ValueError, match="debug callback failed"):
        c.perform()


def test_read_function(server):
    c = Curl()
    url = str(server.url.copy_with(path="/echo_body"))
    c.setopt(CURLOPT_URL, url.encode())
    c.setopt(CURLOPT_UPLOAD, 1)
    data = b"hello world"
    source = BytesIO(data)

    def read(max_len: int) -> bytes:
        return source.read(max_len)

    c.setopt(CURLOPT_READFUNCTION, read)
    c.setopt(CURLOPT_INFILESIZE, len(data))

    buffer = BytesIO()
    c.setopt(CURLOPT_WRITEDATA, buffer)
    c.perform()
    assert buffer.getvalue() == data


@pytest.mark.parametrize("option", [CURLOPT_READDATA, CURLOPT_READFUNCTION])
def test_read_callback_rejects_unwritten_byte_count(server, option):
    class Reader:
        def read(self, size):
            return 1

    reader = Reader()
    c = Curl()
    try:
        c.setopt(CURLOPT_URL, str(server.url.copy_with(path="/echo_body")).encode())
        c.setopt(CURLOPT_UPLOAD, 1)
        c.setopt(option, reader if option == CURLOPT_READDATA else reader.read)
        with pytest.raises(ValueError, match="Invalid read callback return code"):
            c.perform()
    finally:
        c.close()


def test_cookies(server):
    c = Curl()
    url = str(server.url.copy_with(path="/echo_cookies"))
    c.setopt(CURLOPT_URL, url.encode())
    c.setopt(CURLOPT_COOKIE, b"foo=bar")
    buffer = BytesIO()
    c.setopt(CURLOPT_WRITEDATA, buffer)
    c.perform()
    cookies = json.loads(buffer.getvalue().decode())
    # print(cookies)
    assert cookies["foo"] == "bar"


def test_auth(server):
    c = Curl()
    url = str(server.url.copy_with(path="/echo_headers"))
    c.setopt(CURLOPT_URL, url.encode())
    c.setopt(CURLOPT_USERNAME, b"foo")
    c.setopt(CURLOPT_PASSWORD, b"bar")
    buffer = BytesIO()
    c.setopt(CURLOPT_WRITEDATA, buffer)
    c.perform()
    headers = json.loads(buffer.getvalue().decode())
    assert (
        headers["Authorization"][0] == f"Basic {base64.b64encode(b'foo:bar').decode()}"
    )


def test_timeout(server):
    c = Curl()
    url = str(server.url.copy_with(path="/slow_response"))
    c.setopt(CURLOPT_URL, url.encode())
    c.setopt(CURLOPT_TIMEOUT_MS, 100)
    with pytest.raises(CurlError, match=r"curl: \(28\)"):
        c.perform()


def test_repeated_headers_after_error(server):
    c = Curl()
    url = str(server.url.copy_with(path="/slow_response"))
    c.setopt(CURLOPT_URL, url.encode())
    c.setopt(CURLOPT_TIMEOUT_MS, 100)
    c.setopt(CURLOPT_HTTPHEADER, [b"Foo: bar"])
    with pytest.raises(CurlError, match=r"curl: \(28\)"):
        c.perform()

    # another request
    url = str(server.url.copy_with(path="/echo_headers"))
    c.setopt(CURLOPT_URL, url.encode())
    c.setopt(CURLOPT_TIMEOUT_MS, 0)
    c.setopt(CURLOPT_HTTPHEADER, [b"Foo: bar"])
    buffer = BytesIO()
    c.setopt(CURLOPT_WRITEDATA, buffer)
    c.perform()
    headers = json.loads(buffer.getvalue().decode())
    assert len(headers["Foo"]) == 1
    # print(headers)


def test_follow_redirect(server):
    c = Curl()
    url = str(server.url.copy_with(path="/redirect_301"))
    c.setopt(CURLOPT_URL, url.encode())
    c.setopt(CURLOPT_FOLLOWLOCATION, 1)
    c.perform()
    assert c.getinfo(CURLINFO_RESPONSE_CODE) == 200
    assert c.getinfo(CURLINFO_REDIRECT_HISTORY) == [f"301\t{url}".encode()]


def test_not_follow_redirect(server):
    c = Curl()
    url = str(server.url.copy_with(path="/redirect_301"))
    c.setopt(CURLOPT_URL, url.encode())
    c.perform()
    assert c.getinfo(CURLINFO_RESPONSE_CODE) == 301
    assert c.getinfo(CURLINFO_REDIRECT_HISTORY) == []


def test_http_proxy_changed_path(server):
    c = Curl()
    proxy_url = str(server.url).rstrip("/")
    print("proxy url", proxy_url)
    c.setopt(CURLOPT_URL, b"http://example.org")
    c.setopt(CURLOPT_PROXY, proxy_url.encode())
    buffer = BytesIO()
    c.setopt(CURLOPT_WRITEDATA, buffer)
    c.perform()
    rsp = json.loads(buffer.getvalue().decode())
    assert rsp["Hello"] == "http_proxy!"


def test_https_proxy_using_connect(server):
    c = Curl()
    proxy_url = str(server.url)
    c.setopt(CURLOPT_URL, b"https://example.org")
    c.setopt(CURLOPT_PROXY, proxy_url.encode())
    c.setopt(CURLOPT_HTTPPROXYTUNNEL, 1)
    buffer = BytesIO()
    c.setopt(CURLOPT_WRITEDATA, buffer)
    with pytest.raises(CurlError, match=r"curl: \(35\)"):
        c.perform()


def test_verify(https_server):
    c = Curl()
    url = str(https_server.url)
    c.setopt(CURLOPT_URL, url.encode())
    with pytest.raises(CurlError) as exc_info:
        c.perform()
    assert exc_info.value.code == CURLE_PEER_FAILED_VERIFICATION


def test_verify_false(https_server):
    c = Curl()
    url = str(https_server.url)
    c.setopt(CURLOPT_URL, url.encode())
    c.setopt(CURLOPT_SSL_VERIFYPEER, 0)
    c.setopt(CURLOPT_SSL_VERIFYHOST, 0)
    c.perform()


def test_cainfo_blob(https_server, cert_authority):
    c = Curl()
    url = https_server.url.copy_with(host="localhost")
    c.setopt(CURLOPT_URL, str(url).encode())
    c.setopt(CURLOPT_CAINFO_BLOB, cert_authority.cert_pem.bytes())
    c.setopt(CURLOPT_WRITEDATA, BytesIO())
    c.perform()
    assert c.getinfo(CURLINFO_RESPONSE_CODE) == 200


def test_cainfo_blob_untrusted(https_server):
    c = Curl()
    c.setopt(CURLOPT_URL, str(https_server.url).encode())
    c.setopt(CURLOPT_CAINFO_BLOB, trustme.CA().cert_pem.bytes())
    with pytest.raises(CurlError) as exc_info:
        c.perform()
    assert exc_info.value.code == CURLE_PEER_FAILED_VERIFICATION


def test_cainfo_blob_clear(https_server, ca_cert_pem_file):
    c = Curl()
    try:
        url = https_server.url.copy_with(host="localhost")
        c.setopt(CURLOPT_URL, str(url).encode())
        c.setopt(CURLOPT_CAINFO, ca_cert_pem_file)
        c.setopt(CURLOPT_CAINFO_BLOB, trustme.CA().cert_pem.bytes())
        with pytest.raises(CurlError) as exc_info:
            c.perform()
        assert exc_info.value.code == CURLE_PEER_FAILED_VERIFICATION

        c.setopt(CURLOPT_CAINFO_BLOB, None)
        c.setopt(CURLOPT_WRITEDATA, BytesIO())
        c.perform()
        assert c.getinfo(CURLINFO_RESPONSE_CODE) == 200
    finally:
        c.close()


def test_sslcert_blob(mtls_server, cert_authority, client_cert):
    c = Curl()
    url = mtls_server.url.copy_with(host="localhost")
    c.setopt(CURLOPT_URL, str(url).encode())
    c.setopt(CURLOPT_CAINFO_BLOB, cert_authority.cert_pem.bytes())
    # bytearray and str are accepted as well as bytes
    c.setopt(CURLOPT_SSLCERT_BLOB, bytearray(client_cert.cert_chain_pems[0].bytes()))
    c.setopt(CURLOPT_SSLCERTTYPE, "PEM")
    c.setopt(CURLOPT_SSLKEY_BLOB, client_cert.private_key_pem.bytes().decode())
    c.setopt(CURLOPT_SSLKEYTYPE, "PEM")
    c.setopt(CURLOPT_WRITEDATA, BytesIO())
    c.perform()
    assert c.getinfo(CURLINFO_RESPONSE_CODE) == 200


def test_sslcert_blob_missing(mtls_server, cert_authority):
    c = Curl()
    url = mtls_server.url.copy_with(host="localhost")
    c.setopt(CURLOPT_URL, str(url).encode())
    c.setopt(CURLOPT_CAINFO_BLOB, cert_authority.cert_pem.bytes())
    with pytest.raises(CurlError):
        c.perform()


def test_referer(server):
    c = Curl()
    url = str(server.url.copy_with(path="/echo_headers"))
    c.setopt(CURLOPT_URL, url.encode())
    c.setopt(CURLOPT_REFERER, b"http://example.org")
    buffer = BytesIO()
    c.setopt(CURLOPT_WRITEDATA, buffer)
    c.perform()
    headers = json.loads(buffer.getvalue().decode())
    assert headers["Referer"][0] == "http://example.org"


#######################################################################################
# testing getinfo
#######################################################################################


def test_effective_url(server):
    c = Curl()
    url = str(server.url.copy_with(path="/redirect_301"))
    c.setopt(CURLOPT_URL, url.encode())
    c.setopt(CURLOPT_FOLLOWLOCATION, 1)
    c.perform()
    assert c.getinfo(CURLINFO_EFFECTIVE_URL) == str(server.url).encode()


def test_status_code(server):
    c = Curl()
    url = str(server.url)
    c.setopt(CURLOPT_URL, url.encode())
    c.perform()
    assert c.getinfo(CURLINFO_RESPONSE_CODE) == 200


def test_active_socket(server):
    c = Curl()
    c.setopt(CURLOPT_URL, str(server.url).encode())
    c.setopt(CURLOPT_CONNECT_ONLY, 1)
    c.perform()
    socket = c.getinfo(CURLINFO_ACTIVESOCKET)
    assert isinstance(socket, int)
    assert socket >= 0


def test_active_socket_without_connection():
    c = Curl()
    assert c.getinfo(CURLINFO_ACTIVESOCKET) == -1


def test_response_headers(server):
    c = Curl()
    url = str(server.url.copy_with(path="/set_headers"))
    c.setopt(CURLOPT_URL, url.encode())
    buffer = BytesIO()
    c.setopt(CURLOPT_HEADERDATA, buffer)
    c.perform()
    headers = buffer.getvalue().decode()
    for line in headers.splitlines():
        if line.startswith("x-test"):
            assert line.startswith("x-test: test")


def test_response_cookies(server):
    c = Curl()
    url = str(server.url.copy_with(path="/set_cookies"))
    c.setopt(CURLOPT_URL, url.encode())
    buffer = BytesIO()
    c.setopt(CURLOPT_HEADERDATA, buffer)
    c.perform()
    headers = buffer.getvalue()
    cookie = c.parse_cookie_headers(headers.splitlines())
    for name, morsel in cookie.items():
        if name == "foo":
            assert morsel.value == "bar"


def test_elapsed(server):
    c = Curl()
    url = str(server.url)
    c.setopt(CURLOPT_URL, url.encode())
    c.perform()
    assert cast(int, c.getinfo(CURLINFO_TOTAL_TIME)) > 0


def test_reason(server):
    c = Curl()
    url = str(server.url)
    c.setopt(CURLOPT_URL, url.encode())
    buffer = BytesIO()
    c.setopt(CURLOPT_HEADERDATA, buffer)
    c.perform()
    headers = buffer.getvalue()
    headers = headers.splitlines()
    assert c.get_reason_phrase(headers[0]) == b"OK"


def test_resolve(server):
    c = Curl()
    url = "http://example.com:8008"
    c.setopt(CURLOPT_RESOLVE, ["example.com:8008:127.0.0.1"])
    c.setopt(CURLOPT_URL, url)
    c.perform()


def test_duphandle(server):
    c = Curl()
    c.setopt(CURLOPT_URL, str(server.url.copy_with(path="/redirect_loop")).encode())
    c.setopt(CURLOPT_FOLLOWLOCATION, 1)
    c.setopt(CURLOPT_MAXREDIRS, 2)
    c = c.duphandle()
    with pytest.raises(CurlError):
        c.perform()

# not work for cython
# def test_resolve_curl_version_does_not_need_easy_handle(monkeypatch):
#     version_module = import_module("curl_cffi.__version__")
#
#     class DummyFFI:
#         @staticmethod
#         def string(value):
#             return value
#
#     class DummyLib:
#         @staticmethod
#         def curl_version():
#             return b"libcurl/fake"
#
#         @staticmethod
#         def curl_easy_init():
#             raise AssertionError("curl_easy_init should not be called")
#
#     monkeypatch.setattr(_wrapper, "ffi", DummyFFI())
#     monkeypatch.setattr(_wrapper, "lib", DummyLib())
#
#     assert version_module._resolve_curl_version() == "libcurl/fake"


# ---------------------------------------------------------------------------
# _default_cacert tests
# ---------------------------------------------------------------------------


def test_default_cacert_ssl_cert_file(tmp_path):
    ca_file = tmp_path / "ca.pem"
    ca_file.write_text("dummy")
    with mock.patch.dict(os.environ, {"SSL_CERT_FILE": str(ca_file)}, clear=False):
        assert _default_cacert() == str(ca_file)


def test_default_cacert_curl_ca_bundle(tmp_path):
    ca_file = tmp_path / "ca.pem"
    ca_file.write_text("dummy")
    env = {"CURL_CA_BUNDLE": str(ca_file)}
    with mock.patch.dict(os.environ, env, clear=False):
        # Remove SSL_CERT_FILE to avoid it taking priority
        os.environ.pop("SSL_CERT_FILE", None)
        assert _default_cacert() == str(ca_file)


def test_default_cacert_env_priority(tmp_path):
    ssl_file = tmp_path / "ssl.pem"
    ssl_file.write_text("dummy")
    curl_file = tmp_path / "curl.pem"
    curl_file.write_text("dummy")
    env = {"SSL_CERT_FILE": str(ssl_file), "CURL_CA_BUNDLE": str(curl_file)}
    with mock.patch.dict(os.environ, env, clear=False):
        assert _default_cacert() == str(ssl_file)


def test_default_cacert_env_nonexistent_path_skipped(tmp_path):
    env = {"SSL_CERT_FILE": "/nonexistent/ca.pem"}
    with mock.patch.dict(os.environ, env, clear=False):
        # Should not return the nonexistent path
        result = _default_cacert()
        assert result != "/nonexistent/ca.pem"


def test_default_cacert_falls_back_without_env():
    env_clear = {"SSL_CERT_FILE": "", "CURL_CA_BUNDLE": "", "REQUESTS_CA_BUNDLE": ""}
    with mock.patch.dict(os.environ, env_clear, clear=False):
        result = _default_cacert()
        # Should return either the system CA or certifi
        assert os.path.exists(result)


def test_default_cacert_without_trust_env(tmp_path):
    ca_file = tmp_path / "ca.pem"
    ca_file.write_text("dummy")
    env = {
        "SSL_CERT_FILE": str(ca_file),
        "CURL_CA_BUNDLE": str(ca_file),
        "REQUESTS_CA_BUNDLE": str(ca_file),
    }
    with mock.patch.dict(os.environ, env, clear=False):
        result = _default_cacert(trust_env=False)
        assert result != str(ca_file)
        assert os.path.exists(result)


def test_error_falls_back_to_the_code_text_when_the_buffer_is_empty():
    c = Curl()
    with pytest.raises(CurlError) as exc:
        c.setopt(9999, 1)
    assert exc.value.code == CURLE_UNKNOWN_OPTION
    assert "curl: (48) An unknown option was passed in to libcurl." in str(exc.value)


def test_error_keeps_the_buffer_text_when_libcurl_sets_it():
    c = Curl()
    with pytest.raises(CurlError) as exc:
        c.perform()
    assert exc.value.code == CURLE_URL_MALFORMAT
    assert "No URL set" in str(exc.value)


def test_error_is_freed_without_gc():
    c = Curl()
    gc.disable()
    try:
        try:
            c.setopt(9999, 1)
        except CurlError as e:
            ref = weakref.ref(e)
        assert ref() is None
    finally:
        gc.enable()
