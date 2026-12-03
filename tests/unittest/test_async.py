import pytest

from cycurl import AsyncCurl, Curl
from cycurl import _curl as m


async def test_init(server):
    ac = AsyncCurl()  # noqa F841


async def test_add_handle(server):
    ac = AsyncCurl()
    c = Curl()
    c.setopt(m.CURLOPT_URL, "http://example.com")
    c.setopt(m.CURLOPT_WRITEFUNCTION, lambda x: len(x))
    fut = ac.add_handle(c)
    await fut


async def test_add_handle_callback_exception(server):
    ac = AsyncCurl()
    c = Curl()
    c.setopt(m.CURLOPT_URL, str(server.url).encode())

    def write(data: bytes):
        raise ValueError("callback failed")

    c.setopt(m.CURLOPT_WRITEFUNCTION, write)
    with pytest.raises(ValueError, match="callback failed"):
        await ac.add_handle(c)
    await ac.close()


async def test_close_with_curl_closed_after_cancel(server):
    ac = AsyncCurl()
    c = Curl()
    c.setopt(m.CURLOPT_URL, str(server.url).encode())
    c.setopt(m.CURLOPT_WRITEFUNCTION, lambda x: len(x))
    fut = ac.add_handle(c)
    fut.cancel()
    c.close()
    await ac.close()


async def test_remove_handle_with_closed_curl(server):
    ac = AsyncCurl()
    c = Curl()
    c.setopt(m.CURLOPT_URL, str(server.url).encode())
    c.setopt(m.CURLOPT_WRITEFUNCTION, lambda x: len(x))
    fut = ac.add_handle(c)
    c.close()
    ac.remove_handle(c)
    assert fut.cancelled()
    ac.remove_handle(c)  # Repeated removal is harmless.
    await ac.close()


async def test_socket_action(server):
    ac = AsyncCurl()
    running = ac.socket_action(-1, 0)
    # assert running == 0
    c = Curl()
    c.setopt(m.CURLOPT_URL, "http://example.com")
    c.setopt(m.CURLOPT_WRITEFUNCTION, lambda x: len(x))
    fut = ac.add_handle(c)
    await fut
    running = ac.socket_action(-1, 0)  # noqa F841
    # assert running == 1


async def test_process_data(server): ...


async def test_multi_error_message_carries_the_libcurl_text():
    ac = AsyncCurl()
    with pytest.raises(m.CurlError, match=r"multi: \(1\) Invalid multi handle\. "):
        ac._check_error(1, "perform")
    await ac.close()

# cdef function is not visible in python, skip for the cython ver.
# async def test_socket_callback_remove_untracked_socket():
#     ac = AsyncCurl()
#     try:
#         for _ in range(2):
#             assert (
#                 socket_function(None, 3116, CURL_POLL_REMOVE, ac._self_handle, None)
#                 == 0
#             )
#         assert not ac._sockfds
#     finally:
#         await ac.close()


async def test_setopt_passes_integer_options_by_value():
    # https://github.com/lexiforest/curl_cffi/issues/901
    # libcurl reads integer multi options with va_arg(param, long), so the
    # pointer to the value must be dereferenced before the call.
    ac = AsyncCurl()
    try:
        # libcurl rejects negative values with CURLM_BAD_FUNCTION_ARGUMENT (10)
        assert ac.setopt(m.CURLMOPT_MAX_TOTAL_CONNECTIONS, -1) == 10
        assert ac.setopt(m.CURLMOPT_MAX_HOST_CONNECTIONS, -1) == 10
        # valid values are accepted
        assert ac.setopt(m.CURLMOPT_MAX_TOTAL_CONNECTIONS, 5) == 0
        assert ac.setopt(m.CURLMOPT_MAXCONNECTS, 10) == 0
    finally:
        await ac.close()
