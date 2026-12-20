from __future__ import annotations

import asyncio
from collections import deque
from collections.abc import AsyncIterable, Awaitable, Callable, Iterable, Iterator
from contextlib import suppress
from io import SEEK_END, SEEK_SET, BytesIO
from typing import IO, TYPE_CHECKING, Any, Union, cast, final

from cycurl import _curl as m
from cycurl.requests.exceptions import UnrewindableBodyError

if TYPE_CHECKING:
    from cycurl._curl import AsyncCurl, Curl


RequestData = Union[
    dict[str, str],
    list[tuple[str, str]],
    str,
    BytesIO,
    bytes,
]
SyncRequestContent = Union[str, bytes, bytearray, IO[bytes], Iterable[bytes]]
RequestContent = Union[SyncRequestContent, AsyncIterable[bytes]]

_BODY_NOT_REWINDABLE = object()

# Upper bound for one blocking wait, so signals like Ctrl-C are handled promptly.
_POLL_INTERVAL_MS = 100
DEFAULT_STREAM_BUFFER_CHUNKS = 64


@final
class _StreamBody(m._StreamBody):
    """Pull-based body of a sync streaming response.

    The transfer runs on a private multi handle that is only driven from
    ``read()``, and stays paused while the caller holds a chunk, so libcurl reads
    from the socket only as fast as the body is consumed. Resuming from a pause
    also restarts libcurl's stall detection, the low speed timeout used for
    streams, which otherwise lags behind ``timeout`` by a few seconds.
    """

    def __init__(
        self,
        curl: Curl,
        run_blocking: Callable[[Callable[[], int]], int],
        max_chunks: int = DEFAULT_STREAM_BUFFER_CHUNKS,
    ) -> None:
        super().__init__(curl, run_blocking, max_chunks)

    def _poll_interval_ms(self) -> int:
        return _POLL_INTERVAL_MS


@final
class _AsyncStreamBody:
    """Body of an async streaming response.

    The transfer runs on the session's ``AsyncCurl`` and pauses when the chunk
    buffer is full. Draining the buffer resumes the transfer in batches.
    """

    def __init__(
        self,
        curl: Curl,
        acurl: AsyncCurl,
        max_chunks: int = DEFAULT_STREAM_BUFFER_CHUNKS,
    ) -> None:
        self.curl = curl
        self._acurl = acurl
        self._chunks: deque[bytes] = deque()
        self._max_chunks = max_chunks
        self._paused = False
        self._done = False
        self._closed = False
        self._error: BaseException | None = None
        self._waiter: asyncio.Future[None] | None = None
        self._future: asyncio.Future[None] | None = None
        self._task: asyncio.Task[None] | None = None

    def write(self, chunk: bytes) -> int:
        """Buffer chunks until the limit, then let libcurl retain pending data."""
        if len(self._chunks) >= self._max_chunks:
            self._paused = True
            return m.CURL_WRITEFUNC_PAUSE
        self._chunks.append(chunk)
        self._wake()
        return len(chunk)

    async def start(
        self,
        to_error: Callable[[m.CurlError], BaseException],
        on_finish: Callable[[], Awaitable[None]],
    ) -> None:
        """Start the transfer and wait for the first body chunk or its end.

        Raises the transfer's error if it fails before any body is received.
        ``on_finish`` runs once the transfer is over, or aborted by ``close()``,
        but not before this returns, so the caller can still read the handle's
        infos.
        """
        try:
            future = self._future = self._acurl.add_handle(self.curl)
        except BaseException:
            await on_finish()
            raise
        started = asyncio.get_running_loop().create_future()
        self._task = asyncio.create_task(
            self._run(future, started, to_error, on_finish)
        )
        try:
            await self._wait()
            if not self._chunks and self._error is not None:
                raise self._error
        finally:
            started.set_result(None)

    async def _run(
        self,
        future: asyncio.Future[None],
        started: asyncio.Future[None],
        to_error: Callable[[m.CurlError], BaseException],
        on_finish: Callable[[], Awaitable[None]],
    ) -> None:
        try:
            # Unlike awaiting it, this doesn't raise when close() cancels the future.
            await asyncio.wait((future,))
            if not future.cancelled():
                error = future.exception()
                if isinstance(error, m.CurlError):
                    error = to_error(error)
                self._error = error
        finally:
            self._done = True
            self._wake()
            await started
            await on_finish()

    def _wake(self) -> None:
        waiter = self._waiter
        if waiter is not None and not waiter.done():
            waiter.set_result(None)

    async def _wait(self) -> None:
        while not self._chunks and not (self._done or self._closed):
            self._waiter = asyncio.get_running_loop().create_future()
            try:
                await self._waiter
            finally:
                self._waiter = None

    async def read(self) -> bytes | None:
        """Return the next chunk, or ``None`` at the end of the body or once
        closed."""
        await self._wait()
        if self._closed:
            return None
        if not self._chunks:
            if self._error is not None:
                raise self._error
            return None
        chunk = self._chunks.popleft()
        # The handle can't be unpaused once it left the multi, e.g. when the
        # session was closed.
        if (
            not self._chunks
            and self._paused
            and not cast(asyncio.Future, self._future).done()
        ):
            self._paused = False
            # libcurl may hand over buffered data before this returns.
            self.curl.pause(m.CURLPAUSE_CONT)
        return chunk

    def close(self) -> None:
        """Abort the transfer if it's still running. Cleanup completes in the
        background, await ``aclose()`` to wait for it."""
        self._closed = True
        self._chunks.clear()
        self._wake()
        future = self._future
        # Nothing to abort once the transfer is over or the session closed it, and
        # a response collected after its loop closed can't abort anymore.
        if (
            future is not None
            and not future.done()
            and not future.get_loop().is_closed()
        ):
            self._acurl.remove_handle(self.curl)

    async def aclose(self) -> None:
        """Abort the transfer if it's still running, and wait for the cleanup."""
        self.close()
        if self._task is not None:
            await self._task


def _capture_body_position(data: object | None, content: object | None):
    """Capture enough state to safely replay a request body after a failed attempt."""
    body = content if content is not None else data
    if not hasattr(body, "read"):
        if content is not None and isinstance(body, AsyncIterable):
            return None if body.__aiter__() is not body else _BODY_NOT_REWINDABLE
        if content is not None and isinstance(body, Iterable):
            return None if iter(body) is not body else _BODY_NOT_REWINDABLE
        return None
    try:
        if hasattr(body, "seekable") and not body.seekable():
            raise OSError
        return body.tell()
    except (AttributeError, OSError):
        return _BODY_NOT_REWINDABLE


def _rewind_body(body: object | None, position: object) -> None:
    if position is None:
        return
    if position is _BODY_NOT_REWINDABLE:
        raise UnrewindableBodyError("Unable to rewind streamed request body for retry")
    try:
        body.seek(position)
    except (AttributeError, OSError) as exc:
        raise UnrewindableBodyError(
            "Unable to rewind streamed request body for retry"
        ) from exc


@final
class _IterableReader:
    """Adapt a sync ``Iterable[bytes]`` to the ``read(size)`` interface that
    libcurl's read callback expects, buffering and slicing chunks to ``size``."""

    __slots__ = ("_it", "_buf")

    def __init__(self, iterable: Iterable[bytes]) -> None:
        self._it: Iterator[bytes] = iter(iterable)
        self._buf: bytearray = bytearray()

    def read(self, size: int) -> bytes:
        buf = self._buf
        while not buf:
            try:
                chunk = next(self._it)
            except StopIteration:
                return b""
            if not isinstance(chunk, (bytes, bytearray, memoryview)):
                raise TypeError("request body iterator must yield bytes")
            buf += chunk
        chunk = bytes(buf[:size])
        del buf[:size]
        return chunk


@final
class _FileReader:
    """Keep the starting offset of a file-like upload so libcurl can replay it."""

    __slots__ = ("_file", "_length", "_start")

    def __init__(self, file: Any) -> None:
        self._file = file
        self._length: int | None = None
        try:
            if hasattr(file, "seekable") and not file.seekable():
                raise OSError
            self._start: int | None = file.tell()
        except (AttributeError, OSError):
            self._start = None
        if self._start is not None:
            try:
                file.seek(0, SEEK_END)
                self._length = max(0, file.tell() - self._start)
            except (AttributeError, OSError):
                pass
            finally:
                try:
                    file.seek(self._start)
                except (AttributeError, OSError):
                    self._start = None
                    self._length = None

    @property
    def length(self) -> int | None:
        return self._length

    @property
    def rewindable(self) -> bool:
        return self._start is not None and hasattr(self._file, "seek")

    def read(self, size: int) -> bytes:
        return self._file.read(size)

    def seek(self, offset: int, origin: int) -> int:
        if not self.rewindable:
            raise OSError("request body is not seekable")
        if origin == SEEK_SET:
            offset += cast(int, self._start)
        return self._file.seek(offset, origin)


@final
class _AsyncIterableReader:
    """Bridge an async byte iterable to libcurl's synchronous read callback."""

    def __init__(self, iterable: AsyncIterable[bytes], curl: m.Curl) -> None:
        self._iterable = iterable
        self._curl = curl
        self._queue: asyncio.Queue[bytes] = asyncio.Queue(maxsize=1)
        self._buffer = bytearray()
        self._done = False
        self._paused = False
        self._closed = False
        self._exception: BaseException | None = None
        self._task: asyncio.Task[None] | None = None

    def start(self) -> None:
        self._task = asyncio.create_task(self._produce())

    async def close(self) -> None:
        # Cancelling the producer runs its finally block, but the transfer may
        # already have left the multi handle and must not be resumed then.
        self._closed = True
        task = self._task
        if task is None:
            return
        if not task.done():
            task.cancel()
        with suppress(asyncio.CancelledError):
            await task

    async def _produce(self) -> None:
        iterator = self._iterable.__aiter__()
        try:
            while True:
                try:
                    chunk = await iterator.__anext__()
                except StopAsyncIteration:
                    break
                if not isinstance(chunk, (bytes, bytearray, memoryview)):
                    raise TypeError("request body iterator must yield bytes")
                if not chunk:
                    continue
                await self._queue.put(bytes(chunk))
                self._resume()
        except asyncio.CancelledError:
            raise
        except BaseException as exc:
            self._exception = exc
        finally:
            aclose = getattr(iterator, "aclose", None)
            try:
                if aclose is not None:
                    await aclose()
            except asyncio.CancelledError:
                raise
            except BaseException as exc:
                if self._exception is None:
                    self._exception = exc
            finally:
                self._done = True
                self._resume()

    def _resume(self) -> None:
        if self._paused and not self._closed:
            self._paused = False
            self._curl.pause(m.CURLPAUSE_SEND_CONT)

    def read(self, size: int) -> bytes | int:
        buffer = self._buffer
        if not buffer:
            try:
                buffer += self._queue.get_nowait()
            except asyncio.QueueEmpty:
                if self._done:
                    if self._exception is not None:
                        raise self._exception from None
                    return b""
                self._paused = True
                return m.CURL_READFUNC_PAUSE
        chunk = bytes(buffer[:size])
        del buffer[:size]
        return chunk
