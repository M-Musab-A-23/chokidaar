"""A request body of any size without holding all of it in memory.

Only the beginning is kept, because only that is inspected. The rest goes
through piece by piece, and every piece is added to the SHA-256 for the log."""
import hashlib


class Body:
    def __init__(self, stream):
        """`stream` is an async iterator of byte chunks."""
        self._stream = stream.__aiter__()
        self._hash = hashlib.sha256()
        self.head = b""
        # True once every byte has been seen.
        self.complete = False

    async def _next(self):
        """The next chunk, or None at the end."""
        if self.complete:
            return None
        try:
            chunk = await self._stream.__anext__()
        except StopAsyncIteration:
            self.complete = True
            return None
        self._hash.update(chunk)
        return chunk

    async def read_head(self, limit: int) -> None:
        """Keep chunks until more than `limit` bytes are held or the body ends,
        so a body no longer than `limit` is always complete afterwards."""
        chunks, size = [], 0
        while size <= limit:
            chunk = await self._next()
            if chunk is None:
                break
            chunks.append(chunk)
            size += len(chunk)
        self.head = b"".join(chunks)

    async def chunks(self):
        """The whole body, once: the kept beginning, then the rest as it arrives."""
        if self.head:
            yield self.head
        while (chunk := await self._next()) is not None:
            if chunk:
                yield chunk

    async def drain(self) -> None:
        """Read what is left, for the hash alone."""
        while await self._next() is not None:
            pass

    def sha256(self) -> str:
        """Of the whole body, or "" if it has not all been seen."""
        return self._hash.hexdigest() if self.complete else ""
