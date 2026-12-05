"""A sliding one-minute window per client address, kept in memory."""
import time
from collections import deque

WINDOW_SECONDS = 60.0


class RateLimiter:
    """Allows `limit` requests per address in any WINDOW_SECONDS. Refused
    requests are not counted, so a client that slows down gets through again.
    Used from the event loop only, so it needs no lock."""

    def __init__(self, limit: int, clock=time.monotonic):
        self.limit = limit
        self._clock = clock
        self._seen = {}
        self._swept = clock()

    def allow(self, address: str) -> bool:
        now = self._clock()
        start = now - WINDOW_SECONDS
        if self._swept <= start:
            # Forget addresses that have gone quiet, so memory stays bounded.
            self._seen = {a: times for a, times in self._seen.items() if times[-1] > start}
            self._swept = now
        times = self._seen.setdefault(address, deque())
        while times and times[0] <= start:
            times.popleft()
        if len(times) >= self.limit:
            return False
        times.append(now)
        return True

    def __len__(self) -> int:
        return len(self._seen)
