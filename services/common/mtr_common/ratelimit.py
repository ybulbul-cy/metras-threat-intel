"""Fixed-window rate limiting in Redis (atomic INCR+EXPIRE in one script)."""
from __future__ import annotations

import time

import redis

_SCRIPT = """
local n = redis.call('INCR', KEYS[1])
if n == 1 then redis.call('EXPIRE', KEYS[1], ARGV[1]) end
return {n, redis.call('TTL', KEYS[1])}
"""


class RateLimiter:
    def __init__(self, url: str, prefix: str):
        self.r = redis.Redis.from_url(url, socket_timeout=2, socket_connect_timeout=2)
        self.prefix = prefix
        self._script = self.r.register_script(_SCRIPT)

    def hit(self, key: str, limit: int, window_seconds: int) -> tuple[bool, int]:
        """Returns (allowed, retry_after_seconds). Raises redis errors to the caller (fail policy is theirs)."""
        bucket = int(time.time() // window_seconds)
        count, ttl = self._script(keys=[f"{self.prefix}:{key}:{bucket}"], args=[window_seconds])
        if int(count) > limit:
            return False, max(1, int(ttl))
        return True, 0

    def ping(self) -> bool:
        try:
            return bool(self.r.ping())
        except redis.RedisError:
            return False
