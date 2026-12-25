import logging
import math
import secrets
import time
from collections import defaultdict, deque
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from fastapi_fullauth.config import FullAuthConfig

from fastapi_fullauth.core.blacklist import SWEEP_INTERVAL_SECONDS

logger = logging.getLogger("fastapi_fullauth.ratelimit")


class RateLimiter:
    """In-memory sliding window rate limiter."""

    def __init__(self, max_requests: int = 60, window_seconds: int = 60) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._next_sweep = 0.0

    def _cleanup(self, key: str, now: float) -> deque[float]:
        cutoff = now - self.window_seconds
        timestamps = self._hits[key]
        while timestamps and timestamps[0] <= cutoff:
            timestamps.popleft()
        if not timestamps:
            del self._hits[key]
        return timestamps

    def _sweep_idle(self, now: float) -> None:
        # _cleanup only prunes the key being checked; clients that never return
        # (rotating IPs, scanners) would otherwise keep their entries forever.
        if now < self._next_sweep:
            return
        self._next_sweep = now + SWEEP_INTERVAL_SECONDS
        cutoff = now - self.window_seconds
        for key in [k for k, stamps in self._hits.items() if not stamps or stamps[-1] <= cutoff]:
            del self._hits[key]

    async def is_allowed(self, key: str) -> bool:
        now = time.monotonic()
        self._sweep_idle(now)
        self._cleanup(key, now)
        timestamps = self._hits[key]

        if len(timestamps) >= self.max_requests:
            return False

        timestamps.append(now)
        return True

    async def remaining(self, key: str) -> int:
        # Use _cleanup's return, not self._hits[key]: indexing the defaultdict
        # would re-insert an empty deque for every idle key and leak memory.
        timestamps = self._cleanup(key, time.monotonic())
        return max(0, self.max_requests - len(timestamps))

    async def reset_time(self, key: str) -> float:
        now = time.monotonic()
        timestamps = self._cleanup(key, now)
        if not timestamps:
            return 0.0
        return max(0.0, self.window_seconds - (now - timestamps[0]))

    def reset(self, key: str) -> None:
        self._hits.pop(key, None)

    async def aclose(self) -> None:
        """Release any held resources. No-op for the in-memory limiter."""


class RedisRateLimiter:
    """Redis-backed sliding window rate limiter using sorted sets."""

    def __init__(
        self,
        redis_url: str,
        max_requests: int = 60,
        window_seconds: int = 60,
    ) -> None:
        from fastapi_fullauth.core._redis import RedisClientKey, acquire_redis

        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._redis_key: RedisClientKey | None
        self._redis, self._redis_key = acquire_redis(redis_url, feature="the Redis rate limiter")
        self._prefix = "fullauth:ratelimit:"

    async def is_allowed(self, key: str) -> bool:
        redis_key = f"{self._prefix}{key}"
        now = time.time()
        cutoff = now - self.window_seconds

        try:
            # Cleanup, add, and count in ONE atomic MULTI/EXEC. Counting in a
            # separate round-trip from the add (check-then-act) is a TOCTOU race:
            # a concurrent burst all reads count<max before any adds, so they all
            # pass and blow the limit. Here we add first, then read the post-add
            # cardinality atomically, and back our own member out if we exceeded.
            #
            # The member must be unique per hit; the bare timestamp collides for
            # requests in the same clock tick (zadd would overwrite, undercounting),
            # so we append a random suffix.
            member = f"{now}:{secrets.token_hex(8)}"
            pipe = self._redis.pipeline(transaction=True)
            pipe.zremrangebyscore(redis_key, "-inf", cutoff)
            pipe.zadd(redis_key, {member: now})
            pipe.zcard(redis_key)
            pipe.expire(redis_key, self.window_seconds)
            results = await pipe.execute()

            count = results[2]
            if count > self.max_requests:
                # We pushed the window over the limit; remove our own member so we
                # don't permanently inflate the count, and reject.
                await self._redis.zrem(redis_key, member)
                return False
            return True
        except Exception:
            # Fail open: a Redis outage must not lock every client out of login.
            # We trade rate-limit enforcement for availability and log loudly so
            # the outage is visible. (The token blacklist, by contrast, fails
            # closed - see RedisTokenBlacklist.is_blacklisted.)
            logger.error("Rate limiter Redis error; allowing request (fail-open)", exc_info=True)
            return True

    async def remaining(self, key: str) -> int:
        redis_key = f"{self._prefix}{key}"
        now = time.time()
        cutoff = now - self.window_seconds

        try:
            pipe = self._redis.pipeline()
            pipe.zremrangebyscore(redis_key, "-inf", cutoff)
            pipe.zcard(redis_key)
            results = await pipe.execute()
        except Exception:
            # Fail open, like is_allowed(): these feed response headers, and an
            # outage must not turn every request through the middleware into a 500.
            logger.error("Rate limiter Redis error; reporting full quota", exc_info=True)
            return self.max_requests

        count: int = results[1]
        return max(0, self.max_requests - count)

    async def reset_time(self, key: str) -> float:
        redis_key = f"{self._prefix}{key}"
        now = time.time()

        try:
            oldest = await self._redis.zrange(redis_key, 0, 0, withscores=True)
        except Exception:
            logger.error("Rate limiter Redis error; reporting no reset delay", exc_info=True)
            return 0.0
        if not oldest:
            return 0.0
        oldest_score = float(oldest[0][1])
        return max(0.0, self.window_seconds - (now - oldest_score))

    async def reset(self, key: str) -> None:
        await self._redis.delete(f"{self._prefix}{key}")

    async def aclose(self) -> None:
        from fastapi_fullauth.core._redis import release_redis

        # Released with the key acquire returned, never a re-derived one:
        # the closing loop may not be the acquiring one.
        if self._redis_key is not None:
            await release_redis(self._redis_key)
            self._redis_key = None


_rate_limiter_registry: dict[str, type[RateLimiter] | type[RedisRateLimiter]] = {
    "memory": RateLimiter,
    "redis": RedisRateLimiter,
}


def register_rate_limiter_backend(name: str, cls: type) -> None:
    """Register a custom rate limiter backend.

    The class must accept ``max_requests`` and ``window_seconds`` kwargs.
    Redis-based backends also receive ``redis_url``.

    Usage::

        class DatabaseRateLimiter:
            def __init__(self, max_requests, window_seconds, **kwargs): ...
            async def is_allowed(self, key: str) -> bool: ...

        register_rate_limiter_backend("database", DatabaseRateLimiter)
        # Then set RATE_LIMIT_BACKEND="database" in config
    """
    _rate_limiter_registry[name] = cls


def create_rate_limiter(
    config: "FullAuthConfig", max_requests: int, window_seconds: int
) -> RateLimiter | RedisRateLimiter:
    """Create a rate limiter backend based on config.

    Args:
        config: FullAuthConfig instance.
        max_requests: Maximum requests per window.
        window_seconds: Window size in seconds.
    """
    backend_cls = _rate_limiter_registry.get(config.RATE_LIMIT_BACKEND)
    if backend_cls is None:
        raise ValueError(
            f"Unknown rate limiter backend: {config.RATE_LIMIT_BACKEND}. "
            f"Available: {', '.join(sorted(_rate_limiter_registry))}. "
            f"Register custom backends with register_rate_limiter_backend()."
        )

    kwargs: dict[str, Any] = {"max_requests": max_requests, "window_seconds": window_seconds}
    if config.RATE_LIMIT_BACKEND == "redis":
        if not config.REDIS_URL:
            raise ValueError("REDIS_URL must be set when RATE_LIMIT_BACKEND='redis'")
        kwargs["redis_url"] = config.REDIS_URL

    return backend_cls(**kwargs)


# Route name -> the AuthRateLimits field holding its cap. Every field needs an
# entry: a cap nothing enforces looks configured and does nothing.
AUTH_RATE_LIMIT_ROUTES: dict[str, str] = {
    "login": "login",
    "register": "register",
    "password-reset": "password_reset",
    "passkey-authenticate": "passkey_auth",
    "refresh": "refresh",
    "reauth": "reauth",
    "mfa": "mfa",
}


class AuthRateLimiter:
    """Per-route auth rate limiter, one limiter per ``AUTH_RATE_LIMIT_ROUTES`` entry."""

    def __init__(self, config: "FullAuthConfig") -> None:
        self._limiters: dict[str, RateLimiter | RedisRateLimiter] = {}
        if not config.AUTH_RATE_LIMIT_ENABLED:
            return

        window = config.AUTH_RATE_LIMIT_WINDOW_SECONDS
        for route_name, field in AUTH_RATE_LIMIT_ROUTES.items():
            cap = getattr(config.AUTH_RATE_LIMITS, field)
            self._limiters[route_name] = create_rate_limiter(config, cap, window)

    async def aclose(self) -> None:
        for limiter in self._limiters.values():
            # Custom backends registered via register_rate_limiter_backend()
            # aren't required to subclass the built-ins, so aclose is optional.
            close = getattr(limiter, "aclose", None)
            if close is not None:
                await close()

    async def check(self, route_name: str, client_ip: str) -> None:
        if route_name not in AUTH_RATE_LIMIT_ROUTES:
            # Passing an unknown name silently would leave the route unmetered.
            raise ValueError(
                f"Unknown auth rate limit route: {route_name}. "
                f"Valid names: {', '.join(sorted(AUTH_RATE_LIMIT_ROUTES))}."
            )
        limiter = self._limiters.get(route_name)
        if limiter is None:
            return

        # The route belongs in the key, not just in the limiter lookup. Every
        # Redis-backed limiter shares one keyspace, so keying on the IP alone
        # put all six routes in a single bucket and the smallest cap, register
        # at 3, became the effective limit for all of them: three refreshes
        # locked out registration for a minute. The in-memory backend keeps its
        # counts per instance, which is why only Redis showed it. Namespacing
        # here rather than inside a backend keeps custom backends working
        # unchanged, and keeps these buckets clear of any limiter the
        # application passes to RateLimitMiddleware.
        key = f"{route_name}:{client_ip}"

        if not await limiter.is_allowed(key):
            from fastapi import HTTPException

            reset_in = await limiter.reset_time(key)
            logger.warning("Auth rate limit exceeded: route=%s, ip=%s", route_name, client_ip)
            raise HTTPException(
                status_code=429,
                detail="Too many requests. Try again later.",
                headers={
                    "X-RateLimit-Limit": str(limiter.max_requests),
                    "X-RateLimit-Remaining": "0",
                    "X-RateLimit-Reset": str(math.ceil(reset_in)),
                    "Retry-After": str(math.ceil(reset_in)),
                },
            )
