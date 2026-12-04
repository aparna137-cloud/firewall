"""Module D: IP Restrictions and Sliding-Window Rate Limiting (Redis + In-Memory Fallback)."""

from collections import deque
import threading
import time
from typing import Any

from app.config import get_settings

try:
    import redis
except ImportError:  # pragma: no cover
    redis = None


class RateLimiterService:
    """Sliding-window rate limiter and temporary IP restriction manager."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._windows: dict[str, deque[float]] = {}
        self._temp_blocks: dict[str, float] = {}
        self._redis_client: Any = None
        self._redis_checked = False

    def _get_redis(self) -> Any:
        if self._redis_checked:
            return self._redis_client
        self._redis_checked = True
        url = get_settings().redis_url
        if url and redis is not None:
            try:
                client = redis.Redis.from_url(url, decode_responses=True, socket_connect_timeout=1)
                client.ping()
                self._redis_client = client
            except Exception:
                self._redis_client = None
        return self._redis_client

    def reset(self) -> None:
        """Clear local rate-limit windows and temporary blocks (useful in tests)."""
        with self._lock:
            self._windows.clear()
            self._temp_blocks.clear()

    def check_ip_and_rate(
        self,
        *,
        org_id: int,
        source_ip: str,
        limit: int,
        window_seconds: int,
        block_duration_seconds: int,
        allowlist: list[str],
        blocklist: list[str],
    ) -> dict[str, Any]:
        """Evaluate IP allow/block lists and sliding-window request rate."""
        if source_ip in allowlist:
            return {
                "allowed": True,
                "reason": "allowlisted",
                "current_count": 0,
                "rate_ratio": 0.0,
                "blocked_permanently": False,
                "rate_limited": False,
            }

        if source_ip in blocklist:
            return {
                "allowed": False,
                "reason": "ip_blocklist",
                "current_count": limit,
                "rate_ratio": 1.5,
                "blocked_permanently": True,
                "rate_limited": False,
            }

        now = time.time()
        key = f"rl:{org_id}:{source_ip}"
        block_key = f"rlblock:{org_id}:{source_ip}"

        r = self._get_redis()
        if r is not None:
            try:
                if r.exists(block_key):
                    return {
                        "allowed": False,
                        "reason": "temporarily_restricted",
                        "current_count": limit + 1,
                        "rate_ratio": 1.5,
                        "blocked_permanently": False,
                        "rate_limited": True,
                    }
                pipe = r.pipeline()
                pipe.zremrangebyscore(key, 0, now - window_seconds)
                pipe.zadd(key, {f"{now}": now})
                pipe.zcard(key)
                pipe.expire(key, window_seconds + 5)
                _, _, count, _ = pipe.execute()
                rate_ratio = round(count / max(limit, 1), 3)
                if count > limit:
                    r.setex(block_key, block_duration_seconds, "1")
                    return {
                        "allowed": False,
                        "reason": "rate_limit_exceeded",
                        "current_count": int(count),
                        "rate_ratio": rate_ratio,
                        "blocked_permanently": False,
                        "rate_limited": True,
                    }
                return {
                    "allowed": True,
                    "reason": "within_limit",
                    "current_count": int(count),
                    "rate_ratio": rate_ratio,
                    "blocked_permanently": False,
                    "rate_limited": False,
                }
            except Exception:
                pass

        with self._lock:
            blocked_until = self._temp_blocks.get(block_key, 0.0)
            if blocked_until > now:
                return {
                    "allowed": False,
                    "reason": "temporarily_restricted",
                    "current_count": limit + 1,
                    "rate_ratio": 1.5,
                    "blocked_permanently": False,
                    "rate_limited": True,
                }
            if block_key in self._temp_blocks:
                del self._temp_blocks[block_key]

            dq = self._windows.setdefault(key, deque())
            cutoff = now - window_seconds
            while dq and dq[0] < cutoff:
                dq.popleft()
            dq.append(now)
            count = len(dq)
            rate_ratio = round(count / max(limit, 1), 3)
            if count > limit:
                self._temp_blocks[block_key] = now + block_duration_seconds
                return {
                    "allowed": False,
                    "reason": "rate_limit_exceeded",
                    "current_count": count,
                    "rate_ratio": rate_ratio,
                    "blocked_permanently": False,
                    "rate_limited": True,
                }
            return {
                "allowed": True,
                "reason": "within_limit",
                "current_count": count,
                "rate_ratio": rate_ratio,
                "blocked_permanently": False,
                "rate_limited": False,
            }


_LIMITER = RateLimiterService()


def get_rate_limiter() -> RateLimiterService:
    """Return the singleton RateLimiterService instance."""
    return _LIMITER
