"""Small fail-open Redis cache for external intelligence lookups."""
import json
import os
import threading

_client = None
_lock = threading.Lock()


def _redis():
    global _client
    if _client is not None:
        return _client
    with _lock:
        if _client is not None:
            return _client
        try:
            import redis
            client = redis.Redis.from_url(os.environ.get("EASM_REDIS_URL", "redis://127.0.0.1:6379/0"),
                                         socket_connect_timeout=0.2, socket_timeout=0.4,
                                         decode_responses=True)
            client.ping()
            _client = client
        except Exception:
            _client = False
    return _client if _client is not False else None


def cached_call(namespace, key, ttl, loader):
    """Return a cached JSON-compatible result or load it; Redis outages never block the request."""
    client = _redis()
    cache_key = f"easm:{namespace}:{key}"
    if client:
        try:
            value = client.get(cache_key)
            if value is not None:
                return json.loads(value)
        except Exception:
            pass
    result = loader()
    if client:
        try:
            client.setex(cache_key, int(ttl), json.dumps(result, separators=(",", ":"), default=str))
        except Exception:
            pass
    return result
