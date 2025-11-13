from asyncio import Lock
from contextlib import asynccontextmanager
from typing import Any, AsyncGenerator
from redis.asyncio import Redis

from shared import Secrets, SingletonValues


_redis:Redis|None = None
_worker_id = None
_redis_lock = Lock()
_worker_lock = Lock()


async def start():
    global _redis
    async with _redis_lock:
        if _redis is None:
            _redis = Redis(
                unix_socket_path="/var/run/redis/redis-server.sock",
                db=0,
                username="root",
                password=Secrets.REDIS_PASSWORD,
                decode_responses=True,
                encoding="utf-8"
            )
            await _redis.ping()
            print("Redis connected.")


@asynccontextmanager
async def get_connection() -> AsyncGenerator[Redis, Any]:
    if _redis is None:
        await start()
    yield _redis


async def stop():
    if _redis is not None:
        await _redis.close()
    print("Redis disconnected.")


async def get_or_assign_worker_id() -> int:
    global _worker_id
    if _worker_id is None:
        async with get_connection() as redis:
            async with _worker_lock:
                for i in range(100):
                    if await redis.set(f"{SingletonValues.Keys.REDIS_WORKER_ID_DIV}:{i}", f"{i}", nx=True, ex=2):
                        _worker_id = i
                        print("Worker ID assigned: ", _worker_id)
                        break
    return _worker_id
