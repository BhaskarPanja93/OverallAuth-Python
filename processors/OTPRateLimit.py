from shared import SingletonValues
from stores import Redis


async def can_send_otp_in(identifier: str) -> float:
    async with Redis.get_connection() as redis:
        count = await redis.get(f"{SingletonValues.Keys.REDIS_OTP_RATE_LIMIT_DIV}:{identifier}")
        if count is None:
            return 0
        else:
            count = int(count)
        return await redis.ttl(f"{SingletonValues.Keys.REDIS_OTP_RATE_LIMIT_DIV}:{identifier}") - (30*count)


async def increment_can_send_otp_in(identifier: str) -> float:
    async with Redis.get_connection() as redis:
        count = await redis.get(f"{SingletonValues.Keys.REDIS_OTP_RATE_LIMIT_DIV}:{identifier}")
        if count is None:
            count = 1
        else:
            count = int(count) + 1
        await redis.set(f"{SingletonValues.Keys.REDIS_OTP_RATE_LIMIT_DIV}:{identifier}", count, ex=60*count)
    return 30*count
