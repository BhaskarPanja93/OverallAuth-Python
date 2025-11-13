from fastapi import Request
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import Response
from stores import Redis

from shared import SingletonValues


class WorkerDetailsAppendMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response: Response = await call_next(request)
        response.headers[SingletonValues.Keys.WORKER_FOR_IN_HEADER] = SingletonValues.Important.SERVER_FOR
        response.headers[SingletonValues.Keys.WORKER_ROLE_IN_HEADER] = SingletonValues.Important.SERVER_ROLE
        response.headers[SingletonValues.Keys.WORKER_ID_IN_HEADER] = str(await Redis.get_or_assign_worker_id())
        return response
