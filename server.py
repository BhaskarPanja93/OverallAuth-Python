from contextlib import asynccontextmanager
from fastapi import FastAPI
from starlette.responses import JSONResponse

from middlewares.WorkerDetails import WorkerDetailsAppendMiddleware
from routers import General, ManualNew, ManualOld, Misc, SSO
from shared import SingletonValues
from stores import MySQL, Redis


@asynccontextmanager
async def lifespan(app: FastAPI):
    if await Redis.get_or_assign_worker_id() == 0:
        await MySQL.start()
    yield
    await Redis.stop()


base_app = FastAPI(lifespan=lifespan, root_path=SingletonValues.Routes.AUTH_CATEGORY_ROUTE, docs_url="/docs", redoc_url="/redoc", openapi_url="/openapi.json")
base_app.add_middleware(WorkerDetailsAppendMiddleware)


base_app.include_router(SSO.router) # SSO Routes
base_app.include_router(ManualNew.router) # SignUp Routes
base_app.include_router(ManualOld.router) # SignIn Routes
base_app.include_router(General.router) # General Routes
base_app.include_router(Misc.router) # Misc Routes


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(base_app, host="0.0.0.0", port=8000)