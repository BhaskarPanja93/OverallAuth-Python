from fastapi import APIRouter
from starlette.responses import JSONResponse

from models.Response import GeneralResponses
from processors import Response
from shared import SingletonValues


router = APIRouter(prefix=SingletonValues.Routes.AUTH_MISC_CATEGORY_ROUTE, tags=["Misc Routes"])


@router.get(SingletonValues.Routes.SERVER_ACTIVE_ROUTE)
async def _ping():
    return JSONResponse(Response.combine_responses(reply=GeneralResponses.PONG.model_dump()))


@router.post(SingletonValues.Routes.SERVER_ACTIVE_ROUTE)
async def _ping():
    return JSONResponse(Response.combine_responses(reply=GeneralResponses.PONG.model_dump()))
