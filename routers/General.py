from fastapi import APIRouter, Depends
from fastapi.responses import JSONResponse
from fastapi.requests import Request

from models.Response import GeneralResponses
from models.Tokens import NewTokenModel
from models.UserTypes import UserTypes
from processors import AccessToken, Response
from shared import SingletonValues


router = APIRouter(prefix=SingletonValues.Routes.AUTH_GENERAL_CATEGORY_ROUTE, tags=["General"])


## AUTHORITY CHECK: Check if access is valid and return authority
@router.post(SingletonValues.Routes.AUTH_AUTHORITY_CHECK_ROUTE)
async def _auth_check(request: Request):
    auth_status, access_token_model = await AccessToken.check_access_state(request)
    response_data = {
        "user_type": access_token_model.user_type.short if access_token_model is not None else UserTypes.default.short,
        "token_status": auth_status.status,
    }
    return JSONResponse(Response.combine_responses(reply=response_data))


## REFRESH: Refresh access token and CSRF for the request
@router.post(SingletonValues.Routes.AUTH_RENEW_ROUTE)
async def _refresh_token(request: Request):
    new_token: NewTokenModel | None = await AccessToken.create_refresh_token(request)
    if new_token is not None:
        auth_data = {
            "allowed": True,
            "change": True,
            "token":new_token.access_token
        }
        return Response.attach_cookie(JSONResponse(Response.combine_responses(reply=GeneralResponses.REFRESH_SUCCEEDED.model_dump(), auth=auth_data, notifications=["Access refreshed"])), new_token)
    else:
        return JSONResponse(Response.combine_responses(reply=GeneralResponses.REFRESH_FAILED.model_dump(), auth={"allowed": False}))


## SIGN OUT: Clear refresh token and CSRF and block refresh token in database
@router.post(SingletonValues.Routes.AUTH_SIGN_OUT_ROUTE)
async def _sign_out(request: Request):
    auth_status, access_token_model = await AccessToken.check_access_state(request)
    if auth_status.status>0:
        await AccessToken.blacklist_refresh_token(access_token_model.user_id, access_token_model.refresh_token, deep=True)
    auth_data = {
        "allowed": True,
        "change": True,
        "token": ""
    }
    return JSONResponse(Response.combine_responses(reply=GeneralResponses.SIGNED_OUT.model_dump(), auth=auth_data))
