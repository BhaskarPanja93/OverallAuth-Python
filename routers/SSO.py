from typing import Optional, Annotated

from fastapi import APIRouter, Header
from fastapi.requests import Request
from itsdangerous import URLSafeSerializer

from models.Tokens import SSOStateModel
from processors import SSO, Response, Account
from shared import SingletonValues
from shared.Secrets import SERIALIZER_SECRET_KEY


router = APIRouter(prefix=SingletonValues.Routes.AUTH_SSO_CATEGORY_ROUTE, tags=["SSO"])
_serializer = URLSafeSerializer(SERIALIZER_SECRET_KEY)


## SSO START
@router.get(SingletonValues.Routes.AUTH_SSO_START_ROUTE)
async def _oauth(provider: str,
                 remember_me: Optional[str] = "no",
                 origin: str = ""):
    async with SSO.get(provider) as provider_sso:
        return await provider_sso.get_login_redirect(state=_serializer.dumps(SSOStateModel(provider=provider_sso.provider, origin=origin, remember_me=remember_me=="yes").model_dump()))


## SSO CALLBACK
@router.get(SingletonValues.Routes.AUTH_SSO_END_ROUTE)
async def _oauth_callback(request: Request,
                          state: str,
                          user_agent: Annotated[str, Header()] = ""):
    try:
        state = SSOStateModel(**_serializer.loads(state))
        async with SSO.get(state.provider) as provider_sso:
            sso_user = await provider_sso.verify_and_process(request)
            first_name = sso_user.first_name
            last_name = sso_user.last_name
            email = sso_user.email
            response_data, user_id, user_type = await Account.sign_in(email=email, skip_password=True) if sso_user is not None else (None, None)
            if user_id is None:
                response_data, user_id, user_type = await Account.sign_up(first_name, last_name, email, None, None)
            if response_data is not None and response_data.allowed:
                return await Response.make_sso_response(user_agent, user_type, user_id, state.provider, email, state.remember_me, state.origin)
            else:
                return Response.make_sso_failure_response()
    except Exception as e:
        print(f"Failed to accept SSO callback {repr(e)}")
        return Response.make_sso_failure_response()
