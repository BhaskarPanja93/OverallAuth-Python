from fastapi.responses import Response, JSONResponse, HTMLResponse
from models.Response import GeneralResponses
from models.Tokens import NewTokenModel
from processors import AccessToken
from shared import SingletonValues


def combine_responses(reply:dict|None=None, notifications:list|None=None, auth:dict|None=None, secret:dict|None=None, extra:dict|None=None) -> dict:
    if auth is None: auth = {"allowed": True}
    return {"reply":reply, "auth":auth, "secret":secret, "extra":extra, "notifications":notifications}


def attach_cookie(response: Response, new_token: NewTokenModel|None) -> Response:
    if new_token is not None and new_token.refresh_token:
        refresh_cookie = {
            "key":SingletonValues.Keys.REFRESH_TOKEN_IN_COOKIE,
            "value":new_token.refresh_token,
            "domain":SingletonValues.Important.COOKIE_DOMAIN,
            "httponly":True,
            "secure":True,
            "samesite":"strict"
        }
        csrf_cookie = {
            "key":SingletonValues.Keys.CSRF_IN_COOKIE,
            "value":new_token.csrf,
            "domain":SingletonValues.Important.COOKIE_DOMAIN,
            "httponly":False,
            "secure":True,
            "samesite":"strict"
        }

        if new_token.remember_me:
            refresh_cookie["max_age"] = SingletonValues.Keys.REFRESH_TOKEN_EXPIRE_DELTA
            csrf_cookie["max_age"] = SingletonValues.Keys.REFRESH_TOKEN_EXPIRE_DELTA
        response.set_cookie(**refresh_cookie)
        response.set_cookie(**csrf_cookie)
    return response


def detach_cookie(response: Response) -> Response:
    response.delete_cookie(key=SingletonValues.Keys.REFRESH_TOKEN_IN_COOKIE)
    response.delete_cookie(key=SingletonValues.Keys.CSRF_IN_COOKIE)
    return response


async def post_auth_response(user_agent, user_id:str, user_type:str, identifier_type:str, identifier:str, remember_me:bool, account_manager_response: GeneralResponses.GeneralResponseModel | None=None):
    new_token = await AccessToken.create_fresh_tokens(user_id, user_type, user_agent, identifier_type, identifier, remember_me)
    auth_data = {
        "allowed": True,
        "change": True,
        "token": new_token.access_token
    }
    response_body = combine_responses(reply=account_manager_response or GeneralResponses.SIGNED_IN.model_dump(), auth=auth_data, notifications=["Logged in successfully"])
    return attach_cookie(JSONResponse(response_body), new_token)


async def make_sso_response(user_agent, user_id:str, user_type:str, identifier_type:str, identifier:str, remember_me:bool, origin:str):
    new_token = await AccessToken.create_fresh_tokens(user_id, user_type, user_agent, identifier_type, identifier, remember_me)
    html_content = f"""
    <html>
    <head>
        <script>
            window.addEventListener('beforeunload', () => {{
                if (!window._authSuccess) {{
                    window.opener?.postMessage({{ type: 'SSO_CLOSED' }}, '{origin}');
                }}
            }});
            function onAuthSuccess(token) {{
                window._authSuccess = true;
                window.opener?.postMessage({{
                    type: 'SSO_SUCCESS',
                    auth_token: token,
                }}, '{origin}');
                window.close();
            }}
        </script>
    </head>
    <body onload="onAuthSuccess('{new_token.access_token}')">
        <h2>That was easy!</h2>
    </body>
    </html>
    """
    response_body = HTMLResponse(content=html_content)
    return attach_cookie(response_body, new_token)


def make_sso_failure_response():
    html_content = f"""
    <html>
    <body>
        <h2>This didnt work, maybe try again!</h2>
    </body>
    </html>
    """
    return HTMLResponse(content=html_content)

