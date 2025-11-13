from functools import lru_cache

import fastapi_sso
from fastapi_sso.sso.google import GoogleSSO
from fastapi_sso.sso.microsoft import MicrosoftSSO
from fastapi_sso.sso.discord import DiscordSSO

from shared import Secrets
from shared import SingletonValues

GoogleSSO = GoogleSSO(
    client_id=Secrets.GOOGLE_CLIENT_ID,
    client_secret=Secrets.GOOGLE_CLIENT_SECRET,
    redirect_uri=SingletonValues.Important.SERVER_URL+SingletonValues.Routes.AUTH_CATEGORY_ROUTE+SingletonValues.Routes.AUTH_SSO_CATEGORY_ROUTE+SingletonValues.Routes.AUTH_SSO_END_ROUTE,
)
MicrosoftSSO = MicrosoftSSO(
    client_id=Secrets.MICROSOFT_CLIENT_ID,
    client_secret=Secrets.MICROSOFT_CLIENT_SECRET,
    tenant=Secrets.MICROSOFT_TENANT_ID,
    redirect_uri=SingletonValues.Important.SERVER_URL+SingletonValues.Routes.AUTH_CATEGORY_ROUTE+SingletonValues.Routes.AUTH_SSO_CATEGORY_ROUTE+SingletonValues.Routes.AUTH_SSO_END_ROUTE,
)
DiscordSSO = DiscordSSO(
    client_id=Secrets.DISCORD_CLIENT_ID,
    client_secret=Secrets.DISCORD_CLIENT_SECRET,
    redirect_uri=SingletonValues.Important.SERVER_URL+SingletonValues.Routes.AUTH_CATEGORY_ROUTE+SingletonValues.Routes.AUTH_SSO_CATEGORY_ROUTE+SingletonValues.Routes.AUTH_SSO_END_ROUTE,
)

@lru_cache(maxsize=1)
def build_map():
    return {
        value.provider: value
        for name, value in globals().items()
        if name in fastapi_sso.__all__
    }

def get(item):
    return build_map().get(item, GoogleSSO)
