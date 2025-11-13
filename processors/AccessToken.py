from datetime import datetime
from json import loads, dumps
from time import time

from fastapi import Request
from jose.jwe import encrypt, decrypt
from randomisedString import RandomisedString
from sqlalchemy import insert
from sqlalchemy import update, select

from models.AuthenticationStates import AuthenticationStates
from models.MysqlTables import AuthenticationsTable
from models.Tokens import AccessTokenModel, RefreshTokenModel, NewTokenModel
from models.UserTypes import UserTypes
from shared import Secrets
from shared import SingletonValues
from stores import Redis, MySQL

from jose.jwt import encode, decode


def secure_encrypt(payload: dict) -> str:
    return encrypt(plaintext=dumps(payload), key=Secrets.JWE_KEY).decode()


def secure_decrypt(token: str) -> dict | None:
    try:
        return loads(decrypt(jwe_str=token.encode(), key=Secrets.JWE_KEY))
    except Exception as e:
        print(f"Failed to secure decode {e}")
        return None


async def check_refresh_token_blacklist(user_id:str, refresh_id:str, shallow:bool) -> bool:
    if shallow:
        async with Redis.get_connection() as redis:
            return await redis.exists(f"{SingletonValues.Keys.REDIS_REFRESH_TOKEN_BLACKLIST_DIV}:{user_id}:{refresh_id}") == 1
    else:
        async with MySQL.get_connection() as mysql_db:
            result = await mysql_db.execute(
                select(AuthenticationsTable.blocked).where(
                    AuthenticationsTable.uid == user_id,
                    AuthenticationsTable.refresh == refresh_id
                )
            )
            blocked = result.scalar()
            return blocked if blocked is not None else True


async def blacklist_refresh_token(user_id: str, refresh_id: str, deep:bool):
    async with Redis.get_connection() as redis:
        redis.set(f"{SingletonValues.Keys.REDIS_REFRESH_TOKEN_BLACKLIST_DIV}:{user_id}:{refresh_id}", 1, ex=SingletonValues.Keys.ACCESS_TOKEN_EXPIRE_DELTA + 1)
    if deep:
        async with MySQL.get_connection() as mysql_db:
            await mysql_db.execute(update(AuthenticationsTable).where(AuthenticationsTable.uid == user_id, AuthenticationsTable.refresh == refresh_id).values(blocked=True))


def __read_valid_access_token(request:Request) -> AccessTokenModel | None:
    token = request.headers.get(SingletonValues.Keys.ACCESS_TOKEN_IN_HEADER, "").strip()
    decoded_payload = secure_decrypt(token) if token else None
    if decoded_payload is not None:
        access_token_model = AccessTokenModel(
            user_id=decoded_payload.get(SingletonValues.Keys.USER_ID_IN_TOKEN, ""),
            refresh_id=decoded_payload.get(SingletonValues.Keys.REFRESH_ID_IN_TOKEN, ""),
            refresh_index=decoded_payload.get(SingletonValues.Keys.REFRESH_INDEX_IN_TOKEN, 0),
            user_type=UserTypes.get(decoded_payload.get(SingletonValues.Keys.USER_TYPE_IN_TOKEN)),
            access_created_ms=decoded_payload.get(SingletonValues.Keys.ACCESS_CREATION_MS_IN_TOKEN, 0),
            first_refresh_created_ms=decoded_payload.get(SingletonValues.Keys.SIGN_IN_MS_IN_TOKEN, 0),
            remember_me=decoded_payload.get(SingletonValues.Keys.REMEMBER_ME_IN_TOKEN, False),
        )
        return access_token_model
    return None


def __read_valid_refresh_token(request:Request) -> RefreshTokenModel | None:
    token = request.cookies.get(SingletonValues.Keys.REFRESH_TOKEN_IN_COOKIE, "")
    csrf_cookie = request.cookies.get(SingletonValues.Keys.CSRF_IN_COOKIE, "")
    csrf_header = request.headers.get(SingletonValues.Keys.CSRF_IN_HEADER, "")
    if csrf_cookie == csrf_header and csrf_cookie != "":
        decoded_payload = secure_decrypt(token) if token else None
        if decoded_payload is not None:
            refresh_token_model = RefreshTokenModel(
                user_id=decoded_payload.get(SingletonValues.Keys.USER_ID_IN_TOKEN, ""),
                refresh_id=decoded_payload.get(SingletonValues.Keys.REFRESH_ID_IN_TOKEN, ""),
                refresh_index=decoded_payload.get(SingletonValues.Keys.REFRESH_INDEX_IN_TOKEN, 0),
                refresh_creation_ms=decoded_payload.get(SingletonValues.Keys.REFRESH_CREATION_MS_IN_TOKEN, 0),
                user_type=UserTypes.get(decoded_payload.get(SingletonValues.Keys.USER_TYPE_IN_TOKEN)),
                first_refresh_created_ms=decoded_payload.get(SingletonValues.Keys.SIGN_IN_MS_IN_TOKEN, 0),
                csrf=decoded_payload.get(SingletonValues.Keys.CSRF_IN_TOKEN, ""),
                remember_me=decoded_payload.get(SingletonValues.Keys.REMEMBER_ME_IN_TOKEN, False),
                identifier_type=decoded_payload.get(SingletonValues.Keys.IDENTIFIER_TYPE_IN_TOKEN, ""),
                identifier_used=decoded_payload.get(SingletonValues.Keys.IDENTIFIER_IN_TOKEN, ""))
            if refresh_token_model.csrf == csrf_header: return refresh_token_model
    return None


async def check_access_state(request:Request) -> tuple[AuthenticationStates.AuthenticationStateModel, AccessTokenModel | None]:
    now = time()
    access_token_model = __read_valid_access_token(request)
    if access_token_model is not None and access_token_model.user_id and access_token_model.refresh_index and access_token_model.refresh_id:
        if not await check_refresh_token_blacklist(access_token_model.user_id, access_token_model.refresh_id, shallow=True):
            if access_token_model.access_created_ms + SingletonValues.Keys.ACCESS_TOKEN_EXPIRE_DELTA > now:
                if access_token_model.first_refresh_created_ms + SingletonValues.Keys.ACCESS_TOKEN_FRESHNESS_EXPIRE_DELTA > now:
                    return AuthenticationStates.FRESH, access_token_model
                else: return AuthenticationStates.ACTIVE, access_token_model
            else: return AuthenticationStates.STALE, access_token_model
        else: return AuthenticationStates.SESSION_BLOCKED, access_token_model
    return AuthenticationStates.DEFAULT, None


async def create_refresh_token(request:Request) -> NewTokenModel|None:
    now = time()
    refresh_token_model = __read_valid_refresh_token(request)
    if refresh_token_model is not None and refresh_token_model.refresh_id and refresh_token_model.user_id and refresh_token_model.refresh_creation_ms + SingletonValues.Keys.REFRESH_TOKEN_EXPIRE_DELTA  > now:
        if not await check_refresh_token_blacklist(refresh_token_model.user_id, refresh_token_model.refresh_id, shallow=False):
            async with MySQL.get_connection() as mysql_db:
                row = (await mysql_db.execute(select(AuthenticationsTable.index).where(AuthenticationsTable.uid == refresh_token_model.user_id, AuthenticationsTable.refresh == refresh_token_model.refresh_id).limit(1))).first()
                recent_refresh_index = row[0] if row is not None else 0
                if recent_refresh_index > 0 and recent_refresh_index == refresh_token_model.refresh_index:
                    new_index = recent_refresh_index + 1
                    if new_index > 65535: new_index = 1
                    await mysql_db.execute(update(AuthenticationsTable).where(AuthenticationsTable.uid == refresh_token_model.user_id, AuthenticationsTable.refresh == refresh_token_model.refresh_id).values(recent_refresh_index=new_index, recent_refresh=datetime.now()))
                    await mysql_db.commit()
                    return __create_token_model(refresh_token_model.user_id, refresh_token_model.refresh_id, new_index, refresh_token_model.user_type.short, refresh_token_model.first_refresh_created_ms, refresh_token_model.identifier_type, refresh_token_model.identifier_used, refresh_token_model.remember_me)
    return None


async def create_fresh_tokens(user_id: str, user_type:str, user_agent, identifier_type:str, identifier:str, remember_me:bool) -> NewTokenModel:
    async with MySQL.get_connection() as mysql_db:
        refresh_id = RandomisedString().AlphaNumeric(5, 5)
        await mysql_db.execute(insert(AuthenticationsTable).values(
            user_id=user_id,
            refresh_id=refresh_id,
            user_agent=user_agent,
        ))
        await mysql_db.commit()
        return __create_token_model(user_id, refresh_id, 1, user_type, time(), identifier_type, identifier, remember_me)


def __create_token_model(user_id, refresh_id, refresh_index, user_type, sign_in_ms, identifier_type, identifier, remember_me) -> NewTokenModel:
    now = time()
    new_csrf = ".".join([RandomisedString().AlphaNumeric(50, 150) for _ in range(3)])
    return NewTokenModel(
        access_token=secure_encrypt({
            SingletonValues.Keys.USER_ID_IN_TOKEN: user_id,
            SingletonValues.Keys.REFRESH_ID_IN_TOKEN: refresh_id,
            SingletonValues.Keys.REFRESH_INDEX_IN_TOKEN: refresh_index,
            SingletonValues.Keys.USER_TYPE_IN_TOKEN: user_type,
            SingletonValues.Keys.ACCESS_CREATION_MS_IN_TOKEN: now,
            SingletonValues.Keys.SIGN_IN_MS_IN_TOKEN: sign_in_ms,
            SingletonValues.Keys.REMEMBER_ME_IN_TOKEN: remember_me,
        }),
        refresh_token=secure_encrypt({
            SingletonValues.Keys.USER_ID_IN_TOKEN: user_id,
            SingletonValues.Keys.REFRESH_ID_IN_TOKEN: refresh_id,
            SingletonValues.Keys.REFRESH_INDEX_IN_TOKEN: refresh_index,
            SingletonValues.Keys.REFRESH_CREATION_MS_IN_TOKEN: now,
            SingletonValues.Keys.USER_TYPE_IN_TOKEN: user_type,
            SingletonValues.Keys.SIGN_IN_MS_IN_TOKEN: sign_in_ms,
            SingletonValues.Keys.CSRF_IN_TOKEN: new_csrf,
            SingletonValues.Keys.REMEMBER_ME_IN_TOKEN: remember_me,
            SingletonValues.Keys.IDENTIFIER_TYPE_IN_TOKEN: identifier_type,
            SingletonValues.Keys.IDENTIFIER_IN_TOKEN: identifier
        }),
        csrf=new_csrf,
        refresh_index=refresh_index,
        refresh_id=refresh_id,
        remember_me=remember_me)

