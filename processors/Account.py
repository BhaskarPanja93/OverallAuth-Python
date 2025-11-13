from json import dumps

from passlib.context import CryptContext
from randomisedString import RandomisedString
from sqlalchemy import select, update, exists, insert

from shared import SingletonValues
from models.Response import GeneralResponses
from models.MysqlTables import UsersTable, AuthenticationsTable
from models.UserTypes import UserTypes
from processors import AccessToken
from stores import MySQL, Redis


pwd_context = CryptContext(
    schemes=SingletonValues.Keys.PASSWORD_HASH_ALGORITHMS,  # Allow multiple hashing schemes
    default=SingletonValues.Keys.PASSWORD_HASH_ALGORITHMS[-1],  # Always upgrade to the last algorithm
    deprecated=SingletonValues.Keys.PASSWORD_HASH_ALGORITHMS[:-1],  # Mark older algorithms as outdated
    pbkdf2_sha256__rounds=310000,  # Secure PBKDF2 settings
    bcrypt__rounds=12,  # Secure bcrypt settings
    argon2__memory_cost=65536,  # 64MB RAM
    argon2__time_cost=2,  # 2 iterations
    argon2__parallelism=1)


async def check_user_id_blacklist(user_id:str) -> bool:
    async with MySQL.get_connection() as mysql_db:
        result = await mysql_db.execute(select(UsersTable.blocked).where(UsersTable.uid == user_id).limit(1))
        blocked = result.scalar()
        return blocked if blocked is not None else True


async def blacklist_user_id(user_id: str):
    async with MySQL.get_connection() as mysql_db:
        await mysql_db.execute(update(UsersTable).where(UsersTable.uid == user_id).values(blocked=True))
        for refresh_id in (await mysql_db.execute(select(AuthenticationsTable.refresh).where(AuthenticationsTable.uid == user_id))).scalars().all():
            await AccessToken.blacklist_refresh_token(user_id, refresh_id, deep=False) ## Deep = False because current function will mass block deep (redundant)
        await mysql_db.execute(update(AuthenticationsTable).where(AuthenticationsTable.uid == user_id).values(blocked=True))
        await mysql_db.commit()


async def get_user_type(user_id:str) -> str:
    async with MySQL.get_connection() as mysql_db:
        row = (await mysql_db.execute(select(UsersTable.type).where(UsersTable.uid == user_id))).first()
    return row[0] if row is not None else None


def is_password_strong(password: str) -> bool:
    if len(password) < 8:
        return False
    flags = [False] * 4  # upper, lower, digit, special
    for c in password:
        if not flags[0] and c.isupper(): flags[0] = True
        elif not flags[1] and c.islower(): flags[1] = True
        elif not flags[2] and c.isdigit(): flags[2] = True
        elif not flags[3] and c in '!@#$%^&*(),.?":{}|<>': flags[3] = True
        if all(flags): return True
    return False


async def user_id_exists(user_id: str) -> bool:
    async with MySQL.get_connection() as mysql_db:
        return (await mysql_db.execute(select(exists).where(UsersTable.uid == user_id))).scalar()


async def get_email_user(email:str) -> UsersTable | None:
    async with MySQL.get_connection() as mysql_db:
        row = (await mysql_db.execute(select(UsersTable).where(UsersTable.email == email))).first()
        return row[0] if row is not None else None


async def get_phone_user(phone_country:str, phone_number:str) -> UsersTable | None:
    async with MySQL.get_connection() as mysql_db:
        row = (await mysql_db.execute(select(UsersTable).where(UsersTable.country == phone_country, UsersTable.phone == phone_number))).first()
        return row[0] if row is not None else None


async def get_email_user_id(email:str) -> str | None:
    async with MySQL.get_connection() as mysql_db:
        row = (await mysql_db.execute(select(UsersTable.uid).where(UsersTable.email == email))).first()
        return row[0] if row is not None else None


async def get_phone_user_id(phone_country:str, phone_number:str) -> str | None:
    async with MySQL.get_connection() as mysql_db:
        row = (await mysql_db.execute(select(UsersTable.uid).where(UsersTable.country == phone_country, UsersTable.phone == phone_number))).first()
        return row[0] if row is not None else None


async def is_password_registered(user_id: str) -> bool:
    async with MySQL.get_connection() as mysql_db:
        row = (await mysql_db.execute(select(UsersTable.password).where(UsersTable.uid == user_id))).first()
        return row is not None and row[0] is not None and row[0] != ""


async def update_user_password(user_id: str, password: str) -> GeneralResponses.GeneralResponseModel:
    async with MySQL.get_connection() as mysql_db:
        latest_algo = SingletonValues.Keys.PASSWORD_HASH_ALGORITHMS[-1]
        await mysql_db.execute(update(UsersTable).where(UsersTable.uid == user_id).values(password_hash=pwd_context.hash(password, latest_algo), algo=latest_algo))
        await mysql_db.commit()
        return GeneralResponses.PASSWORD_UPDATED


async def __match_password(user_id:str, plain_password: str) -> bool:
    async with MySQL.get_connection() as mysql_db:
        row = (await mysql_db.execute(select(UsersTable.password, UsersTable.algo).where(UsersTable.uid == user_id))).first()
        password_hash, algo = row if row is not None else (None, None)
        if password_hash and algo in SingletonValues.Keys.PASSWORD_HASH_ALGORITHMS and pwd_context.verify(plain_password, password_hash, algo):
            latest_algo = SingletonValues.Keys.PASSWORD_HASH_ALGORITHMS[-1]
            if algo != latest_algo:
                await mysql_db.execute(update(UsersTable).where(UsersTable.uid == user_id).values(algo=latest_algo, password_hash=pwd_context.hash(plain_password, latest_algo)))
                await mysql_db.commit()
            return True
        return False


async def sign_up(first_name:str, last_name:str, email:str=None, phone_country:str=None, phone_number:str=None, plain_password: str=None) -> tuple[GeneralResponses.GeneralResponseModel, str | None, str | None]:
    async with MySQL.get_connection() as mysql_db:
        latest_algo = SingletonValues.Keys.PASSWORD_HASH_ALGORITHMS[-1] if plain_password else None
        password_hash = pwd_context.hash(plain_password, latest_algo) if plain_password else None
        user_id = RandomisedString().AlphaNumeric(10, 10)
        user_type = UserTypes.viewer
        await mysql_db.execute(insert(UsersTable).values(
            user_id=user_id,
            user_type=user_type.short,
            email=email,
            algo=latest_algo,
            phone_country=phone_country,
            phone_number=phone_number,
            password_hash=password_hash,
        ))
        await mysql_db.commit()
        async with Redis.get_connection() as redis:
            for server_count in range(10):
                served_to = await redis.publish(f"{SingletonValues.Keys.REDIS_NEW_ACCOUNT_CHANNEL}:{server_count}", dumps({"user_id":user_id, "first_name": first_name, "last_name": last_name, "mail_address":email, "phone_country":phone_country, "phone_number":phone_number}))
                if served_to: break
            return GeneralResponses.SIGNED_UP, user_id, user_type.short


async def sign_in(email:str=None, phone_country:str=None, phone_number:str=None, plain_password: str=None, skip_password: bool=False) -> tuple[GeneralResponses.GeneralResponseModel, str | None, str | None]:
    if email:
        user_id = await get_email_user_id(email)
    else:
        user_id = await get_phone_user_id(phone_country, phone_number)
    if user_id is not None and await check_user_id_blacklist(user_id):
        return GeneralResponses.USER_BLOCKED, user_id, None
    if skip_password:
        if user_id: return GeneralResponses.SIGNED_IN, user_id, await get_user_type(user_id)
        else: return GeneralResponses.INVALID_CREDENTIALS, user_id, None
    else:
        if user_id and await __match_password(user_id, plain_password): return GeneralResponses.SIGNED_IN, user_id, await get_user_type(user_id)
        else: return GeneralResponses.INVALID_CREDENTIALS, user_id, None
