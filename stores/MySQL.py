from asyncio import Lock
from contextlib import asynccontextmanager
from typing import AsyncGenerator, Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession
from sqlalchemy.orm import sessionmaker

from shared import Secrets


_mysql_lock = Lock()
_mysql_async_session_local = None
_mysql_working_engine = None


async def __try_connection():
    try:
        engine = create_async_engine(
            Secrets.MYSQL_URI,
            pool_size=10,
            max_overflow=10000,
            pool_pre_ping=True,
            pool_recycle=28000,
            echo=False
        )
        async with engine.begin() as conn:
            await conn.execute(text("SELECT 1"))
        print(f"MySQL connected.")
        return engine
    except Exception as e:
        print(f"Failed to connect to MySQL: {repr(e)}")
        return None


async def __get_engine():
    global _mysql_async_session_local, _mysql_working_engine
    async with _mysql_lock:
        if _mysql_working_engine:
            return _mysql_working_engine
        engine = await __try_connection()
        if engine:
            _mysql_working_engine = engine
            return engine
        raise ConnectionError("MySQL engine not available")


async def start():
    async with (await __get_engine()).begin() as conn:
        from models.MysqlTables import Base
        await conn.run_sync(Base.metadata.create_all)


@asynccontextmanager
async def get_connection() -> AsyncGenerator[AsyncSession, Any]:
    global _mysql_async_session_local, _mysql_working_engine
    if _mysql_async_session_local is None:
        engine = await __get_engine()
        _mysql_async_session_local = sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)
    async with _mysql_async_session_local() as mysql_db:
        yield mysql_db
