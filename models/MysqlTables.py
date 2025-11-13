from sqlalchemy.ext.declarative import declarative_base
from datetime import datetime
from sqlalchemy import Column, VARCHAR, DateTime, INT, Boolean, BIGINT


Base = declarative_base()


class UsersTable(Base):
    __tablename__ = "users"
    uid = Column(INT, primary_key=True)
    type = Column(VARCHAR(10))
    email = Column(VARCHAR(50), index=True)
    country = Column(VARCHAR(5), index=True)
    phone = Column(VARCHAR(15), index=True)
    password = Column(VARCHAR(256), index=False, default="")
    blocked = Column(Boolean, default=False)
    creation = Column(DateTime, default=datetime.now)


class AuthenticationsTable(Base):
    __tablename__ = "activities"
    uid = Column(INT, primary_key=True)
    refresh = Column(INT, primary_key=True)
    index = Column(INT, default=1)
    agent = Column(VARCHAR(256), default="")
    blocked = Column(Boolean, default=False)
    creation = Column(DateTime, default=datetime.now)
    updated = Column(DateTime, default=datetime.now)
