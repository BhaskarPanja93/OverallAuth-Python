from functools import lru_cache

from pydantic import BaseModel


class UserTypes:
    class UserTypeModel(BaseModel):
        short: str
        long: str
        claims: list[str]


    unknown = UserTypeModel(
        short="unknown",
        long="User didn't login yet",
        claims=[])
    viewer = UserTypeModel(
        short="viewer",
        long="User has logged in",
        claims=["viewer"])
    technical = UserTypeModel(
        short="technical",
        long="User is logged in as Technical",
        claims=["technical", "viewer"])
    admin = UserTypeModel(
        short="admin",
        long="User is logged in as Admin and can access everything",
        claims=["admin", "technical", "viewer"])
    default = unknown


    @classmethod
    @lru_cache(maxsize=1)
    def _build_map(cls):
        return {
            name: value
            for name, value in vars(cls).items()
            if isinstance(value, cls.UserTypeModel)
        }


    @classmethod
    def get(cls, item):
        return cls._build_map().get(item, cls.default)