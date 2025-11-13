from functools import lru_cache

from pydantic import BaseModel


class AuthenticationStates:
    class AuthenticationStateModel(BaseModel):
        short: str
        long: str
        status: int

    FRESH = AuthenticationStateModel(
        short="FRESH",
        long="Session is fresh and usable for sensitive tasks",
        status=15)
    ACTIVE = AuthenticationStateModel(
        short="ACTIVE",
        long="Session is made and usable",
        status=5)
    STALE = AuthenticationStateModel(
        short="STALE",
        long="Session is stale and might need refresh",
        status=-5)
    UNKNOWN = AuthenticationStateModel(
        short="UNKNOWN",
        long="Unknown or expired session",
        status=-15)
    SESSION_BLOCKED = AuthenticationStateModel(
        short="SESSION_BLOCKED",
        long="Session is blocked",
        status=-25)
    USER_BLOCKED = AuthenticationStateModel(
        short="USER_BLOCKED",
        long="User is blocked",
        status=-35)
    DEFAULT = UNKNOWN


    @classmethod
    @lru_cache(maxsize=1)
    def _build_map(cls):
        return {
            name: value
            for name, value in vars(cls).items()
            if isinstance(value, cls.AuthenticationStateModel)
        }
    @classmethod
    def get(cls, item):
        return cls._build_map().get(item, cls.DEFAULT)
