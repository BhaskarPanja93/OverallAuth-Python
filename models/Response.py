from functools import lru_cache

from pydantic import BaseModel


class GeneralResponses:
    class GeneralResponseModel(BaseModel):
        short: str
        long: str
        allowed: bool

    PONG = GeneralResponseModel(
        short="PONG",
        long="Pong!",
        allowed=True)
    REFRESH_SUCCEEDED = GeneralResponseModel(
        short="REFRESH_SUCCEEDED",
        long="Token refreshed",
        allowed=True)
    SIGN_IN_ID_VERIFIED = GeneralResponseModel(
        short="SIGN_IN_ID_VERIFIED",
        long="Sign In ID Verified",
        allowed=True)
    SIGNED_IN = GeneralResponseModel(
        short="SIGNED_IN",
        long="Sign In Successful",
        allowed=True)
    SIGN_UP_ID_VERIFIED = GeneralResponseModel(
        short="SIGN_UP_ID_VERIFIED",
        long="Sign Up ID Verified",
        allowed=True)
    SIGN_UP_PASSWORD_VERIFIED = GeneralResponseModel(
        short="SIGN_UP_PASSWORD_VERIFIED",
        long="Sign Up password Verified",
        allowed=True)
    SIGNED_UP = GeneralResponseModel(
        short="SIGNED_UP",
        long="Sign Up Successful",
        allowed=True)
    SIGNED_OUT = GeneralResponseModel(
        short="LOGGED_OUT",
        long="Sign Out Successful",
        allowed=True)
    PASSWORD_UPDATED = GeneralResponseModel(
        short="PASSWORD_UPDATED",
        long="Password updated",
        allowed=True)

    INVALID_CREDENTIALS = GeneralResponseModel(
        short="INVALID_CREDENTIALS",
        long="Invalid credentials, login failed",
        allowed=False)
    USER_BLOCKED = GeneralResponseModel(
        short="USER_BLOCKED",
        long="User blocked, contact admin for more details",
        allowed=False)
    EMAIL_ALREADY_TAKEN = GeneralResponseModel(
        short="EMAIL_ALREADY_TAKEN",
        long="Email already has an account",
        allowed=False)
    PHONE_ALREADY_TAKEN = GeneralResponseModel(
        short="PHONE_ALREADY_TAKEN",
        long="Phone number already has an account",
        allowed=False)
    EMAIL_DOESNT_EXIST = GeneralResponseModel(
        short="EMAIL_DOESNT_EXIST",
        long="Email doesn't have an account",
        allowed=False)
    PHONE_DOESNT_EXIST = GeneralResponseModel(
        short="PHONE_DOESNT_EXIST",
        long="Phone number doesn't have an account",
        allowed=False)
    PASSWORD_NOT_REGISTERED = GeneralResponseModel(
        short="PASSWORD_NOT_REGISTERED",
        long="Password not registered",
        allowed=False)
    PASSWORD_TOO_SIMPLE = GeneralResponseModel(
        short="PASSWORD_TOO_SIMPLE",
        long="Password too simple",
        allowed=False)
    INVALID_OTP = GeneralResponseModel(
        short="INVALID_OTP",
        long="OTP doesn't match. Try again or request a new OTP.",
        allowed=False)
    INVALID_IDENTIFIER = GeneralResponseModel(
        short="INVALID_IDENTIFIER",
        long="Check email/phone",
        allowed=False
    )
    INVALID_TOKEN = GeneralResponseModel(
        short="INVALID_TOKEN",
        long="Invalid token. Try again or request a new token.",
        allowed=False
    )
    REFRESH_FAILED = GeneralResponseModel(
        short="REFRESH_FAILED",
        long="Token refresh failed. Requires Sign in",
        allowed=False)
    OTP_SEND_FAILED = GeneralResponseModel(
        short="OTP_SEND_FAILED",
        long="OTP send failed. Try again after some time.",
        allowed=False)
    UNKNOWN = GeneralResponseModel(
        short="UNKNOWN",
        long="Some error occurred",
        allowed=False)

    DEFAULT = UNKNOWN


    @classmethod
    @lru_cache(maxsize=1)
    def _build_map(cls):
        return {
            name: value
            for name, value in vars(cls).items()
            if isinstance(value, cls.GeneralResponseModel)
        }
    @classmethod
    def get(cls, item):
        return cls._build_map().get(item, cls.DEFAULT)
