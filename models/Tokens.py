from pydantic import BaseModel

from models.UserTypes import UserTypes


class SignInModel(BaseModel):
    country: str
    number: str
    mail: str
    step_2: str
    type: str
    remember_me:bool
    verification:str


class SignUpModel(BaseModel):
    first:str
    last:str
    country: str
    number: str
    mail: str
    type: str
    password: str
    remember_me:bool
    verification:str


class SSOStateModel(BaseModel):
    provider: str
    origin: str
    remember_me: bool


class AccessTokenModel(BaseModel):
    user_id: str
    refresh_id: str
    refresh_index: int
    user_type: UserTypes.UserTypeModel
    access_created_ms: float
    first_refresh_created_ms: float
    remember_me:bool


class RefreshTokenModel(BaseModel):
    user_id: str
    refresh_id: str
    refresh_index: int
    refresh_creation_ms: float
    user_type: UserTypes.UserTypeModel
    first_refresh_created_ms: float
    csrf: str
    remember_me:bool
    identifier_used:str
    identifier_type:str


class NewTokenModel(BaseModel):
    access_token: str
    refresh_token: str
    csrf: str
    refresh_id: str
    refresh_index: int
    remember_me:bool
