from typing import Optional, Annotated

from fastapi import APIRouter, Form, Header
from fastapi.responses import JSONResponse

from models.Tokens import SignUpModel
from shared import SingletonValues
from models.Response import GeneralResponses
from processors import Mail2Step, SMS2Step, Response, Account, AccessToken


router = APIRouter(prefix=SingletonValues.Routes.AUTH_MANUAL_NEW_CATEGORY_ROUTE, tags=["Manual New Account"])


## REGISTER STEP 1: [ID->PASSWORD]
@router.post(SingletonValues.Routes.AUTH_MANUAL_PASSWORD_ROUTE)
async def _register_step_1(first_name:str = Form(...),
                           last_name:str = Form(...),
                           remember_me: Optional[str] = Form("no"),
                           mail_address:Optional[str] = Form(None),
                           phone_country:Optional[str] = Form(None),
                           phone_number:Optional[str] = Form(None)):

    if not any([mail_address, all([phone_country, phone_number])]):
        return JSONResponse(Response.combine_responses(reply=GeneralResponses.INVALID_IDENTIFIER.model_dump(), notifications=["No Phone/Email was provided"]))

    if mail_address:
        user_id = await Account.get_email_user_id(mail_address)
    else:
        user_id = await Account.get_phone_user_id(phone_country, phone_number)

    if user_id:
        return JSONResponse(Response.combine_responses(reply=GeneralResponses.INVALID_IDENTIFIER.model_dump(), notifications=["Account already exists, please Sign In"]))
    token = SignUpModel(first=first_name, last=last_name, mail=mail_address, country=phone_country, number=phone_number, verification="", remember_me=remember_me == "yes", type="sign_up_step_1", password="")
    return JSONResponse(Response.combine_responses(
        reply=GeneralResponses.SIGN_UP_ID_VERIFIED.model_dump(),
        secret={"token":token.model_dump()},
        notifications=["Create a strong password"]))


## REGISTER STEP 2: [PASSWORD->OTP]
@router.post(SingletonValues.Routes.AUTH_MANUAL_OTP_ROUTE)
async def _register_step_2(token:str = Form(...),
                           password:str = Form(...)):
    decoded_token = AccessToken.secure_decrypt(token)
    if decoded_token is None:
        return JSONResponse(Response.combine_responses(
            reply=GeneralResponses.INVALID_TOKEN.model_dump(),
            notifications=["Please start over the signup process"]))

    token = SignUpModel(**decoded_token)

    if not Account.is_password_strong(password):
        return JSONResponse(Response.combine_responses(
            reply=GeneralResponses.PASSWORD_TOO_SIMPLE.model_dump(),
            notifications=["Password too simple"]))

    if token.type != "sign_up_step_1":
        return JSONResponse(Response.combine_responses(reply=GeneralResponses.INVALID_TOKEN.model_dump(), notifications=["This isn't a sign up step 1 token"]))

    if token.mail:
        user_id = await Account.get_email_user_id(token.mail)
    else:
        user_id = await Account.get_phone_user_id(token.country, token.number)

    if user_id:
        return JSONResponse(Response.combine_responses(
            reply=GeneralResponses.INVALID_IDENTIFIER.model_dump(),
            notifications=["Account already exists, please Sign In"]))

    if token.mail:
        verification, next_otp_in = await Mail2Step.send_mail_otp(token.mail)
    else:
        verification, next_otp_in = await SMS2Step.send_sms_otp(token.country, token.number)

    if verification is None:
        return JSONResponse(Response.combine_responses(
            reply=GeneralResponses.OTP_SEND_FAILED.model_dump(),
            notifications=["Unable to send OTP, please try again"]))

    token.type = "sign_up_step_2"
    token.password = password
    token.verification = verification

    return JSONResponse(Response.combine_responses(
        reply=GeneralResponses.SIGN_UP_PASSWORD_VERIFIED.model_dump(),
        secret={"token":token.model_dump()},
        extra={"otp_cooldown":next_otp_in},
        notifications=["Verify account with OTP"]))


## REGISTER FINAL [OTP->]
@router.post(SingletonValues.Routes.AUTH_MANUAL_FINAL_ROUTE)
async def _register_final(user_agent: Annotated[str, Header()] = "",
                          token: str = Form(...),
                          otp: str = Form(...)):
    decoded_token = AccessToken.secure_decrypt(token)
    if decoded_token is None:
        return JSONResponse(Response.combine_responses(
            reply=GeneralResponses.INVALID_TOKEN.model_dump(),
            notifications=["Please start over the login process"]))

    token = SignUpModel(**decoded_token)
    identifier = token.mail if token.mail else f"{token.country}{token.number}"

    if token.type != "sign_up_step_2":
        return JSONResponse(Response.combine_responses(
            reply=GeneralResponses.INVALID_TOKEN.model_dump(),
            notifications=["This isn't a sign up step 2 token"]))


    if token.mail:
        user_id = await Account.get_email_user_id(token.mail)
    else:
        user_id = await Account.get_phone_user_id(token.country, token.number)

    if user_id:
        return JSONResponse(Response.combine_responses(
            reply=GeneralResponses.INVALID_IDENTIFIER.model_dump(),
            notifications=["Account already exists, please Sign In"]))

    if not ((token.mail and await Mail2Step.validate_mail_otp(token.mail, token.verification, otp)) or
            (token.country and token.number and await SMS2Step.validate_sms_otp(token.country, token.number, token.verification, otp))):
        return JSONResponse(Response.combine_responses(
            reply=GeneralResponses.INVALID_OTP.model_dump(),
            notifications=["OTP incorrect"]))

    response_data, user_id, user_type = await Account.sign_up(token.first, token.last, token.mail, token.country, token.number, token.password)

    if response_data.allowed:
        return await Response.post_auth_response(user_agent, user_id, user_type, "otp", identifier, token.remember_me, response_data.model_dump())
    return JSONResponse(Response.combine_responses(
        reply=response_data.model_dump(),
        notifications=["Account not allowed to sign in"]))
