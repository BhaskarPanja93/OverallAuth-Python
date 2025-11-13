from typing import Optional, Annotated

from fastapi import APIRouter, Form, Header
from fastapi.responses import JSONResponse

from models.Response import GeneralResponses
from processors import Mail2Step, SMS2Step, Response, Account, AccessToken
from shared import SingletonValues
from models.Tokens import SignInModel


router = APIRouter(prefix=SingletonValues.Routes.AUTH_MANUAL_OLD_CATEGORY_ROUTE, tags=["Manual Old Account"])


## SIGNIN PROCESS 1: [ID->PASSWORD]
@router.post(SingletonValues.Routes.AUTH_MANUAL_PASSWORD_ROUTE)
async def _sign_in_password_process(mail_address: Optional[str] = Form(None),
                                    phone_country: Optional[str] = Form(None),
                                    phone_number: Optional[str] = Form(None),
                                    remember_me: str = Form("no")):
    return await sign_in_step_1("password", mail_address, phone_country, phone_number, remember_me == "yes")


## SIGNIN PROCESS 2: [ID->OTP]
@router.post(SingletonValues.Routes.AUTH_MANUAL_OTP_ROUTE)
async def _sign_in_otp_process(mail_address: Optional[str] = Form(None),
                               phone_country: Optional[str] = Form(None),
                               phone_number: Optional[str] = Form(None),
                               remember_me: str = Form("no")):
    return await sign_in_step_1("otp", mail_address, phone_country, phone_number, remember_me == "yes")


## SIGNIN FINAL [PASSWORD/OTP->]
@router.post(SingletonValues.Routes.AUTH_MANUAL_FINAL_ROUTE)
async def _sign_in_final(user_agent: Annotated[str, Header()] = "",
                         token: str = Form(...),
                         string: str = Form(...)):
    return await sign_in_step_2(token, string, user_agent)


# =============================================== #
async def sign_in_step_1(process: str,
                         mail_address: str | None,
                         phone_country: str | None,
                         phone_number: str | None,
                         remember_me: bool):
    if not any([mail_address, all([phone_country, phone_number])]):
        return JSONResponse(Response.combine_responses(
            reply=GeneralResponses.INVALID_IDENTIFIER.model_dump(),
            notifications=["No Phone/Email was provided"]))

    if mail_address:
        user_id = await Account.get_email_user_id(mail_address)
    else:
        user_id = await Account.get_phone_user_id(phone_country, phone_number)

    if not user_id:
        return JSONResponse(Response.combine_responses(
            reply=GeneralResponses.INVALID_IDENTIFIER.model_dump(),
            notifications=["Account doesn't exist"]))

    password_registered = await Account.is_password_registered(user_id)
    if not password_registered and process == "password":
        return JSONResponse(Response.combine_responses(
            reply=GeneralResponses.PASSWORD_NOT_REGISTERED.model_dump(),
            notifications=["Password has not been set yet. Please use OTP or SSO", "Kindly register a password after login"]))
    if process == "otp":
        verification, next_otp_in = await Mail2Step.send_mail_otp(mail_address) if mail_address else await SMS2Step.send_sms_otp(phone_country, phone_number)
        if verification is None:
            return JSONResponse(Response.combine_responses(
                reply=GeneralResponses.OTP_SEND_FAILED.model_dump(),
                notifications=["Unable to send OTP. Please use Password/SSO or try again later"]))
    elif process == "password":
        verification, next_otp_in = "password", 0
    else:
        return JSONResponse(Response.combine_responses(
            reply=GeneralResponses.UNKNOWN.model_dump(),
            notifications=["Unknown process"]))
    token = SignInM odel(mail=mail_address, country=phone_country, number=phone_number, verification=verification, remember_me=remember_me, type="sign_in_step_1", step_2=process)
    return JSONResponse(Response.combine_responses(reply=GeneralResponses.SIGN_IN_ID_VERIFIED.model_dump(),
                                                   secret={"token":token.model_dump()},
                                                   notifications=["Password not registered, continue with OTP/SSO", "Kindly register a password after login"] if not password_registered else ["Account found"]))


async def sign_in_step_2(token: str,
                         string: str,
                         user_agent: str):
    decoded_token = AccessToken.secure_decrypt(token)
    if decoded_token is None:
        return JSONResponse(Response.combine_responses(
            reply=GeneralResponses.INVALID_TOKEN.model_dump(),
            notifications=["Please start over the login process"]))

    token = SignInModel(**decoded_token)
    identifier = token.mail if token.mail else f"{token.country}{token.number}"

    if token.type != "sign_in_step_1":
        return JSONResponse(Response.combine_responses(
            reply=GeneralResponses.INVALID_TOKEN.model_dump(),
            notifications=["Please start over the login process"]))

    if token.step_2 == "password":
        response_data, user_id, user_type = await Account.sign_in(token.mail, token.country, token.number, string, False)
    elif token.step_2 == "otp":
        if not ((token.mail and await Mail2Step.validate_mail_otp(token.mail, token.verification, string)) or
                (token.country and token.number and await SMS2Step.validate_sms_otp(token.country, token.number, token.verification, string))):
            return JSONResponse(Response.combine_responses(
                reply=GeneralResponses.INVALID_OTP.model_dump(),
                notifications=["OTP incorrect"]))
        response_data, user_id, user_type = await Account.sign_in(token.mail, token.country, token.number, string,True)
    else:
        return JSONResponse(Response.combine_responses(
            reply=GeneralResponses.INVALID_TOKEN.model_dump(),
            notifications=["Please start over the login process"]))

    if response_data.allowed:
        return await Response.post_auth_response(user_agent, user_type, user_id, token.step_2, identifier, token.remember_me, response_data.model_dump())
    else:
        return JSONResponse(Response.combine_responses(
            reply=response_data.model_dump(),
            notifications=["Account not allowed to sign in"]))
