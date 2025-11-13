from asyncio import sleep
from random import choice

from httpx import AsyncClient
from randomisedString import RandomisedString

from processors import OTPRateLimit
from shared import SingletonValues
from shared.Secrets import ZOHO_REFRESH_TOKEN, ZOHO_CLIENT_ID, ZOHO_CLIENT_SECRET
from stores import Redis


async def __refresh_access_token():
    url = 'https://accounts.zoho.in/oauth/v2/token'
    data = {
        'refresh_token': ZOHO_REFRESH_TOKEN,
        'client_id': ZOHO_CLIENT_ID,
        'client_secret': ZOHO_CLIENT_SECRET,
        'grant_type': 'refresh_token'
    }
    async with AsyncClient() as client:
        resp = await client.post(url, data=data)
        json = resp.json()
        return json.get("access_token")


async def __send_internal(mail_address: str, otp: str, trial:int=0):
    await sleep(trial)
    if trial >= 3: return None
    try:
        async with AsyncClient() as client:
            async with Redis.get_connection() as redis:
                access_token = (await redis.get(SingletonValues.Keys.REDIS_ZOHO_MAIL_ACCESS_TOKEN))
                url = 'https://mail.zoho.in/api/accounts'
                headers = {
                    'Authorization': f'Zoho-oauthtoken {access_token}',
                    'Content-Type': 'application/json'
                }
                resp = await client.get(url, headers=headers)
                accounts = resp.json()
                account_id = accounts['data']['accountId']
                send_url = f'https://mail.zoho.in/api/accounts/{account_id}/messages'
                payload = {
                    'fromAddress': "bhaskarpanja93@zohomail.in",
                    'toAddress': mail_address,
                    'subject': "tAb OTP",
                    'content': f"Your OTP for tAb authentication is: {otp}"
                }
                resp = await client.post(send_url, headers=headers, json=payload)
                return resp.json()
    except Exception as e:
        print(f"Failed to send Mail OTP: {repr(e)}")
        access_token = await __refresh_access_token()
        async with Redis.get_connection() as redis:
            await redis.set(SingletonValues.Keys.REDIS_ZOHO_MAIL_ACCESS_TOKEN, access_token)
        return await __send_internal(mail_address, otp, trial+1)


async def send_mail_otp(mail_address: str) -> tuple[str | None, float]:
    otp = RandomisedString().AlphaNumeric(4, 4)
    async with Redis.get_connection() as redis:
        can_send_otp_in = await OTPRateLimit.can_send_otp_in(mail_address)
        if can_send_otp_in<=0:
            while True:
                verification_code = RandomisedString().AlphaNumeric(10, 20)
                if not await redis.exists(f"{mail_address}:{verification_code}"):
                    if await __send_internal(mail_address, otp) is not None:
                        await redis.set(f"{SingletonValues.Keys.REDIS_OTP_VERIFICATION_DIV}:{mail_address}:{verification_code}", otp, ex=300)
                        return verification_code, await OTPRateLimit.increment_can_send_otp_in(mail_address)
        else:
            return None, can_send_otp_in


async def validate_mail_otp(mail_address, verification_code, otp) -> bool:
    async with Redis.get_connection() as redis:
        if await redis.get(f"{SingletonValues.Keys.REDIS_OTP_VERIFICATION_DIV}:{mail_address}:{verification_code}") == otp:
            await redis.delete(f"{SingletonValues.Keys.REDIS_OTP_VERIFICATION_DIV}:{mail_address}:{verification_code}")
            return True
        return False
