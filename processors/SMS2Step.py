from httpx import AsyncClient
from shared.Secrets import MESSAGE_CENTRAL_AUTH_TOKEN
from processors import OTPRateLimit


async def send_sms_otp(country_code, mobile_number) -> tuple[str | None, float]:
    can_send_otp_in = await OTPRateLimit.can_send_otp_in(country_code + mobile_number)
    if can_send_otp_in<=0:
        try:
            async with AsyncClient() as client:
                sms_send_url = f"https://cpaas.messagecentral.com/verification/v3/send?countryCode={country_code}&customerId=C-E414ED19519F4B5&flowType=SMS&mobileNumber={mobile_number}"
                response = await client.post(sms_send_url, headers={'authToken': MESSAGE_CENTRAL_AUTH_TOKEN})
                response_data = response.json()
                data = response_data.get('data', {})
                return data.get('verificationId'), await OTPRateLimit.increment_can_send_otp_in(country_code + mobile_number)
        except Exception as e:
            print(f"Failed to send SMS OTP: {repr(e)}")
            return None, can_send_otp_in
    else:
        return None, can_send_otp_in


async def validate_sms_otp(country_code, mobile_number, verification_id, otp) -> bool:
    try:
        async with AsyncClient() as client:
            sms_validate_url = f"https://cpaas.messagecentral.com/verification/v3/validateOtp?countryCode={country_code}&mobileNumber={mobile_number}&verificationId={verification_id}&customerId=C-E414ED19519F4B5&code={otp}"
            response = await client.get(sms_validate_url, headers={'authToken': MESSAGE_CENTRAL_AUTH_TOKEN})
            response_data =  response.json()
            return response_data.get("responseCode") == 200
    except Exception as e:
        print(f"Failed to validate SMS OTP: {repr(e)}")
        return False
