class Important:
    SERVER_FOR = "roblox:maze"
    SERVER_ROLE = "auth"
    COOKIE_DOMAIN = "angel-bhindi.ddns.net"
    SERVER_URL = "https://angel-bhindi.ddns.net"


class Routes:
    AUTH_CATEGORY_ROUTE =               "/roblox/maze/auth/back"

    AUTH_GENERAL_CATEGORY_ROUTE =       "/general"
    AUTH_AUTHORITY_CHECK_ROUTE =        "/check"
    AUTH_RENEW_ROUTE =                  "/renew"
    AUTH_SIGN_OUT_ROUTE =               "/out"

    AUTH_SSO_CATEGORY_ROUTE =           "/sso"
    AUTH_SSO_START_ROUTE =              "/start/{provider}"
    AUTH_SSO_END_ROUTE =                "/end"

    AUTH_MANUAL_NEW_CATEGORY_ROUTE =    "/manual/new"
    AUTH_MANUAL_OLD_CATEGORY_ROUTE =    "/manual/old"
    AUTH_MANUAL_PASSWORD_ROUTE =        "/password"
    AUTH_MANUAL_OTP_ROUTE =             "/otp"
    AUTH_MANUAL_FINAL_ROUTE =           "/final"

    AUTH_MISC_CATEGORY_ROUTE =          "/misc"
    SERVER_ACTIVE_ROUTE =               "/ping"


class Keys:
    CSRF_IN_HEADER = "csrf"
    ACCESS_TOKEN_IN_HEADER = "access"
    CSRF_IN_COOKIE = f"{Important.SERVER_FOR}:csrf"
    REFRESH_TOKEN_IN_COOKIE = f"{Important.SERVER_FOR}:refresh"

    PASSWORD_HASH_ALGORITHMS = ["pbkdf2_sha256"]  # "bcrypt", "argon2"
    JWT_ALGORITHM = "HS256"

    ACCESS_TOKEN_FRESHNESS_EXPIRE_DELTA = 5 * 60  # 5 minutes
    ACCESS_TOKEN_EXPIRE_DELTA = 15 * 60  # 15 minutes
    REFRESH_TOKEN_EXPIRE_DELTA = 7 * 24 * 60 * 60  # 7 days

    USER_ID_IN_TOKEN = "uid"
    ACCESS_CREATION_MS_IN_TOKEN = "acat"
    REFRESH_CREATION_MS_IN_TOKEN = "rcat"
    SIGN_IN_MS_IN_TOKEN = "lat"
    IDENTIFIER_TYPE_IN_TOKEN = "siu"
    IDENTIFIER_IN_TOKEN = "sii"
    CSRF_IN_TOKEN = "csrf"
    REFRESH_ID_IN_TOKEN = "rid"
    REFRESH_INDEX_IN_TOKEN = "rind"
    USER_TYPE_IN_TOKEN = "utype"
    REMEMBER_ME_IN_TOKEN = "rem"


    WORKER_ID_IN_HEADER = "Worker-Id"
    WORKER_FOR_IN_HEADER = "Worker-For"
    WORKER_ROLE_IN_HEADER = "Worker-Role"

    REDIS_SHARED_BASE_DIV = f"{Important.SERVER_FOR}"
    REDIS_INDIVIDUAL_BASE_DIV = f"{Important.SERVER_FOR}:{Important.SERVER_ROLE}"

    REDIS_WORKER_ID_DIV = f"{REDIS_INDIVIDUAL_BASE_DIV}:worker"

    REDIS_OTP_VERIFICATION_DIV = f"{REDIS_INDIVIDUAL_BASE_DIV}:otp"

    REDIS_SHARED_RATE_LIMITS_DIV = f"{REDIS_SHARED_BASE_DIV}:rate_limit"
    REDIS_INDIVIDUAL_RATE_LIMITS_DIV = f"{REDIS_INDIVIDUAL_BASE_DIV}:rate_limit"

    REDIS_SHARED_BLACKLIST_DIV = f"{REDIS_SHARED_BASE_DIV}:ban"

    REDIS_OTP_RATE_LIMIT_DIV = f"{REDIS_SHARED_RATE_LIMITS_DIV}:otp"
    REDIS_ROUTE_RATE_LIMIT_DIV = f"{REDIS_INDIVIDUAL_RATE_LIMITS_DIV}:route"

    REDIS_USER_ID_BLACKLIST_DIV = f"{REDIS_SHARED_BLACKLIST_DIV}:user"
    REDIS_REFRESH_TOKEN_BLACKLIST_DIV = f"{REDIS_SHARED_BLACKLIST_DIV}:refresh"

    REDIS_ZOHO_MAIL_ACCESS_TOKEN = f"{REDIS_SHARED_BASE_DIV}:access_token:zoho_mail"

    REDIS_NEW_ACCOUNT_CHANNEL = f"{REDIS_SHARED_BASE_DIV}:new_account"
