package com.laawe.purchasing.gateway.constant;

public class AppConstant {

    public static final String BASE_API_URL = "/api/v1/auth";

    public static final String LOGIN_API = "/user/login";
    public static final String REGISTER_API = "/user/register";
    public static final String REFRESH_TOKEN_API = "/user/refresh-token";
    public static final String LOGOUT_API = "/user/logout";
    public static final String CHANGE_PASSWORD_API = "/user/me/change-password";

    public static final String X_USER_ID = "X-User-ID";
    public static final String X_USER_NAME = "X-User-Name";
    public static final String X_USER_ROLES = "X-User-Roles";

    public static final String COMMA = ",";
    public static final String USERNAME = "username";
    public static final String USER_ID = "user_id";
    public static final String MUST_CHANGE_PASSWORD = "must_change_password";

    public static final String ALGORITHM = "HmacSHA256";
    public static final String BL_PREFIX = "BLACKLIST:";
    public static final String HEADER_BEARER = "Bearer ";
    public static final String ERROR_STATUS = "ERROR";

    public static final String[] CORS_ALLOWED_ORIGINS = {
            "http://localhost:3000",
            "http://127.0.0.1:3000"
    };
    public static final String GET_HTTP_METHOD = "GET";
    public static final String POST_HTTP_METHOD = "POST";
    public static final String PUT_HTTP_METHOD = "PUT";
    public static final String DELETE_HTTP_METHOD = "DELETE";
    public static final String OPTIONS_HTTP_METHOD = "OPTIONS";
    public static final String PATCH_HTTP_METHOD = "PATCH";
}
