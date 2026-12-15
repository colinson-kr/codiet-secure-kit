"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.createSignedToken = createSignedToken;
exports.verifySignedToken = verifySignedToken;
exports.createSessionKit = createSessionKit;
const node_crypto_1 = require("node:crypto");
const secrets_1 = require("./secrets");
/**
 * HMAC 서명 토큰과 세션 쿠키.
 *
 * 토큰 형식: base64url(JSON 봉투) + "." + base64url(HMAC-SHA256)
 * 봉투: { v: 1, p: 용도, d: 데이터, iat: 발급(초), exp: 만료(초) }
 *
 * 용도(purpose)는 필수입니다. 같은 키로 세션과 OAuth state 를 함께 서명하면서 용도를 구분하지 않으면,
 * 누구나 받을 수 있는 OAuth state 토큰을 세션 토큰으로 바꿔 써서 남의 계정으로 로그인할 수 있습니다.
 */
const TOKEN_FORMAT = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;
const MAX_TOKEN_LENGTH = 8192;
function sign(secret, data) {
    return (0, node_crypto_1.createHmac)("sha256", secret).update(data).digest();
}
function assertPurpose(purpose) {
    if (typeof purpose !== "string" || purpose.length === 0) {
        throw new TypeError("purpose(토큰 용도)를 지정해야 합니다.");
    }
}
function assertSecret(secret) {
    if (secret === undefined || secret === null || secret.length === 0) {
        throw new TypeError("서명 키(secret)가 비어 있습니다.");
    }
}
/** payload 에 용도·만료를 붙여 HMAC 서명한 토큰을 만듭니다. */
function createSignedToken(payload, options) {
    assertSecret(options.secret);
    assertPurpose(options.purpose);
    if (!Number.isInteger(options.ttlSeconds) || options.ttlSeconds <= 0) {
        throw new TypeError("ttlSeconds 는 1 이상의 정수여야 합니다.");
    }
    const now = Math.floor(Date.now() / 1000);
    const envelope = { v: 1, p: options.purpose, d: payload, iat: now, exp: now + options.ttlSeconds };
    const encoded = Buffer.from(JSON.stringify(envelope), "utf8").toString("base64url");
    return `${encoded}.${sign(options.secret, encoded).toString("base64url")}`;
}
/**
 * 서명·용도·만료를 검증하고 payload 를 돌려줍니다.
 * 위조, 다른 키, 다른 용도, 만료, 형식 오류는 모두 null 입니다 (이유를 구분해 알려주지 않습니다).
 */
function verifySignedToken(token, options) {
    assertSecret(options.secret);
    assertPurpose(options.purpose);
    if (typeof token !== "string" || token.length > MAX_TOKEN_LENGTH || !TOKEN_FORMAT.test(token))
        return null;
    const dot = token.indexOf(".");
    const encoded = token.slice(0, dot);
    const given = Buffer.from(token.slice(dot + 1), "base64url");
    const expected = sign(options.secret, encoded);
    // 길이가 다르면 timingSafeEqual 이 예외를 던지므로 먼저 확인합니다. (HMAC 길이는 고정이라 길이 자체는 비밀이 아님)
    if (given.length !== expected.length || !(0, node_crypto_1.timingSafeEqual)(given, expected))
        return null;
    let envelope;
    try {
        envelope = JSON.parse(Buffer.from(encoded, "base64url").toString("utf8"));
    }
    catch {
        return null;
    }
    if (envelope === null ||
        typeof envelope !== "object" ||
        envelope.v !== 1 ||
        envelope.p !== options.purpose ||
        typeof envelope.exp !== "number" ||
        envelope.exp * 1000 <= Date.now()) {
        return null;
    }
    return envelope.d;
}
const SESSION_PURPOSE = "session";
const COOKIE_NAME_FORMAT = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
/**
 * 서명 키를 requireSecret 으로 받아, 세션 토큰·쿠키 함수를 묶어 돌려줍니다.
 * 운영(NODE_ENV=production)에서 키가 없거나 약하면 여기서 에러가 나 서버가 뜨지 않습니다.
 *
 * 다른 용도의 토큰(OAuth state 등)은 sign/verify 에 다른 purpose 를 넣어 쓰세요.
 * 세션 토큰은 purpose "session" 으로 고정되어 있어 서로 바꿔 쓸 수 없습니다.
 */
function createSessionKit(options = {}) {
    const secretName = options.secretName ?? "SESSION_SECRET";
    let secret = (0, secrets_1.requireSecret)(secretName, options.secretOptions);
    if (!secret) {
        // 개발 환경에서 키가 없으면 빈 키 대신 임시 무작위 키를 씁니다 (서버를 재시작하면 세션이 풀립니다).
        secret = (0, node_crypto_1.randomBytes)(32);
    }
    const cookieName = options.cookieName ?? "session";
    if (!COOKIE_NAME_FORMAT.test(cookieName))
        throw new TypeError(`쿠키 이름이 올바르지 않습니다: ${cookieName}`);
    if (cookieName.startsWith("__Host-") && (options.secure === false || (options.path ?? "/") !== "/")) {
        throw new TypeError("__Host- 쿠키는 secure: true, path: \"/\" 여야 합니다.");
    }
    const ttlSeconds = options.ttlSeconds ?? 12 * 60 * 60;
    const secure = options.secure ?? true;
    const requested = options.sameSite ?? "lax";
    const sameSite = requested === "none" && !secure ? "lax" : requested;
    const path = options.path ?? "/";
    const allowBearer = options.allowBearer ?? true;
    const cookieAttributes = (maxAge) => {
        const parts = [`Path=${path}`, "HttpOnly", `Max-Age=${maxAge}`, `SameSite=${sameSite[0].toUpperCase()}${sameSite.slice(1)}`];
        if (secure)
            parts.push("Secure");
        if (secure && options.partitioned)
            parts.push("Partitioned");
        return parts;
    };
    return {
        cookieName,
        /** 임의 용도 토큰 서명 (OAuth state 등). purpose 에 "session" 은 쓰지 마세요. */
        sign(payload, purpose, ttl) {
            if (purpose === SESSION_PURPOSE)
                throw new TypeError('"session" 용도는 createSessionToken 으로만 만드세요.');
            return createSignedToken(payload, { secret, purpose, ttlSeconds: ttl });
        },
        verify(token, purpose) {
            return verifySignedToken(token, { secret, purpose });
        },
        createSessionToken(payload) {
            return createSignedToken(payload, { secret, purpose: SESSION_PURPOSE, ttlSeconds: ttlSeconds });
        },
        verifySessionToken(token) {
            return verifySignedToken(token, { secret, purpose: SESSION_PURPOSE });
        },
        /** 세션 토큰을 HttpOnly 쿠키로 내려보냅니다. */
        setSessionCookie(res, token) {
            if (!TOKEN_FORMAT.test(token))
                throw new TypeError("setSessionCookie: 서명 토큰 형식이 아닙니다.");
            res.append("Set-Cookie", [`${cookieName}=${token}`, ...cookieAttributes(ttlSeconds)].join("; "));
        },
        /** 세션 쿠키를 지웁니다 (설정할 때와 같은 Path·SameSite·Secure 여야 브라우저가 지웁니다). */
        clearSessionCookie(res) {
            res.append("Set-Cookie", [`${cookieName}=`, ...cookieAttributes(0), "Expires=Thu, 01 Jan 1970 00:00:00 GMT"].join("; "));
        },
        /** Authorization: Bearer 헤더(허용 시) 또는 쿠키에서 세션 토큰 문자열을 꺼냅니다. 검증은 verifySessionToken 으로. */
        readSessionToken(req) {
            if (allowBearer) {
                const auth = req.get("authorization");
                const m = auth ? /^Bearer\s+(\S+)\s*$/i.exec(auth) : null;
                if (m)
                    return m[1];
            }
            const header = req.get("cookie");
            if (!header)
                return null;
            for (const pair of header.split(";")) {
                const eq = pair.indexOf("=");
                if (eq < 0 || pair.slice(0, eq).trim() !== cookieName)
                    continue;
                const value = pair.slice(eq + 1).trim();
                return value || null;
            }
            return null;
        },
    };
}
