"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.csrfGuard = csrfGuard;
const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);
const PATTERN_FORMAT = /^(https?):\/\/\*\.([a-z0-9-]+(?:\.[a-z0-9-]+)+)(?::(\d{1,5}))?\/?$/i;
function toOrigin(value) {
    try {
        const origin = new URL(value).origin;
        // 샌드박스 iframe, file:, data: 등 불투명 출처는 "null" 이 되므로 출처로 인정하지 않습니다.
        return origin === "null" ? null : origin;
    }
    catch {
        return null;
    }
}
function parseAllowedOrigin(value) {
    const origin = toOrigin(value.trim());
    if (!origin) {
        throw new TypeError(`csrfGuard: allowedOrigins 값이 올바른 출처가 아닙니다: ${JSON.stringify(value)}`);
    }
    return origin;
}
function parsePattern(value) {
    const match = PATTERN_FORMAT.exec(value.trim());
    if (!match) {
        throw new TypeError(`csrfGuard: allowedPatterns 는 "https://*.example.com" 형식이어야 합니다: ${JSON.stringify(value)}`);
    }
    const [, scheme, domain, port] = match;
    const protocol = `${scheme.toLowerCase()}:`;
    const defaultPort = protocol === "https:" ? "443" : "80";
    // URL 로 한 번 정규화해서(소문자, 퓨니코드) 요청 쪽 hostname 과 같은 형태로 비교합니다.
    const normalized = new URL(`${protocol}//x.${domain}`).hostname.slice(2);
    return {
        protocol,
        suffix: `.${normalized}`,
        port: port && port !== defaultPort ? String(Number(port)) : "",
    };
}
function matchesPattern(origin, pattern) {
    const url = new URL(origin);
    return (url.protocol === pattern.protocol &&
        url.port === pattern.port &&
        url.hostname.length > pattern.suffix.length &&
        url.hostname.endsWith(pattern.suffix));
}
function firstHeader(value) {
    return Array.isArray(value) ? value[0] : value;
}
/**
 * 다른 사이트가 로그인된 사용자의 브라우저를 이용해 상태 변경 요청(POST/PUT/PATCH/DELETE 등)을
 * 보내는 CSRF 공격을 막는 Express 미들웨어.
 *
 * - GET/HEAD/OPTIONS 는 그대로 통과합니다. (GET 으로 상태를 바꾸는 라우트가 없어야 합니다.)
 * - 그 외 요청은 Origin 헤더(없으면 Referer 의 출처)가 허용 목록에 있을 때만 통과하고, 아니면 403 입니다.
 * - Origin 과 Referer 가 모두 없으면 거부합니다.
 */
function csrfGuard(options = {}) {
    const origins = new Set((options.allowedOrigins ?? []).map(parseAllowedOrigin));
    const patterns = (options.allowedPatterns ?? []).map(parsePattern);
    if (origins.size === 0 && patterns.length === 0) {
        throw new TypeError("csrfGuard: allowedOrigins 나 allowedPatterns 중 하나는 지정해야 합니다.");
    }
    const isAllowed = (origin) => origins.has(origin) || patterns.some((p) => matchesPattern(origin, p));
    return (req, res, next) => {
        if (SAFE_METHODS.has(req.method))
            return next();
        const originHeader = firstHeader(req.headers.origin);
        const refererHeader = firstHeader(req.headers.referer);
        // Origin 헤더가 있으면 그것만 봅니다 ("null" 이어도 Referer 로 넘어가지 않습니다).
        const source = originHeader !== undefined ? originHeader : refererHeader;
        const origin = source ? toOrigin(source) : null;
        if (origin && isAllowed(origin))
            return next();
        res.status(403).json({ error: "CSRF_ORIGIN_REJECTED" });
    };
}
