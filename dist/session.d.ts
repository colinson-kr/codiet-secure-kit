import type { Request, Response } from "express";
import { type RequireSecretOptions } from "./secrets";
export interface SignOptions {
    /** 서명 키 (충분히 긴 무작위 값) */
    secret: string | Buffer;
    /** 토큰 용도. 예: "session", "oauth_state". 검증할 때 같은 값이어야 통과합니다. */
    purpose: string;
    /** 유효 시간(초) */
    ttlSeconds: number;
}
export interface VerifyOptions {
    secret: string | Buffer;
    purpose: string;
}
/** payload 에 용도·만료를 붙여 HMAC 서명한 토큰을 만듭니다. */
export declare function createSignedToken<T>(payload: T, options: SignOptions): string;
/**
 * 서명·용도·만료를 검증하고 payload 를 돌려줍니다.
 * 위조, 다른 키, 다른 용도, 만료, 형식 오류는 모두 null 입니다 (이유를 구분해 알려주지 않습니다).
 */
export declare function verifySignedToken<T>(token: unknown, options: VerifyOptions): T | null;
export type SameSite = "lax" | "strict" | "none";
export interface SessionKitOptions {
    /** 서명 키를 담은 환경변수 이름 (requireSecret 으로 검사). 기본 "SESSION_SECRET" */
    secretName?: string;
    /** requireSecret 에 넘길 옵션 (minLength, env 등) */
    secretOptions?: RequireSecretOptions;
    /** 쿠키 이름. 기본 "session". https 전용이면 "__Host-session" 을 권장합니다. */
    cookieName?: string;
    /** 세션 유효 시간(초). 기본 12시간 */
    ttlSeconds?: number;
    /**
     * SameSite. 기본 "lax".
     * 카페24 관리자처럼 다른 사이트의 iframe 안에서 열리면 "none" 이어야 쿠키가 전송됩니다.
     * "none" 은 Secure 가 필수라 secure 가 false(로컬 http)면 "lax" 로 낮춥니다.
     */
    sameSite?: SameSite;
    /** Secure 속성(https 에서만 전송). 기본 true. 로컬 http 개발에서만 false 로 두세요. */
    secure?: boolean;
    /** Partitioned(CHIPS) 속성. iframe 안 쿠키를 상위 사이트별로 분리 저장합니다. secure 일 때만 붙습니다. 기본 false */
    partitioned?: boolean;
    /** 쿠키 Path. 기본 "/" */
    path?: string;
    /** Authorization: Bearer 헤더의 토큰도 읽을지. 기본 true (서드파티 쿠키를 막는 Safari iframe 대비) */
    allowBearer?: boolean;
}
/**
 * 서명 키를 requireSecret 으로 받아, 세션 토큰·쿠키 함수를 묶어 돌려줍니다.
 * 운영(NODE_ENV=production)에서 키가 없거나 약하면 여기서 에러가 나 서버가 뜨지 않습니다.
 *
 * 다른 용도의 토큰(OAuth state 등)은 sign/verify 에 다른 purpose 를 넣어 쓰세요.
 * 세션 토큰은 purpose "session" 으로 고정되어 있어 서로 바꿔 쓸 수 없습니다.
 */
export declare function createSessionKit<S extends object>(options?: SessionKitOptions): {
    cookieName: string;
    /** 임의 용도 토큰 서명 (OAuth state 등). purpose 에 "session" 은 쓰지 마세요. */
    sign<T>(payload: T, purpose: string, ttl: number): string;
    verify<T>(token: unknown, purpose: string): T | null;
    createSessionToken(payload: S): string;
    verifySessionToken(token: unknown): S | null;
    /** 세션 토큰을 HttpOnly 쿠키로 내려보냅니다. */
    setSessionCookie(res: Response, token: string): void;
    /** 세션 쿠키를 지웁니다 (설정할 때와 같은 Path·SameSite·Secure 여야 브라우저가 지웁니다). */
    clearSessionCookie(res: Response): void;
    /** Authorization: Bearer 헤더(허용 시) 또는 쿠키에서 세션 토큰 문자열을 꺼냅니다. 검증은 verifySessionToken 으로. */
    readSessionToken(req: Request): string | null;
};
export type SessionKit<S extends object> = ReturnType<typeof createSessionKit<S>>;
