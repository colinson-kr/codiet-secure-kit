import type { RequestHandler } from "express";
export interface SecurityHeadersOptions {
    /**
     * 이 서비스를 iframe 으로 띄울 수 있는 사이트 목록 (CSP frame-ancestors 출처).
     * 예: ["https://*.cafe24.com", "https://*.cafe24shop.com"]
     *
     * - 비우거나 생략하면 모든 사이트의 iframe 삽입을 막습니다 ('none').
     * - 내 사이트 안에서의 iframe 도 허용하려면 "'self'" 를 직접 넣으세요.
     */
    frameAncestors?: readonly string[];
}
/**
 * 기본 보안 응답 헤더를 붙이는 Express 미들웨어.
 *
 * 주의: Content-Security-Policy 는 frame-ancestors 만 담아 덮어씁니다.
 * 앱에서 별도 CSP 를 쓰고 있다면 그 정책에 frame-ancestors 를 합쳐 주세요.
 */
export declare function securityHeaders(options?: SecurityHeadersOptions): RequestHandler;
