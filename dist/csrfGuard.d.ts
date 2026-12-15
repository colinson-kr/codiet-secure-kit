import type { RequestHandler } from "express";
export interface CsrfGuardOptions {
    /** 정확히 일치해야 하는 출처 목록. 예: ["https://reviewecho.kr"] */
    allowedOrigins?: readonly string[];
    /**
     * 하위 도메인 와일드카드 목록. 예: ["https://*.cafe24.com"]
     * - `*` 는 맨 앞 라벨에만 쓸 수 있고, 하위 도메인(한 단계 이상)과만 일치합니다.
     * - "https://*.cafe24.com" 은 shop.cafe24.com, a.b.cafe24.com 과 일치하고,
     *   cafe24.com 자체, evil-cafe24.com, cafe24.com.evil.com, http:// 출처와는 일치하지 않습니다.
     */
    allowedPatterns?: readonly string[];
}
/**
 * 다른 사이트가 로그인된 사용자의 브라우저를 이용해 상태 변경 요청(POST/PUT/PATCH/DELETE 등)을
 * 보내는 CSRF 공격을 막는 Express 미들웨어.
 *
 * - GET/HEAD/OPTIONS 는 그대로 통과합니다. (GET 으로 상태를 바꾸는 라우트가 없어야 합니다.)
 * - 그 외 요청은 Origin 헤더(없으면 Referer 의 출처)가 허용 목록에 있을 때만 통과하고, 아니면 403 입니다.
 * - Origin 과 Referer 가 모두 없으면 거부합니다.
 */
export declare function csrfGuard(options?: CsrfGuardOptions): RequestHandler;
