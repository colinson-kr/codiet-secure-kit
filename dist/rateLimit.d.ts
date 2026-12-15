import type { Request, RequestHandler } from "express";
export interface RateLimitOptions {
    /** 횟수를 세는 시간 범위(ms). 예: 60_000 = 1분 */
    windowMs: number;
    /** 시간 범위 안에서 허용하는 최대 요청 수 */
    max: number;
    /**
     * 누구 기준으로 셀지 정하는 함수. 기본은 클라이언트 IP.
     * 예: (req) => req.query.mall_id as string  (쇼핑몰 아이디 기준)
     * 빈 값(undefined, "")을 돌려주면 IP 기준으로 셉니다.
     */
    keyFn?: (req: Request) => string | undefined | null;
    /** 429 응답 메시지. 기본 "잠시 후 다시 시도해 주세요" */
    message?: string;
}
/**
 * 같은 사용자(기본: IP)의 요청 횟수를 제한해서 비밀번호 대입, 스팸, 과도한 호출로 서버가 지치는 것을 막는 미들웨어.
 *
 * - 서버 메모리에 고정 시간 창(fixed window) 방식으로 셉니다. 서버를 여러 대 띄우면 서버마다 따로 셉니다.
 * - 기한이 지난 기록은 windowMs 마다 자동으로 지웁니다.
 * - 프록시(nginx, 로드밸런서) 뒤에 있다면 Express 에 app.set("trust proxy", 1) 을 설정해야 실제 IP 로 셉니다.
 */
export declare function rateLimit(options: RateLimitOptions): RequestHandler;
