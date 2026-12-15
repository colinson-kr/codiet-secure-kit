import type { Request, RequestHandler } from "express";
import { isIP } from "node:net";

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

interface Counter {
  count: number;
  resetAt: number;
}

const DEFAULT_MESSAGE = "잠시 후 다시 시도해 주세요";

/** IPv6 는 한 사용자가 /64 대역 안에서 주소를 바꿔 가며 한도를 피할 수 있어 /64 단위로 묶습니다. */
function ipKey(ip: string | undefined): string {
  if (!ip) return "unknown";
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(ip);
  if (mapped) return mapped[1]!;
  if (isIP(ip) !== 6) return ip;

  const [head = "", tail = ""] = ip.toLowerCase().split("::");
  const headParts = head ? head.split(":") : [];
  const tailParts = tail ? tail.split(":") : [];
  const full = ip.includes("::")
    ? [...headParts, ...Array(8 - headParts.length - tailParts.length).fill("0"), ...tailParts]
    : headParts;
  return `${full.slice(0, 4).map((p) => p.replace(/^0+(?=.)/, "")).join(":")}::/64`;
}

/**
 * 같은 사용자(기본: IP)의 요청 횟수를 제한해서 비밀번호 대입, 스팸, 과도한 호출로 서버가 지치는 것을 막는 미들웨어.
 *
 * - 서버 메모리에 고정 시간 창(fixed window) 방식으로 셉니다. 서버를 여러 대 띄우면 서버마다 따로 셉니다.
 * - 기한이 지난 기록은 windowMs 마다 자동으로 지웁니다.
 * - 프록시(nginx, 로드밸런서) 뒤에 있다면 Express 에 app.set("trust proxy", 1) 을 설정해야 실제 IP 로 셉니다.
 */
export function rateLimit(options: RateLimitOptions): RequestHandler {
  const { windowMs, max } = options;
  if (!Number.isFinite(windowMs) || windowMs <= 0) {
    throw new TypeError("rateLimit: windowMs 는 0보다 큰 숫자여야 합니다.");
  }
  if (!Number.isInteger(max) || max < 1) {
    throw new TypeError("rateLimit: max 는 1 이상의 정수여야 합니다.");
  }
  const message = options.message ?? DEFAULT_MESSAGE;
  const counters = new Map<string, Counter>();

  // 오래된 기록 정리. unref() 로 이 타이머 때문에 프로세스가 종료되지 않는 일이 없게 합니다.
  const sweep = setInterval(() => {
    const now = Date.now();
    for (const [key, counter] of counters) {
      if (counter.resetAt <= now) counters.delete(key);
    }
  }, windowMs);
  sweep.unref?.();

  return (req, res, next) => {
    const custom = options.keyFn?.(req);
    const key = custom ? `k:${custom}` : `ip:${ipKey(req.ip ?? req.socket.remoteAddress)}`;
    const now = Date.now();

    let counter = counters.get(key);
    if (!counter || counter.resetAt <= now) {
      counter = { count: 0, resetAt: now + windowMs };
      counters.set(key, counter);
    }
    counter.count += 1;

    const resetSeconds = Math.max(0, Math.ceil((counter.resetAt - now) / 1000));
    res.setHeader("RateLimit-Limit", String(max));
    res.setHeader("RateLimit-Remaining", String(Math.max(0, max - counter.count)));
    res.setHeader("RateLimit-Reset", String(resetSeconds));

    if (counter.count > max) {
      res.setHeader("Retry-After", String(resetSeconds));
      res.status(429).json({ error: "RATE_LIMITED", message });
      return;
    }
    next();
  };
}
