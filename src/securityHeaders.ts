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

// 공백·세미콜론·쉼표·따옴표·제어문자가 들어가면 다른 CSP 지시어나 헤더를 끼워 넣을 수 있으므로 막습니다.
const FORBIDDEN_SOURCE_CHARS = /[\s;,"\u0000-\u001f\u007f]/;
const ALLOWED_KEYWORDS = new Set(["'self'", "'none'"]);

function buildFrameAncestors(sources: readonly string[] | undefined): string {
  const list = (sources ?? []).map((s) => s.trim()).filter((s) => s.length > 0);

  if (list.length === 0) return "'none'";

  for (const source of list) {
    if (FORBIDDEN_SOURCE_CHARS.test(source)) {
      throw new TypeError(`securityHeaders: frameAncestors 값이 올바르지 않습니다: ${JSON.stringify(source)}`);
    }
    if (source.startsWith("'") && !ALLOWED_KEYWORDS.has(source)) {
      throw new TypeError(`securityHeaders: frameAncestors 에는 'self' 또는 'none' 키워드만 쓸 수 있습니다: ${source}`);
    }
  }

  if (list.includes("'none'")) {
    if (list.length > 1) {
      throw new TypeError("securityHeaders: frameAncestors 에서 'none' 은 다른 값과 함께 쓸 수 없습니다.");
    }
    return "'none'";
  }

  return Array.from(new Set(list)).join(" ");
}

/**
 * 기본 보안 응답 헤더를 붙이는 Express 미들웨어.
 *
 * 주의: Content-Security-Policy 는 frame-ancestors 만 담아 덮어씁니다.
 * 앱에서 별도 CSP 를 쓰고 있다면 그 정책에 frame-ancestors 를 합쳐 주세요.
 */
export function securityHeaders(options: SecurityHeadersOptions = {}): RequestHandler {
  // 옵션 검증과 문자열 조합은 앱 시작 시 한 번만 합니다. 잘못된 값이면 바로 에러를 던집니다.
  const headers: ReadonlyArray<readonly [string, string]> = [
    // 허용하지 않은 사이트가 이 페이지를 iframe 으로 감싸는 클릭재킹을 막습니다.
    ["Content-Security-Policy", `frame-ancestors ${buildFrameAncestors(options.frameAncestors)}`],
    // 브라우저가 Content-Type 을 무시하고 내용을 추측(MIME 스니핑)해 스크립트로 실행하는 것을 막습니다.
    ["X-Content-Type-Options", "nosniff"],
    // 다른 사이트로 이동할 때 전체 URL(경로·쿼리의 토큰 등)이 Referer 로 새는 것을 막습니다.
    ["Referrer-Policy", "strict-origin-when-cross-origin"],
    // HTTPS 대신 HTTP 로 접속을 유도하는 다운그레이드·중간자 공격을 막습니다 (1년, 하위 도메인 포함).
    ["Strict-Transport-Security", "max-age=31536000; includeSubDomains"],
    // 페이지나 삽입된 제3자 스크립트가 카메라·마이크·위치 등 민감한 브라우저 기능을 쓰는 것을 막습니다.
    ["Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()"],
  ];

  return (_req, res, next) => {
    for (const [name, value] of headers) {
      res.setHeader(name, value);
    }
    next();
  };
}
