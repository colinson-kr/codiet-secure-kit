# codiet-secure-kit

Express + TypeScript 프로젝트용 보안 기본 세트 (비공개 패키지).

## 설치 (GitHub)

```bash
npm install github:colinson-kr/codiet-secure-kit#v0.1.0
# 또는 브랜치/커밋 지정: github:colinson-kr/codiet-secure-kit#main
```

비공개 저장소이므로 설치하는 머신(로컬, CI, 서버)에 이 저장소를 읽을 수 있는 GitHub 인증(SSH 키 또는 토큰)이 있어야 합니다.
빌드 결과(`dist/`)를 저장소에 커밋해 두므로, 설치하는 쪽에서 따로 빌드하지 않습니다.

## securityHeaders

```ts
import { securityHeaders } from "codiet-secure-kit";

app.use(securityHeaders()); // iframe 전부 차단 (frame-ancestors 'none')

app.use(
  securityHeaders({ frameAncestors: ["https://*.cafe24.com", "https://*.cafe24shop.com"] }),
);
```

| 헤더 | 값 | 막는 것 |
| --- | --- | --- |
| Content-Security-Policy | `frame-ancestors <옵션 또는 'none'>` | 허용 안 된 사이트의 iframe 삽입(클릭재킹) |
| X-Content-Type-Options | `nosniff` | MIME 스니핑으로 인한 스크립트 실행 |
| Referrer-Policy | `strict-origin-when-cross-origin` | 외부로 전체 URL(토큰 등) 유출 |
| Strict-Transport-Security | `max-age=31536000; includeSubDomains` | HTTP 다운그레이드·중간자 공격 |
| Permissions-Policy | `camera=(), microphone=(), geolocation=(), payment=(), usb=()` | 민감한 브라우저 기능 사용 |

- `frameAncestors` 에 공백·`;`·`,`·따옴표·줄바꿈이 들어간 값, `'self'`/`'none'` 외의 키워드는 앱 시작 시 `TypeError` 로 거부합니다.
- CSP 헤더는 `frame-ancestors` 만 담아 덮어씁니다. 다른 CSP 를 이미 쓰고 있다면 합쳐서 쓰세요.

## escapeHtml

서버에서 HTML 을 문자열로 조립할 때 값을 안전한 텍스트로 바꿉니다.

```ts
import { escapeHtml } from "codiet-secure-kit";

const html = `<p title="${escapeHtml(review.title)}">${escapeHtml(review.body)}</p>`;
```

- `& < > " '` → `&amp; &lt; &gt; &quot; &#39;`
- `null`/`undefined` → `""`, 숫자 등은 `String()` 후 이스케이프
- 태그 사이 텍스트와 **따옴표로 감싼** 속성값에만 안전합니다. 따옴표 없는 속성, `<script>`/`<style>` 안, `href`/`src` 의 URL(`javascript:`)은 따로 검증하세요.

## csrfGuard

다른 사이트가 로그인된 사용자의 브라우저로 POST/PUT/PATCH/DELETE 를 보내는 CSRF 공격을 막습니다.

```ts
import { csrfGuard } from "codiet-secure-kit";

app.use(
  csrfGuard({
    allowedOrigins: ["https://reviewecho.kr"],
    allowedPatterns: ["https://*.cafe24.com"],
  }),
);
```

- GET/HEAD/OPTIONS 는 통과합니다. GET 으로 상태를 바꾸는 라우트는 만들지 마세요.
- 그 외 요청은 `Origin`(없으면 `Referer` 의 출처)이 허용 목록에 있어야 통과하고, 아니면 `403 {"error":"CSRF_ORIGIN_REJECTED"}` 입니다.
- `Origin` 과 `Referer` 가 모두 없거나, `Origin: null` 이면 거부합니다.
- `allowedPatterns` 의 `*` 는 맨 앞 라벨에만 쓸 수 있고 하위 도메인과만 일치합니다. `https://*.cafe24.com` 은 `cafe24.com` 자체, `evil-cafe24.com`, `cafe24.com.evil.com`, `http://` 와는 일치하지 않습니다.
- 서버 간 호출(웹훅, 다른 서버의 API 호출)은 Origin 이 없어 막히므로 그런 경로에는 걸지 마세요.

## assertPublicHttpsUrl / safeFetch

사용자가 넘긴 URL(웹훅 주소, 이미지 주소 등)로 서버가 요청을 보낼 때, 내부망이나 클라우드 메타데이터(`169.254.169.254`)를 찌르게 만드는 SSRF 공격을 막습니다.

```ts
import { assertPublicHttpsUrl, safeFetch, UnsafeUrlError } from "codiet-secure-kit";

try {
  await assertPublicHttpsUrl(input); // 저장 전 검사
  const res = await safeFetch(input, { method: "POST", body, signal: AbortSignal.timeout(5000) });
} catch (err) {
  if (err instanceof UnsafeUrlError) console.warn(err.reason, err.message);
}
```

- https 만 허용합니다.
- `localhost`, `*.localhost`, `*.local`, `*.internal` 이름은 거부합니다.
- `dns.lookup(all: true)` 결과 중 하나라도 아래 대역이면 거부합니다.
  `0/8, 10/8, 100.64/10, 127/8, 169.254/16, 172.16/12, 192.168/16, 224/3, ::, ::1, fc00::/7, fe80::/10, ff00::/8` (IPv4-mapped IPv6 포함)
- 거부하면 `UnsafeUrlError` 를 던집니다. `reason` 은 `INVALID_URL | NOT_HTTPS | BLOCKED_HOSTNAME | DNS_FAILED | PRIVATE_ADDRESS` 중 하나입니다.
- `safeFetch` 는 리다이렉트를 따라가지 않고 3xx 응답을 그대로 돌려줍니다. 또한 소켓을 열 때 IP 를 다시 검사하므로, 검사 후 DNS 응답을 내부 IP 로 바꾸는 DNS 리바인딩도 막습니다.
- `safeFetch` 는 [undici](https://github.com/nodejs/undici) 를 사용하며 Node 20.18.1 이상이 필요합니다.

## requireSecret / assertDistinctSecrets

서버 시작 시 비밀값 환경변수를 검사해서, 운영에서 약한 키로 서버가 뜨는 것을 막습니다.

```ts
import { requireSecret, assertDistinctSecrets } from "codiet-secure-kit";

const SESSION_SECRET = requireSecret("SESSION_SECRET");
const JWT_SECRET = requireSecret("JWT_SECRET", { minLength: 48 });
assertDistinctSecrets(["SESSION_SECRET", "JWT_SECRET", "CAFE24_CLIENT_SECRET"]);
```

- `NODE_ENV=production` 에서 값이 없거나, `change-me`·`secret`·`your-secret-here` 같은 예시값이거나, `minLength`(기본 32) 미만이거나, 같은 문자만 반복한 값이면 `InsecureSecretError` 를 던집니다.
- 그 밖의 환경에서는 `console.warn` 으로 경고만 하고 값을 돌려줍니다 (없으면 `""`).
- `assertDistinctSecrets` 는 같은 값을 쓰는 비밀값 이름을 경고하고, 그 묶음을 돌려줍니다.
- 에러와 경고 메시지에는 비밀값 자체를 넣지 않습니다.
- 키 생성: `node -e "console.log(require('crypto').randomBytes(32).toString('base64url'))"`

## rateLimit

같은 사용자(기본: IP)의 요청 횟수를 제한합니다. 넘으면 `429 {"error":"RATE_LIMITED","message":"잠시 후 다시 시도해 주세요"}` 와 `Retry-After` 헤더를 돌려줍니다.

```ts
import { rateLimit } from "codiet-secure-kit";

app.set("trust proxy", 1); // nginx·로드밸런서 뒤라면 필수 (실제 IP 로 세기 위해)
app.use("/api/public", rateLimit({ windowMs: 60_000, max: 60 }));
app.post("/admin/login", rateLimit({ windowMs: 15 * 60_000, max: 10 }), login);

// 쇼핑몰 아이디 기준 (검증된 값만 쓰세요)
app.use("/api/mall", rateLimit({ windowMs: 60_000, max: 300, keyFn: (req) => req.session?.mallId }));
```

- 서버 메모리에 고정 시간 창 방식으로 셉니다. 서버를 여러 대 띄우거나 재시작하면 서버마다 따로 / 처음부터 셉니다.
- 기한이 지난 기록은 `windowMs` 마다 자동으로 지웁니다.
- `keyFn` 이 빈 값을 돌려주면 IP 로 셉니다. IPv6 는 /64 대역 단위로 묶어 셉니다.
- `keyFn` 에 쿼리스트링처럼 요청자가 마음대로 바꿀 수 있는 값을 쓰면 값을 바꿔 가며 한도를 피할 수 있습니다. 세션이나 서명 검증을 거친 값을 쓰세요.
- 응답에 `RateLimit-Limit`, `RateLimit-Remaining`, `RateLimit-Reset` 헤더를 붙입니다.

## 서명 토큰 / 세션 쿠키

HMAC-SHA256 서명 + 만료 + **용도(purpose)** 를 담은 토큰과, 그 토큰을 쓰는 세션 쿠키 함수입니다.

```ts
import { createSessionKit } from "codiet-secure-kit";

type Session = { mallId: string; userId?: string; readOnly?: boolean };

// SESSION_SECRET 을 requireSecret 으로 검사 — 운영에서 없거나 약하면 서버가 뜨지 않습니다.
export const session = createSessionKit<Session>({
  cookieName: "__Host-rs_session",
  ttlSeconds: 12 * 60 * 60,
  sameSite: "none",        // 카페24 관리자 iframe 안에서 열리는 경우
  secure: process.env.NODE_ENV === "production",
});

session.setSessionCookie(res, session.createSessionToken({ mallId }));
const payload = session.verifySessionToken(session.readSessionToken(req)); // 실패하면 null
session.clearSessionCookie(res);

// 다른 용도 토큰 (OAuth state 등)
const state = session.sign({ mallId, nonce }, "oauth_state", 600);
session.verify<{ mallId: string; nonce: string }>(state, "oauth_state");
```

- 토큰: `base64url(JSON {v, p, d, iat, exp}).base64url(HMAC)`. 위조·다른 키·다른 용도·만료·형식 오류는 모두 `null`.
- **용도가 다르면 통과하지 않습니다.** OAuth state 처럼 누구나 받을 수 있는 토큰을 세션 토큰으로 바꿔 쓰는 공격을 막습니다.
- 쿠키는 항상 `HttpOnly`. 기본 `SameSite=Lax; Secure`. `sameSite: "none"` 인데 `secure: false`(로컬 http)면 `Lax` 로 낮춥니다.
- `partitioned: true` 로 iframe 쿠키에 `Partitioned`(CHIPS)를 붙일 수 있습니다.
- `readSessionToken` 은 `Authorization: Bearer` 를 먼저, 그다음 쿠키를 봅니다 (서드파티 쿠키를 막는 Safari 대비). `allowBearer: false` 로 끌 수 있습니다.
- 키 없이 `createSignedToken(payload, { secret, purpose, ttlSeconds })` / `verifySignedToken(token, { secret, purpose })` 를 직접 쓸 수도 있습니다.

## 개발

```bash
npm install
npm test        # vitest
npm run build   # dist/ 생성 — src 를 바꾸면 반드시 빌드 후 dist 도 함께 커밋
```
