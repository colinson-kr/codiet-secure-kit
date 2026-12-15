# codiet-secure-kit

Express + TypeScript 서버에 바로 붙여 쓰는 **보안 기본 세트**입니다.
리뷰에코, 블록빌더, 릴레이션과 앞으로 만들 고객 프로젝트가 같은 코드로 같은 수준의 보안을 갖추는 것이 목표입니다.

| 기능 | 무엇을 막나 |
| --- | --- |
| [securityHeaders](#1-securityheaders--보안-응답-헤더) | 클릭재킹, MIME 스니핑, 주소 유출, HTTP 다운그레이드 |
| [escapeHtml](#2-escapehtml--html-이스케이프) | HTML 을 문자열로 만들 때 생기는 XSS |
| [csrfGuard](#3-csrfguard--csrf-방어) | 다른 사이트가 사용자 몰래 보내는 POST·DELETE (CSRF) |
| [assertPublicHttpsUrl / safeFetch](#4-assertpublichttpsurl--safefetch--ssrf-방어) | 서버가 내부망·클라우드 메타데이터를 대신 찌르는 SSRF |
| [requireSecret / assertDistinctSecrets](#5-requiresecret--assertdistinctsecrets--비밀값-검사) | 약하거나 빠진 비밀값으로 운영 서버가 뜨는 사고 |
| [rateLimit](#6-ratelimit--요청-횟수-제한) | 비밀번호 대입, 스팸, 과도한 호출 |
| [createSessionKit / 서명 토큰](#7-서명-토큰과-세션-쿠키) | 세션·토큰 위조, 만료 토큰 재사용, 용도가 다른 토큰 바꿔 쓰기 |

---

## 설치

```bash
npm install github:colinson-kr/codiet-secure-kit#v1.0.0
```

- 버전은 태그(`#v1.0.0`)로 고정하세요. 브랜치(`#main`)로 설치하면 의도치 않게 새 코드가 들어옵니다.
- 빌드 결과(`dist/`)가 저장소에 들어 있어서, 설치하는 쪽에서 따로 빌드하지 않습니다.
- 저장소가 비공개라면, 설치하는 곳(로컬, CI, 서버)에 이 저장소를 읽을 수 있는 GitHub 인증(SSH 키나 토큰)이 있어야 합니다.
- 요구 사항: Node.js 20.18.1 이상, Express 4 또는 5 (`peerDependency`).

```ts
import {
  securityHeaders, escapeHtml, csrfGuard, assertPublicHttpsUrl, safeFetch,
  requireSecret, assertDistinctSecrets, rateLimit, createSessionKit,
} from "codiet-secure-kit";
```

---

## 1. securityHeaders — 보안 응답 헤더

**무엇을 막나**
브라우저에 "이 페이지는 이렇게만 다뤄라"라고 알려주는 헤더 5개를 붙입니다.

| 헤더 | 막는 것 |
| --- | --- |
| `Content-Security-Policy: frame-ancestors …` | 허락하지 않은 사이트가 내 화면을 iframe 으로 감싸 클릭을 가로채는 것 (클릭재킹) |
| `X-Content-Type-Options: nosniff` | 브라우저가 파일 형식을 멋대로 추측해 스크립트로 실행하는 것 |
| `Referrer-Policy: strict-origin-when-cross-origin` | 외부 링크로 나갈 때 주소에 든 토큰·검색어가 새는 것 |
| `Strict-Transport-Security: max-age=31536000; includeSubDomains` | https 대신 http 로 접속을 유도해 엿보는 것 |
| `Permissions-Policy: camera=(), microphone=(), …` | 페이지나 끼어든 외부 스크립트가 카메라·마이크·위치를 쓰는 것 |

**어떻게 쓰나**

```ts
// iframe 으로 띄우는 걸 전부 막기 (기본)
app.use("/admin", securityHeaders());

// 카페24 관리자 안에서는 iframe 으로 띄워도 되게
app.use("/admin", securityHeaders({ frameAncestors: ["https://*.cafe24.com"] }));
```

- `frameAncestors` 를 비우면 `'none'`(전부 차단). 내 사이트 안 iframe 도 허용하려면 `"'self'"` 를 직접 넣으세요.
- 다른 사이트에 심기는 위젯(`/widget`)이나 공개 API 에는 걸지 마세요.
- CSP 헤더를 `frame-ancestors` 만으로 덮어씁니다. 이미 다른 CSP 를 쓰고 있다면 합쳐서 쓰세요.

---

## 2. escapeHtml — HTML 이스케이프

**무엇을 막나**
서버에서 HTML 을 문자열로 조립할 때, 사용자가 넣은 `<script>` 같은 값이 코드로 실행되는 것(XSS)을 막습니다.

**어떻게 쓰나**

```ts
const html = `<p title="${escapeHtml(review.title)}">${escapeHtml(review.body)}</p>`;

escapeHtml("<script>alert(1)</script>"); // "&lt;script&gt;alert(1)&lt;/script&gt;"
escapeHtml(null);                        // ""
escapeHtml(42);                          // "42"
```

- `& < > " '` 다섯 글자를 HTML 엔티티로 바꿉니다.
- 태그 사이 글자와 **따옴표로 감싼** 속성값에만 안전합니다. `href`·`src` 에 넣는 URL(`javascript:`)과 `<script>` 안에 넣는 값은 따로 검증하세요.

---

## 3. csrfGuard — CSRF 방어

**무엇을 막나**
로그인한 사용자가 나쁜 사이트를 열었을 때, 그 사이트가 사용자 브라우저를 이용해 내 서버로 "리뷰 삭제" 같은 요청을 몰래 보내는 것을 막습니다.

**어떻게 쓰나**

```ts
app.use(
  "/admin",
  csrfGuard({
    allowedOrigins: ["https://reviewecho.kr"],   // 정확히 일치
    allowedPatterns: ["https://*.cafe24.com"],    // 하위 도메인 와일드카드
  }),
);
```

- GET·HEAD·OPTIONS 는 통과합니다. 그래서 **GET 으로 데이터를 바꾸는 라우트를 만들면 안 됩니다.**
- 그 외 요청은 `Origin` 헤더(없으면 `Referer` 의 출처)가 허용 목록에 있어야 통과하고, 아니면 `403 {"error":"CSRF_ORIGIN_REJECTED"}` 입니다.
- `Origin` 과 `Referer` 가 둘 다 없거나 `Origin: null` 이면 거부합니다.
- `https://*.cafe24.com` 은 `shop.cafe24.com` 과 일치하지만, `cafe24.com` 자체, `evil-cafe24.com`, `cafe24.com.evil.com`, `http://` 주소와는 일치하지 않습니다.
- 웹훅처럼 서버끼리 주고받는 요청에는 Origin 이 없으므로 그런 경로에는 걸지 마세요.

---

## 4. assertPublicHttpsUrl / safeFetch — SSRF 방어

**무엇을 막나**
사용자가 입력한 주소(웹훅 URL, 이미지 URL 등)로 서버가 요청을 보낼 때, 그 주소가 `http://169.254.169.254`(클라우드 비밀 정보)나 사내 DB 같은 내부 주소를 가리켜 서버가 대신 찔러 주는 것(SSRF)을 막습니다.

**어떻게 쓰나**

```ts
// 저장하기 전에 검사
await assertPublicHttpsUrl(input); // 안전하지 않으면 UnsafeUrlError

// 검사하고 바로 요청까지
const res = await safeFetch(input, {
  method: "POST",
  body: JSON.stringify(data),
  signal: AbortSignal.timeout(5000), // 시간 제한은 직접 거세요
});

// 거부 이유 확인
try { await safeFetch(input); }
catch (err) {
  if (err instanceof UnsafeUrlError) console.warn(err.reason, err.message);
}
```

- https 만 허용합니다.
- `localhost`, `*.localhost`, `*.local`, `*.internal` 이름은 거부합니다.
- DNS 결과 중 **하나라도** 아래 대역이면 거부합니다:
  `0/8, 10/8, 100.64/10, 127/8, 169.254/16, 172.16/12, 192.168/16, 224/3, ::, ::1, fc00::/7, fe80::/10, ff00::/8` (IPv4-mapped IPv6, `2130706433` 같은 우회 표기 포함)
- `err.reason`: `INVALID_URL | NOT_HTTPS | BLOCKED_HOSTNAME | DNS_FAILED | PRIVATE_ADDRESS`
- `safeFetch` 는 **리다이렉트를 따라가지 않고** 3xx 를 그대로 돌려줍니다. 따라가야 하면 `Location` 주소로 `safeFetch` 를 다시 부르세요 (그래야 새 주소도 검사됩니다).
- `safeFetch` 는 연결하는 순간 IP 를 한 번 더 검사합니다. 검사 때는 공인 IP 였다가 요청 때 내부 IP 로 바꾸는 DNS 리바인딩도 막습니다.

---

## 5. requireSecret / assertDistinctSecrets — 비밀값 검사

**무엇을 막나**
`SESSION_SECRET` 이 비어 있거나 `change-me` 같은 예시값인 채로 운영 서버가 떠서, 누구나 세션·토큰을 위조할 수 있게 되는 사고를 막습니다. 키 하나를 여러 용도에 같이 쓰는 것도 경고합니다.

**어떻게 쓰나**

```ts
// 서버 시작 코드 맨 위에서
const SESSION_SECRET = requireSecret("SESSION_SECRET");
const JWT_SECRET = requireSecret("JWT_SECRET", { minLength: 48 });
assertDistinctSecrets(["SESSION_SECRET", "JWT_SECRET", "CAFE24_CLIENT_SECRET"]);
```

- `NODE_ENV=production` 에서 값이 없거나, 예시값이거나, 32자(`minLength`) 미만이거나, 같은 글자만 반복한 값이면 `InsecureSecretError` 를 던집니다. 서버가 아예 뜨지 않습니다.
- 개발 환경에서는 경고만 출력하고 계속 진행합니다.
- 에러와 경고 메시지에는 비밀값 자체를 절대 찍지 않습니다.
- 키 만들기: `node -e "console.log(require('crypto').randomBytes(32).toString('base64url'))"`

---

## 6. rateLimit — 요청 횟수 제한

**무엇을 막나**
한 사용자가 짧은 시간에 너무 많이 요청하는 것(비밀번호 대입, 스팸, 과도한 호출)을 막습니다.

**어떻게 쓰나**

```ts
app.set("trust proxy", 1); // nginx·Render 같은 프록시 뒤라면 필수 (실제 IP 로 세기 위해)

app.use("/api/public", rateLimit({ windowMs: 60_000, max: 60 }));          // 1분에 60번
app.post("/admin/login", rateLimit({ windowMs: 15 * 60_000, max: 10 }), login);

// 쇼핑몰 아이디 기준으로 세기 (서명된 세션처럼 검증된 값을 쓰세요)
app.use("/api/mall", rateLimit({ windowMs: 60_000, max: 300, keyFn: (req) => req.authSession?.mallId }));
```

- 넘으면 `429 {"error":"RATE_LIMITED","message":"잠시 후 다시 시도해 주세요"}` 와 `Retry-After` 헤더를 돌려줍니다.
- 서버 메모리에 저장하고, 지난 기록은 자동으로 지웁니다. 서버를 여러 대 띄우면 서버마다 따로 셉니다.
- `keyFn` 에 쿼리스트링처럼 요청자가 마음대로 바꿀 수 있는 값을 쓰면 한도를 피할 수 있습니다.
- IPv6 는 한 사람이 주소를 바꿔 가며 피하지 못하도록 /64 대역 단위로 셉니다.

---

## 7. 서명 토큰과 세션 쿠키

**무엇을 막나**
- 세션 토큰의 내용을 고치거나(위조), 다른 키로 만들거나, 만료된 토큰을 다시 쓰는 것을 막습니다.
- **용도가 다른 토큰을 바꿔 쓰는 것**을 막습니다. 예를 들어 누구나 받을 수 있는 OAuth state 토큰을 세션 토큰으로 넣어 남의 쇼핑몰로 로그인하는 공격입니다.

**어떻게 쓰나**

```ts
type Session = { mallId: string; userId?: string; readOnly?: boolean };

// SESSION_SECRET 을 requireSecret 으로 검사합니다 (운영에서 약하면 서버가 안 뜸).
export const session = createSessionKit<Session>({
  cookieName: "__Host-rs_session",
  ttlSeconds: 12 * 60 * 60,
  sameSite: "none",                                  // 카페24 관리자 iframe 안에서 쓰는 경우
  secure: process.env.NODE_ENV === "production",     // 로컬 http 에서는 false
});

// 로그인
session.setSessionCookie(res, session.createSessionToken({ mallId }));

// 요청마다 확인 (쿠키 또는 Authorization: Bearer)
const me = session.verifySessionToken(session.readSessionToken(req)); // 실패하면 null

// 로그아웃
session.clearSessionCookie(res);

// 다른 용도 토큰 (OAuth state 등) — 용도 이름이 다르면 서로 통하지 않습니다.
const state = session.sign({ mallId, nonce }, "oauth_state", 600);
const parsed = session.verify<{ mallId: string; nonce: string }>(state, "oauth_state");
```

- 토큰 형식: `base64url(JSON {v, p(용도), d(데이터), iat, exp}).base64url(HMAC-SHA256)`
- 위조·다른 키·다른 용도·만료·형식 오류는 모두 `null` 입니다.
- 쿠키는 항상 `HttpOnly` 이고, 기본값은 `SameSite=Lax; Secure` 입니다. `sameSite: "none"` 인데 `secure: false` 면 `Lax` 로 낮춥니다.
- `partitioned: true` 로 iframe 쿠키에 `Partitioned` 속성을 붙일 수 있습니다.
- `readSessionToken` 은 `Authorization: Bearer` 를 먼저 봅니다 (서드파티 쿠키를 막는 Safari 대비). `allowBearer: false` 로 끌 수 있습니다.
- 키를 직접 넘기는 저수준 함수: `createSignedToken(payload, { secret, purpose, ttlSeconds })`, `verifySignedToken(token, { secret, purpose })`.

---

## 예시: 리뷰에코에 한꺼번에 적용하기

```ts
import express from "express";
import { securityHeaders, csrfGuard, rateLimit, requireSecret, assertDistinctSecrets } from "codiet-secure-kit";

requireSecret("SESSION_SECRET");
requireSecret("TOKEN_ENCRYPTION_KEY");
assertDistinctSecrets(["SESSION_SECRET", "TOKEN_ENCRYPTION_KEY", "CAFE24_CLIENT_SECRET"]);

const app = express();
app.set("trust proxy", 1);

// 관리자 화면·API 에만 (위젯 /widget, 공개 API /api/public, 웹훅 /webhooks 는 제외)
const PUBLIC = /^\/(widget|api\/public|webhooks)(\/|$)/;
const adminOnly = (mw: express.RequestHandler): express.RequestHandler =>
  (req, res, next) => (PUBLIC.test(req.path) ? next() : mw(req, res, next));

app.use(adminOnly(securityHeaders({ frameAncestors: ["https://*.cafe24.com"] })));
app.use(adminOnly(csrfGuard({ allowedOrigins: ["https://reviewecho.kr"], allowedPatterns: ["https://*.cafe24.com"] })));

// 공개 API 는 횟수 제한만
app.use("/api/public", rateLimit({ windowMs: 60_000, max: 120 }));
```

---

## 개발

```bash
npm install     # npm 10 에서 vitest 설치 오류가 나면: npx npm@11 install
npm test        # vitest
npm run build   # dist/ 생성
```

- `src/` 를 고치면 **반드시 `npm run build` 후 `dist/` 도 함께 커밋**하세요. 설치하는 쪽은 `dist/` 만 씁니다.
- 새 버전을 낼 때는 `package.json` 의 `version` 을 올리고 같은 이름의 태그(`v1.1.0` 등)를 붙입니다.
