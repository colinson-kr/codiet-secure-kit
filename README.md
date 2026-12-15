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

## 개발

```bash
npm install
npm test        # vitest
npm run build   # dist/ 생성 — src 를 바꾸면 반드시 빌드 후 dist 도 함께 커밋
```
