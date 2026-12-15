import express from "express";
import request from "supertest";
import { describe, expect, it } from "vitest";
import { securityHeaders, type SecurityHeadersOptions } from "../src";

function appWith(options?: SecurityHeadersOptions) {
  const app = express();
  app.use(securityHeaders(options));
  app.get("/", (_req, res) => {
    res.send("ok");
  });
  return app;
}

const CAFE24 = ["https://*.cafe24.com", "https://*.cafe24shop.com"];

describe("securityHeaders", () => {
  it("옵션이 없으면 frame-ancestors 'none' 으로 iframe 을 모두 막는다", async () => {
    const res = await request(appWith()).get("/");

    expect(res.status).toBe(200);
    expect(res.headers["content-security-policy"]).toBe("frame-ancestors 'none'");
  });

  it("빈 배열도 'none' 으로 처리한다", async () => {
    const res = await request(appWith({ frameAncestors: [] })).get("/");

    expect(res.headers["content-security-policy"]).toBe("frame-ancestors 'none'");
  });

  it("카페24 도메인을 넘기면 frame-ancestors 에 해당 도메인이 들어간다", async () => {
    const res = await request(appWith({ frameAncestors: CAFE24 })).get("/");
    const csp = res.headers["content-security-policy"];

    expect(csp).toBe("frame-ancestors https://*.cafe24.com https://*.cafe24shop.com");
    expect(csp).toContain("https://*.cafe24.com");
    expect(csp).not.toContain("'none'");
  });

  it("나머지 기본 보안 헤더를 모두 붙인다", async () => {
    const res = await request(appWith()).get("/");

    expect(res.headers["x-content-type-options"]).toBe("nosniff");
    expect(res.headers["referrer-policy"]).toBe("strict-origin-when-cross-origin");
    expect(res.headers["strict-transport-security"]).toBe("max-age=31536000; includeSubDomains");
    expect(res.headers["permissions-policy"]).toContain("camera=()");
    expect(res.headers["permissions-policy"]).toContain("microphone=()");
    expect(res.headers["permissions-policy"]).toContain("geolocation=()");
  });

  it("다른 지시어나 헤더를 끼워 넣을 수 있는 값은 거부한다", () => {
    expect(() => securityHeaders({ frameAncestors: ["https://a.com; script-src *"] })).toThrow(TypeError);
    expect(() => securityHeaders({ frameAncestors: ["https://a.com\r\nX-Evil: 1"] })).toThrow(TypeError);
    expect(() => securityHeaders({ frameAncestors: ["'unsafe-inline'"] })).toThrow(TypeError);
    expect(() => securityHeaders({ frameAncestors: ["'none'", "https://a.com"] })).toThrow(TypeError);
  });

  it("'self' 키워드를 함께 쓸 수 있다", async () => {
    const res = await request(appWith({ frameAncestors: ["'self'", ...CAFE24] })).get("/");

    expect(res.headers["content-security-policy"]).toBe(
      "frame-ancestors 'self' https://*.cafe24.com https://*.cafe24shop.com",
    );
  });
});
