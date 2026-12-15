import express from "express";
import request from "supertest";
import { describe, expect, it } from "vitest";
import { csrfGuard, type CsrfGuardOptions } from "../src";

const OPTIONS: CsrfGuardOptions = {
  allowedOrigins: ["https://reviewecho.kr"],
  allowedPatterns: ["https://*.cafe24.com"],
};

function appWith(options: CsrfGuardOptions = OPTIONS) {
  const app = express();
  app.use(csrfGuard(options));
  app.all("/action", (_req, res) => {
    res.status(200).send("ok");
  });
  return app;
}

const app = appWith();
const postFrom = (origin: string) => request(app).post("/action").set("Origin", origin);

describe("csrfGuard", () => {
  describe("안전한 메서드", () => {
    it.each(["get", "head", "options"] as const)("%s 는 Origin 없이도 통과한다", async (method) => {
      const res = await request(app)[method]("/action");
      expect(res.status).toBe(200);
    });
  });

  describe("허용된 출처", () => {
    it("allowedOrigins 에 있는 Origin 은 통과한다", async () => {
      expect((await postFrom("https://reviewecho.kr")).status).toBe(200);
    });

    it("와일드카드 패턴의 하위 도메인은 통과한다", async () => {
      expect((await postFrom("https://myshop.cafe24.com")).status).toBe(200);
      expect((await postFrom("https://a.b.cafe24.com")).status).toBe(200);
      expect((await postFrom("https://MyShop.Cafe24.com")).status).toBe(200);
    });

    it("PUT/PATCH/DELETE 도 같은 규칙으로 통과한다", async () => {
      for (const method of ["put", "patch", "delete"] as const) {
        const res = await request(app)[method]("/action").set("Origin", "https://reviewecho.kr");
        expect(res.status).toBe(200);
      }
    });

    it("Origin 이 없으면 Referer 의 출처로 판단한다", async () => {
      const res = await request(app).post("/action").set("Referer", "https://reviewecho.kr/admin/reviews?id=1");
      expect(res.status).toBe(200);
    });
  });

  describe("거부", () => {
    it("다른 사이트는 403", async () => {
      const res = await postFrom("https://evil.com");
      expect(res.status).toBe(403);
      expect(res.body).toEqual({ error: "CSRF_ORIGIN_REJECTED" });
    });

    it("와일드카드가 가짜 도메인을 통과시키지 않는다", async () => {
      for (const origin of [
        "https://evil-cafe24.com",
        "https://evilcafe24.com",
        "https://cafe24.com.evil.com",
        "https://myshop.cafe24.com.evil.com",
        "https://cafe24.com", // 패턴은 하위 도메인만 허용
        "http://myshop.cafe24.com", // 스킴이 다름
        "https://myshop.cafe24.com:8443", // 포트가 다름
        "https://myshop.cafe24.co",
      ]) {
        expect((await postFrom(origin)).status, origin).toBe(403);
      }
    });

    it("정확한 출처도 스킴·포트·하위 도메인이 다르면 거부한다", async () => {
      for (const origin of [
        "http://reviewecho.kr",
        "https://reviewecho.kr:8443",
        "https://www.reviewecho.kr",
        "https://reviewecho.kr.evil.com",
      ]) {
        expect((await postFrom(origin)).status, origin).toBe(403);
      }
    });

    it("Origin 과 Referer 가 모두 없으면 403", async () => {
      expect((await request(app).post("/action")).status).toBe(403);
    });

    it('Origin: null (샌드박스 iframe 등) 은 Referer 가 허용 주소여도 403', async () => {
      const res = await request(app)
        .post("/action")
        .set("Origin", "null")
        .set("Referer", "https://reviewecho.kr/admin");
      expect(res.status).toBe(403);
    });

    it("Referer 가 다른 사이트거나 URL 이 아니면 403", async () => {
      expect((await request(app).post("/action").set("Referer", "https://evil.com/reviewecho.kr")).status).toBe(403);
      expect((await request(app).post("/action").set("Referer", "not a url")).status).toBe(403);
    });
  });

  describe("옵션 검증", () => {
    it("허용 목록이 비어 있으면 시작 시 에러", () => {
      expect(() => csrfGuard()).toThrow(TypeError);
      expect(() => csrfGuard({ allowedOrigins: [], allowedPatterns: [] })).toThrow(TypeError);
    });

    it("잘못된 패턴은 시작 시 에러", () => {
      for (const bad of ["*.cafe24.com", "https://*", "https://*.com", "https://shop*.cafe24.com", "https://a.*.cafe24.com", "https://*.cafe24.com/path"]) {
        expect(() => csrfGuard({ allowedPatterns: [bad] }), bad).toThrow(TypeError);
      }
    });

    it("잘못된 출처는 시작 시 에러", () => {
      expect(() => csrfGuard({ allowedOrigins: ["reviewecho.kr"] })).toThrow(TypeError);
    });

    it("출처 끝의 / 와 대소문자는 정규화한다", async () => {
      const res = await request(appWith({ allowedOrigins: ["https://ReviewEcho.kr/"] }))
        .post("/action")
        .set("Origin", "https://reviewecho.kr");
      expect(res.status).toBe(200);
    });
  });
});
