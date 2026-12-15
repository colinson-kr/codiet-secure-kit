import express from "express";
import request from "supertest";
import { afterEach, describe, expect, it, vi } from "vitest";
import { createSessionKit, createSignedToken, InsecureSecretError, verifySignedToken } from "../src";

const KEY_A = "q7Rz-Kp2Xv9_mN4bLw8TjY1cHs6Fd3Ge0Ua5";
const KEY_B = "Zx81-pQ0aLm_V7cR3nWy5Kt9Bh2Jd6Fs4Ge";
const sign = (payload: unknown, ttlSeconds = 60, secret = KEY_A, purpose = "session") =>
  createSignedToken(payload, { secret, purpose, ttlSeconds });
const verify = (token: unknown, secret = KEY_A, purpose = "session") =>
  verifySignedToken<{ mallId: string }>(token, { secret, purpose });

afterEach(() => vi.useRealTimers());

describe("createSignedToken / verifySignedToken", () => {
  it("정상 토큰은 payload 를 돌려준다", () => {
    expect(verify(sign({ mallId: "shopA" }))).toEqual({ mallId: "shopA" });
  });

  describe("위조된 토큰은 거부", () => {
    const token = sign({ mallId: "shopA" });
    const [body, sig] = token.split(".") as [string, string];

    it("payload 를 바꾸고 서명은 그대로 둔 토큰", () => {
      const json = JSON.parse(Buffer.from(body, "base64url").toString());
      json.d.mallId = "victim";
      json.exp += 3600;
      const tampered = `${Buffer.from(JSON.stringify(json)).toString("base64url")}.${sig}`;
      expect(verify(tampered)).toBeNull();
    });

    it("서명을 한 글자 바꾼 토큰", () => {
      const flipped = sig[0] === "A" ? "B" : "A";
      expect(verify(`${body}.${flipped}${sig.slice(1)}`)).toBeNull();
    });

    it("서명이 없거나 잘린 토큰, 형식이 틀린 값", () => {
      for (const bad of [body, `${body}.`, `${body}.${sig.slice(0, 10)}`, `${token}.extra`, "", "a.b", null, undefined, 123, {}]) {
        expect(verify(bad)).toBeNull();
      }
    });

    it("서명 없이 만든 (alg:none 류) 토큰", () => {
      const fake = Buffer.from(JSON.stringify({ v: 1, p: "session", d: { mallId: "x" }, iat: 0, exp: 9e9 })).toString("base64url");
      expect(verify(`${fake}.AAAA`)).toBeNull();
    });

    it("지나치게 긴 토큰", () => {
      expect(verify(`${"a".repeat(9000)}.${sig}`)).toBeNull();
    });
  });

  it("만료된 토큰은 거부", () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    const token = sign({ mallId: "shopA" }, 60);
    vi.advanceTimersByTime(59_000);
    expect(verify(token)).not.toBeNull();
    vi.advanceTimersByTime(1_000);
    expect(verify(token)).toBeNull();
  });

  it("다른 키로 만든 토큰은 거부", () => {
    expect(verify(sign({ mallId: "shopA" }, 60, KEY_B))).toBeNull();
  });

  it("다른 용도의 토큰은 거부 (OAuth state 를 세션으로 못 씀)", () => {
    const state = sign({ mallId: "victim", nonce: "n" }, 600, KEY_A, "oauth_state");
    expect(verify(state, KEY_A, "session")).toBeNull();
    expect(verify(state, KEY_A, "oauth_state")).not.toBeNull();
  });

  it("키·용도·유효시간이 비어 있으면 에러", () => {
    expect(() => createSignedToken({}, { secret: "", purpose: "session", ttlSeconds: 60 })).toThrow(TypeError);
    expect(() => createSignedToken({}, { secret: KEY_A, purpose: "", ttlSeconds: 60 })).toThrow(TypeError);
    expect(() => createSignedToken({}, { secret: KEY_A, purpose: "session", ttlSeconds: 0 })).toThrow(TypeError);
  });
});

describe("createSessionKit", () => {
  const env = { NODE_ENV: "production", SESSION_SECRET: KEY_A };
  type Session = { mallId: string; readOnly?: boolean };

  it("비밀값은 requireSecret 으로 받는다 (운영에서 약하면 서버가 안 뜸)", () => {
    expect(() => createSessionKit({ secretOptions: { env: { NODE_ENV: "production", SESSION_SECRET: "change-me" } } })).toThrow(
      InsecureSecretError,
    );
    expect(() => createSessionKit({ secretName: "APP_KEY", secretOptions: { env: { NODE_ENV: "production" } } })).toThrow(/APP_KEY/);
  });

  it("개발 환경에서 키가 없으면 경고 후 임시 무작위 키를 쓴다", () => {
    const warn = vi.fn();
    const kit = createSessionKit<Session>({ secretOptions: { env: {}, warn } });
    expect(warn).toHaveBeenCalled();
    const token = kit.createSessionToken({ mallId: "a" });
    expect(kit.verifySessionToken(token)).toEqual({ mallId: "a" });
    // 빈 키로 서명한 토큰은 통하지 않는다
    expect(kit.verifySessionToken(createSignedToken({ mallId: "a" }, { secret: "x", purpose: "session", ttlSeconds: 60 }))).toBeNull();
  });

  it("세션 토큰과 다른 용도 토큰은 서로 바꿔 쓸 수 없다", () => {
    const kit = createSessionKit<Session>({ secretOptions: { env } });
    const state = kit.sign({ mallId: "victim", nonce: "n" }, "oauth_state", 600);
    expect(kit.verifySessionToken(state)).toBeNull();
    expect(kit.verify(kit.createSessionToken({ mallId: "a" }), "oauth_state")).toBeNull();
    expect(() => kit.sign({ mallId: "x" }, "session", 60)).toThrow(TypeError);
  });

  it("다른 키를 쓰는 서버의 세션 토큰은 거부", () => {
    const kitA = createSessionKit<Session>({ secretOptions: { env } });
    const kitB = createSessionKit<Session>({ secretOptions: { env: { NODE_ENV: "production", SESSION_SECRET: KEY_B } } });
    expect(kitB.verifySessionToken(kitA.createSessionToken({ mallId: "a" }))).toBeNull();
  });

  function appWith(kit: ReturnType<typeof createSessionKit<Session>>) {
    const app = express();
    app.post("/login", (_req, res) => {
      kit.setSessionCookie(res, kit.createSessionToken({ mallId: "shopA" }));
      res.send("ok");
    });
    app.post("/logout", (_req, res) => {
      kit.clearSessionCookie(res);
      res.send("ok");
    });
    app.get("/me", (req, res) => {
      const payload = kit.verifySessionToken(kit.readSessionToken(req));
      if (!payload) {
        res.status(401).end();
        return;
      }
      res.json(payload);
    });
    return app;
  }

  it("기본 쿠키: HttpOnly, Secure, SameSite=Lax, Max-Age", async () => {
    const kit = createSessionKit<Session>({ secretOptions: { env } });
    const res = await request(appWith(kit)).post("/login");
    const cookie = res.headers["set-cookie"]![0]!;
    expect(cookie).toMatch(/^session=[\w-]+\.[\w-]+; /);
    expect(cookie).toContain("HttpOnly");
    expect(cookie).toContain("Secure");
    expect(cookie).toContain("SameSite=Lax");
    expect(cookie).toContain("Max-Age=43200");
    expect(cookie).toContain("Path=/");
  });

  it("iframe 용 SameSite=None 옵션 (Secure 필수, Partitioned 선택)", async () => {
    const kit = createSessionKit<Session>({ secretOptions: { env }, sameSite: "none", partitioned: true, cookieName: "__Host-rs" });
    const cookie = (await request(appWith(kit)).post("/login")).headers["set-cookie"]![0]!;
    expect(cookie).toMatch(/^__Host-rs=/);
    expect(cookie).toContain("SameSite=None");
    expect(cookie).toContain("Secure");
    expect(cookie).toContain("Partitioned");
  });

  it("로컬 http(secure:false)에서는 SameSite=None 을 Lax 로 낮춘다", async () => {
    const kit = createSessionKit<Session>({ secretOptions: { env }, sameSite: "none", secure: false });
    const cookie = (await request(appWith(kit)).post("/login")).headers["set-cookie"]![0]!;
    expect(cookie).toContain("SameSite=Lax");
    expect(cookie).not.toContain("Secure");
  });

  it("쿠키와 Bearer 헤더로 세션을 읽고, 위조 쿠키는 401", async () => {
    const kit = createSessionKit<Session>({ secretOptions: { env } });
    const app = appWith(kit);
    const cookie = (await request(app).post("/login")).headers["set-cookie"]![0]!.split(";")[0]!;

    expect((await request(app).get("/me").set("Cookie", `other=1; ${cookie}`)).body).toEqual({ mallId: "shopA" });

    const token = cookie.split("=")[1]!;
    expect((await request(app).get("/me").set("Authorization", `Bearer ${token}`)).body).toEqual({ mallId: "shopA" });

    expect((await request(app).get("/me").set("Cookie", `${cookie}x`)).status).toBe(401);
    expect((await request(app).get("/me")).status).toBe(401);
  });

  it("allowBearer:false 면 헤더 토큰은 무시한다", async () => {
    const kit = createSessionKit<Session>({ secretOptions: { env }, allowBearer: false });
    const token = kit.createSessionToken({ mallId: "a" });
    expect((await request(appWith(kit)).get("/me").set("Authorization", `Bearer ${token}`)).status).toBe(401);
  });

  it("clearSessionCookie 는 같은 속성으로 Max-Age=0 을 내린다", async () => {
    const kit = createSessionKit<Session>({ secretOptions: { env }, sameSite: "none" });
    const cookie = (await request(appWith(kit)).post("/logout")).headers["set-cookie"]![0]!;
    expect(cookie).toMatch(/^session=; /);
    expect(cookie).toContain("Max-Age=0");
    expect(cookie).toContain("SameSite=None");
    expect(cookie).toContain("Secure");
  });

  it("잘못된 쿠키 설정은 시작 시 에러", () => {
    expect(() => createSessionKit({ secretOptions: { env }, cookieName: "bad name" })).toThrow(TypeError);
    expect(() => createSessionKit({ secretOptions: { env }, cookieName: "__Host-x", secure: false })).toThrow(TypeError);
  });
});
