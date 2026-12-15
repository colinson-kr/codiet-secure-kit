import express, { type Request } from "express";
import request from "supertest";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { rateLimit, type RateLimitOptions } from "../src";

function appWith(options: RateLimitOptions) {
  const app = express();
  app.use(rateLimit(options));
  app.get("/", (_req, res) => {
    res.send("ok");
  });
  return app;
}

beforeEach(() => {
  // Date.now 와 setInterval 만 가짜로 돌립니다 (supertest 의 네트워크 타이머는 그대로).
  vi.useFakeTimers({ toFake: ["Date", "setInterval", "clearInterval"] });
});
afterEach(() => {
  vi.useRealTimers();
});

describe("rateLimit", () => {
  it("한도까지는 통과하고, 넘으면 429 와 안내 메시지", async () => {
    const app = appWith({ windowMs: 60_000, max: 3 });

    for (let i = 0; i < 3; i++) {
      expect((await request(app).get("/")).status).toBe(200);
    }
    const res = await request(app).get("/");
    expect(res.status).toBe(429);
    expect(res.body).toEqual({ error: "RATE_LIMITED", message: "잠시 후 다시 시도해 주세요" });
    expect(res.headers["retry-after"]).toBe("60");
  });

  it("시간이 지나면 다시 통과한다", async () => {
    const app = appWith({ windowMs: 60_000, max: 2 });
    await request(app).get("/");
    await request(app).get("/");
    expect((await request(app).get("/")).status).toBe(429);

    vi.advanceTimersByTime(59_000);
    expect((await request(app).get("/")).status).toBe(429);

    vi.advanceTimersByTime(1_000);
    expect((await request(app).get("/")).status).toBe(200);
  });

  it("남은 횟수를 헤더로 알려준다", async () => {
    const app = appWith({ windowMs: 10_000, max: 5 });
    const res = await request(app).get("/");
    expect(res.headers["ratelimit-limit"]).toBe("5");
    expect(res.headers["ratelimit-remaining"]).toBe("4");
    expect(res.headers["ratelimit-reset"]).toBe("10");
  });

  it("keyFn 으로 쇼핑몰 아이디 기준으로 따로 센다", async () => {
    const app = appWith({ windowMs: 60_000, max: 1, keyFn: (req: Request) => req.query.mall_id as string | undefined });

    expect((await request(app).get("/?mall_id=shopA")).status).toBe(200);
    expect((await request(app).get("/?mall_id=shopA")).status).toBe(429);
    expect((await request(app).get("/?mall_id=shopB")).status).toBe(200); // 다른 쇼핑몰은 별도 한도
  });

  it("keyFn 이 빈 값을 돌려주면 IP 기준으로 센다", async () => {
    const app = appWith({ windowMs: 60_000, max: 1, keyFn: () => "" });
    expect((await request(app).get("/")).status).toBe(200);
    expect((await request(app).get("/")).status).toBe(429);
  });

  it("다른 IP 는 따로 세고, IPv6 는 /64 대역으로 묶어 센다", async () => {
    const app = express();
    app.set("trust proxy", true);
    app.use(rateLimit({ windowMs: 60_000, max: 1 }));
    app.get("/", (_req, res) => {
      res.send("ok");
    });
    const from = (ip: string) => request(app).get("/").set("X-Forwarded-For", ip);

    expect((await from("203.0.113.1")).status).toBe(200);
    expect((await from("203.0.113.2")).status).toBe(200);
    expect((await from("203.0.113.1")).status).toBe(429);

    expect((await from("2001:db8:1:2::1")).status).toBe(200);
    expect((await from("2001:db8:1:2:ffff::9")).status).toBe(429); // 같은 /64
    expect((await from("2001:db8:1:3::1")).status).toBe(200); // 다른 /64
  });

  it("기한이 지난 기록은 자동으로 지워진다", async () => {
    const deleteSpy = vi.spyOn(Map.prototype, "delete");
    const app = appWith({ windowMs: 1_000, max: 1 });
    await request(app).get("/");

    vi.advanceTimersByTime(2_000); // 정리 타이머 실행
    expect(deleteSpy).toHaveBeenCalled();
    deleteSpy.mockRestore();
  });

  it("잘못된 옵션은 시작 시 에러", () => {
    expect(() => rateLimit({ windowMs: 0, max: 1 })).toThrow(TypeError);
    expect(() => rateLimit({ windowMs: 1000, max: 0 })).toThrow(TypeError);
    expect(() => rateLimit({ windowMs: 1000, max: 1.5 })).toThrow(TypeError);
  });
});
