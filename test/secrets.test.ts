import { describe, expect, it, vi } from "vitest";
import { assertDistinctSecrets, InsecureSecretError, requireSecret } from "../src";

const STRONG = "q7Rz-Kp2Xv9_mN4bLw8TjY1cHs6Fd3Ge0Ua5"; // 36자 무작위
const STRONG_2 = "Zx81-pQ0aLm_V7cR3nWy5Kt9Bh2Jd6Fs4Ge";

const prod = (vars: Record<string, string>) => ({ NODE_ENV: "production", ...vars });
const dev = (vars: Record<string, string>) => ({ NODE_ENV: "development", ...vars });

describe("requireSecret - 운영(production)", () => {
  it("충분히 길고 무작위인 값은 그대로 돌려준다", () => {
    expect(requireSecret("SESSION_SECRET", { env: prod({ SESSION_SECRET: STRONG }) })).toBe(STRONG);
  });

  it("환경변수가 없으면 에러를 던진다", () => {
    expect(() => requireSecret("SESSION_SECRET", { env: prod({}) })).toThrow(InsecureSecretError);
    expect(() => requireSecret("SESSION_SECRET", { env: prod({ SESSION_SECRET: "   " }) })).toThrow(/값이 없습니다/);
  });

  it("change-me 같은 예시값이면 에러를 던진다", () => {
    for (const value of ["change-me", "CHANGE_ME", "changeme", "secret", "your-secret-here", "change-me-to-a-long-random-string-0000"]) {
      expect(() => requireSecret("JWT_SECRET", { env: prod({ JWT_SECRET: value }) }), value).toThrow(/예시값/);
    }
  });

  it("32자 미만이면 에러를 던진다", () => {
    const short = STRONG.slice(0, 31);
    expect(() => requireSecret("JWT_SECRET", { env: prod({ JWT_SECRET: short }) })).toThrow(/31자로 너무 짧습니다 \(최소 32자\)/);
    expect(requireSecret("JWT_SECRET", { env: prod({ JWT_SECRET: STRONG.slice(0, 32) }) })).toHaveLength(32);
  });

  it("minLength 옵션으로 최소 길이를 바꿀 수 있다", () => {
    expect(() => requireSecret("K", { env: prod({ K: STRONG }), minLength: 64 })).toThrow(/최소 64자/);
  });

  it("같은 문자만 반복한 값도 에러를 던진다", () => {
    expect(() => requireSecret("K", { env: prod({ K: "a".repeat(40) }) })).toThrow(/반복/);
  });

  it("에러 메시지에 비밀값이 들어가지 않는다", () => {
    const leaky = "short-but-real-key";
    try {
      requireSecret("API_KEY", { env: prod({ API_KEY: leaky }) });
      expect.unreachable();
    } catch (err) {
      expect((err as Error).message).toContain("API_KEY");
      expect((err as Error).message).not.toContain(leaky);
      expect((err as InsecureSecretError).secretName).toBe("API_KEY");
    }
  });
});

describe("requireSecret - 개발 환경", () => {
  it("문제가 있어도 에러 없이 경고만 출력한다", () => {
    const warn = vi.fn();
    expect(requireSecret("SESSION_SECRET", { env: dev({ SESSION_SECRET: "change-me" }), warn })).toBe("change-me");
    expect(requireSecret("JWT_SECRET", { env: dev({}), warn })).toBe("");
    expect(warn).toHaveBeenCalledTimes(2);
    expect(warn.mock.calls[0]![0]).toContain("SESSION_SECRET");
  });

  it("NODE_ENV 가 없어도 개발 환경으로 보고 경고만 한다", () => {
    const warn = vi.fn();
    expect(() => requireSecret("K", { env: {}, warn })).not.toThrow();
    expect(warn).toHaveBeenCalledOnce();
  });

  it("문제가 없으면 경고하지 않는다", () => {
    const warn = vi.fn();
    requireSecret("K", { env: dev({ K: STRONG }), warn });
    expect(warn).not.toHaveBeenCalled();
  });
});

describe("assertDistinctSecrets", () => {
  it("같은 값을 쓰는 비밀값이 있으면 경고하고 묶음을 돌려준다", () => {
    const warn = vi.fn();
    const env = { SESSION_SECRET: STRONG, JWT_SECRET: STRONG, CSRF_SECRET: STRONG_2 };

    const dupes = assertDistinctSecrets(["SESSION_SECRET", "JWT_SECRET", "CSRF_SECRET"], { env, warn });

    expect(dupes).toEqual([["SESSION_SECRET", "JWT_SECRET"]]);
    expect(warn).toHaveBeenCalledOnce();
    expect(warn.mock.calls[0]![0]).toContain("SESSION_SECRET, JWT_SECRET");
    expect(warn.mock.calls[0]![0]).not.toContain(STRONG);
  });

  it("모두 다르면 경고하지 않는다", () => {
    const warn = vi.fn();
    expect(assertDistinctSecrets(["A", "B"], { env: { A: STRONG, B: STRONG_2 }, warn })).toEqual([]);
    expect(warn).not.toHaveBeenCalled();
  });

  it("값이 없는 항목과 같은 이름 중복은 무시한다", () => {
    const warn = vi.fn();
    expect(assertDistinctSecrets(["A", "A", "B", "C"], { env: { A: STRONG, B: "", C: undefined }, warn })).toEqual([]);
    expect(warn).not.toHaveBeenCalled();
  });
});
