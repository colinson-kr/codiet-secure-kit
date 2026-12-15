import type { LookupAddress } from "node:dns";
import { beforeEach, describe, expect, it, vi } from "vitest";

const fetchMock = vi.hoisted(() => vi.fn());
vi.mock("undici", async (importOriginal) => {
  const actual = await importOriginal<typeof import("undici")>();
  return { ...actual, fetch: fetchMock };
});

import { assertPublicHttpsUrl, isPrivateAddress, safeFetch, UnsafeUrlError } from "../src";
import { createGuardedLookup } from "../src/ssrf";

/** 테스트용 DNS: 이름별로 정해 둔 주소를 돌려줍니다. (샌드박스·CI 에서 실제 DNS 없이도 돌도록) */
function fakeDns(table: Record<string, string[]>) {
  return async (hostname: string): Promise<LookupAddress[]> => {
    const ips = table[hostname];
    if (!ips) throw Object.assign(new Error("not found"), { code: "ENOTFOUND" });
    return ips.map((address) => ({ address, family: address.includes(":") ? 6 : 4 }));
  };
}

const dns = fakeDns({
  "example.com": ["93.184.215.14", "2606:2800:21f:cb07:6820:80da:af6b:8b2c"],
  "rebind.example": ["93.184.215.14", "10.0.0.5"],
  "metadata.example": ["169.254.169.254"],
  "v6-internal.example": ["fd00::1"],
});

async function reasonOf(url: string): Promise<string | undefined> {
  try {
    await assertPublicHttpsUrl(url, { lookup: dns });
    return undefined;
  } catch (err) {
    expect(err).toBeInstanceOf(UnsafeUrlError);
    return (err as UnsafeUrlError).reason;
  }
}

describe("assertPublicHttpsUrl", () => {
  it("https://example.com 은 통과하고 URL 객체를 돌려준다", async () => {
    const url = await assertPublicHttpsUrl("https://example.com/path?q=1", { lookup: dns });
    expect(url.href).toBe("https://example.com/path?q=1");
  });

  it("http:// 는 거부한다", async () => {
    expect(await reasonOf("http://example.com")).toBe("NOT_HTTPS");
    expect(await reasonOf("ftp://example.com")).toBe("NOT_HTTPS");
  });

  it("https://127.0.0.1 은 거부한다 (숫자·16진 표기 우회 포함)", async () => {
    for (const url of ["https://127.0.0.1", "https://127.1.2.3", "https://2130706433", "https://0x7f.0.0.1"]) {
      expect(await reasonOf(url), url).toBe("PRIVATE_ADDRESS");
    }
  });

  it("https://169.254.169.254 (클라우드 메타데이터) 는 거부한다", async () => {
    expect(await reasonOf("https://169.254.169.254/latest/meta-data/")).toBe("PRIVATE_ADDRESS");
  });

  it("https://localhost 와 내부용 이름은 거부한다", async () => {
    for (const url of [
      "https://localhost",
      "https://LOCALHOST.",
      "https://api.localhost",
      "https://printer.local",
      "https://db.internal",
      "https://metadata.google.internal",
    ]) {
      expect(await reasonOf(url), url).toBe("BLOCKED_HOSTNAME");
    }
  });

  it("사설·내부 대역 IP 는 모두 거부한다", async () => {
    for (const url of [
      "https://10.1.2.3",
      "https://172.16.0.1",
      "https://172.31.255.255",
      "https://192.168.0.1",
      "https://0.0.0.0",
      "https://100.64.0.1",
      "https://[::1]",
      "https://[::]",
      "https://[fc00::1]",
      "https://[fd12:3456::1]",
      "https://[fe80::1]",
      "https://[::ffff:127.0.0.1]",
      "https://[::ffff:169.254.169.254]",
    ]) {
      expect(await reasonOf(url), url).toBe("PRIVATE_ADDRESS");
    }
  });

  it("경계 바로 밖의 공인 IP 는 통과한다", async () => {
    for (const url of ["https://172.32.0.1", "https://100.128.0.1", "https://8.8.8.8", "https://[2606:4700::1111]"]) {
      expect(await reasonOf(url), url).toBeUndefined();
    }
  });

  it("DNS 결과 중 하나라도 내부 주소면 거부한다", async () => {
    expect(await reasonOf("https://rebind.example")).toBe("PRIVATE_ADDRESS");
    expect(await reasonOf("https://metadata.example")).toBe("PRIVATE_ADDRESS");
    expect(await reasonOf("https://v6-internal.example")).toBe("PRIVATE_ADDRESS");
  });

  it("DNS 조회 실패와 잘못된 URL 은 이유와 함께 거부한다", async () => {
    expect(await reasonOf("https://no-such-host.example")).toBe("DNS_FAILED");
    expect(await reasonOf("not a url")).toBe("INVALID_URL");
  });

  it("에러 메시지에 이유가 담긴다", async () => {
    await expect(assertPublicHttpsUrl("https://169.254.169.254", { lookup: dns })).rejects.toThrow(
      /PRIVATE_ADDRESS.*169\.254\.169\.254/,
    );
  });
});

describe("isPrivateAddress", () => {
  it("IP 가 아닌 값은 차단 쪽으로 본다", () => {
    expect(isPrivateAddress("example.com")).toBe(true);
    expect(isPrivateAddress("8.8.8.8")).toBe(false);
  });
});

describe("연결 시점 재검사 (DNS 리바인딩 방지)", () => {
  const call = (lookup: ReturnType<typeof createGuardedLookup>, host: string, all: boolean) =>
    new Promise<{ err: Error | null; address: unknown }>((resolve) =>
      lookup(host, { all }, (err, address) => resolve({ err, address })),
    );

  it("공인 주소면 그대로 연결 주소를 넘긴다", async () => {
    const lookup = createGuardedLookup(dns);
    expect((await call(lookup, "example.com", false)).address).toBe("93.184.215.14");
    expect((await call(lookup, "example.com", true)).address).toHaveLength(2);
  });

  it("연결 직전에 내부 주소로 바뀌었으면 연결을 막는다", async () => {
    let first = true;
    const rebinding = async (): Promise<LookupAddress[]> => {
      const address = first ? "93.184.215.14" : "127.0.0.1";
      first = false;
      return [{ address, family: 4 }];
    };
    await assertPublicHttpsUrl("https://rebinding.example", { lookup: rebinding });

    const { err } = await call(createGuardedLookup(rebinding), "rebinding.example", false);
    expect(err).toBeInstanceOf(UnsafeUrlError);
    expect((err as UnsafeUrlError).reason).toBe("PRIVATE_ADDRESS");
  });
});

describe("safeFetch", () => {
  beforeEach(() => fetchMock.mockReset());

  it("거부할 주소면 요청을 보내지 않고 에러를 던진다", async () => {
    for (const url of ["http://example.com", "https://127.0.0.1", "https://169.254.169.254", "https://localhost"]) {
      await expect(safeFetch(url), url).rejects.toBeInstanceOf(UnsafeUrlError);
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("리다이렉트를 따라가지 않도록 redirect: manual 을 강제한다", async () => {
    fetchMock.mockResolvedValue(new Response(null, { status: 302, headers: { location: "https://127.0.0.1" } }));

    // 공인 IP 리터럴이라 DNS 없이도 검사를 통과합니다.
    const res = await safeFetch("https://8.8.8.8/hook", { method: "POST", redirect: "follow" } as never);

    expect(res.status).toBe(302);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, init] = fetchMock.mock.calls[0]!;
    expect(String(url)).toBe("https://8.8.8.8/hook");
    expect(init.redirect).toBe("manual");
    expect(init.method).toBe("POST");
    expect(init.dispatcher).toBeDefined();
  });
});
