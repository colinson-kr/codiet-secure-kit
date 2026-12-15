import { lookup as dnsLookup } from "node:dns";
import type { LookupAddress, LookupOptions } from "node:dns";
import { BlockList, isIP } from "node:net";
import { Agent, fetch as undiciFetch, type RequestInit, type Response } from "undici";

/**
 * 서버가 사용자가 넘긴 URL 로 요청을 보낼 때, 내부망·클라우드 메타데이터(169.254.169.254) 등을
 * 대신 찔러 보게 만드는 SSRF 공격을 막기 위한 도구입니다.
 */

export type UnsafeUrlReason = "INVALID_URL" | "NOT_HTTPS" | "BLOCKED_HOSTNAME" | "DNS_FAILED" | "PRIVATE_ADDRESS";

export class UnsafeUrlError extends Error {
  readonly reason: UnsafeUrlReason;
  readonly url: string;

  constructor(reason: UnsafeUrlReason, url: string, message: string) {
    super(`안전하지 않은 URL (${reason}): ${message}`);
    this.name = "UnsafeUrlError";
    this.reason = reason;
    this.url = url;
  }
}

/** dns.lookup(hostname, { all: true }) 와 같은 동작을 하는 함수 (테스트에서 바꿔 끼우기용). */
export type LookupAllFn = (hostname: string) => Promise<LookupAddress[]>;

export interface AssertPublicHttpsUrlOptions {
  lookup?: LookupAllFn;
}

const defaultLookupAll: LookupAllFn = (hostname) =>
  new Promise((resolve, reject) => {
    dnsLookup(hostname, { all: true, verbatim: true }, (err, addresses) => (err ? reject(err) : resolve(addresses)));
  });

// 공인 인터넷이 아닌 주소 대역. IPv4-mapped IPv6(::ffff:127.0.0.1)도 BlockList 가 IPv4 규칙으로 함께 검사합니다.
const PRIVATE_RANGES: ReadonlyArray<readonly [string, number, "ipv4" | "ipv6"]> = [
  ["0.0.0.0", 8, "ipv4"], // "이 네트워크" (0.0.0.0 은 로컬호스트로 연결되기도 함)
  ["10.0.0.0", 8, "ipv4"], // 사설망
  ["100.64.0.0", 10, "ipv4"], // 통신사 NAT (CGNAT)
  ["127.0.0.0", 8, "ipv4"], // 루프백
  ["169.254.0.0", 16, "ipv4"], // 링크 로컬, 클라우드 메타데이터 169.254.169.254
  ["172.16.0.0", 12, "ipv4"], // 사설망
  ["192.168.0.0", 16, "ipv4"], // 사설망
  ["224.0.0.0", 3, "ipv4"], // 멀티캐스트·예약·브로드캐스트 (224.0.0.0 ~ 255.255.255.255)
  ["::", 128, "ipv6"], // 미지정 주소
  ["::1", 128, "ipv6"], // 루프백
  ["fc00::", 7, "ipv6"], // 고유 로컬 (사설망)
  ["fe80::", 10, "ipv6"], // 링크 로컬
  ["ff00::", 8, "ipv6"], // 멀티캐스트
];

const privateBlockList = new BlockList();
for (const [network, prefix, family] of PRIVATE_RANGES) {
  privateBlockList.addSubnet(network, prefix, family);
}

/** IP 문자열이 사설·내부·예약 주소면 true. IP 가 아닌 값도 안전하게 true(차단)로 봅니다. */
export function isPrivateAddress(ip: string): boolean {
  const version = isIP(ip);
  if (version === 0) return true;
  return privateBlockList.check(ip, version === 4 ? "ipv4" : "ipv6");
}

function isBlockedHostname(hostname: string): boolean {
  return (
    hostname === "localhost" ||
    hostname.endsWith(".localhost") ||
    hostname === "local" ||
    hostname.endsWith(".local") ||
    hostname === "internal" ||
    hostname.endsWith(".internal")
  );
}

function assertAddressesPublic(url: string, hostname: string, addresses: readonly LookupAddress[]): void {
  if (addresses.length === 0) {
    throw new UnsafeUrlError("DNS_FAILED", url, `${hostname} 의 주소를 찾을 수 없습니다.`);
  }
  const blocked = addresses.find((a) => isPrivateAddress(a.address));
  if (blocked) {
    throw new UnsafeUrlError(
      "PRIVATE_ADDRESS",
      url,
      `${hostname} 이(가) 사설·내부 주소 ${blocked.address} 로 연결됩니다.`,
    );
  }
}

/**
 * URL 이 https 이고, 호스트가 공인 IP 로만 해석될 때 URL 객체를 돌려줍니다. 아니면 UnsafeUrlError 를 던집니다.
 *
 * 주의: 검사 후 직접 요청을 보내면, 그 사이에 DNS 응답이 내부 IP 로 바뀌는 DNS 리바인딩에 뚫릴 수 있습니다.
 * 실제 요청은 연결 시점에 다시 검사하는 safeFetch 로 보내세요.
 */
export async function assertPublicHttpsUrl(input: string | URL, options: AssertPublicHttpsUrlOptions = {}): Promise<URL> {
  const raw = String(input);

  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new UnsafeUrlError("INVALID_URL", raw, "URL 형식이 아닙니다.");
  }

  if (url.protocol !== "https:") {
    throw new UnsafeUrlError("NOT_HTTPS", raw, `https 만 허용합니다 (받은 값: ${url.protocol}).`);
  }

  // URL 은 호스트를 소문자·퓨니코드로, 2130706433 같은 숫자 IP 도 127.0.0.1 로 정규화합니다.
  // IPv6 는 [::1] 처럼 대괄호가 붙고, "localhost." 처럼 끝에 점이 붙을 수 있어 떼어냅니다.
  const hostname = url.hostname.replace(/^\[|\]$/g, "").replace(/\.+$/, "");

  if (!hostname || isBlockedHostname(hostname)) {
    throw new UnsafeUrlError("BLOCKED_HOSTNAME", raw, `내부용 호스트 이름은 허용하지 않습니다: ${hostname || "(빈 값)"}`);
  }

  if (isIP(hostname)) {
    assertAddressesPublic(raw, hostname, [{ address: hostname, family: isIP(hostname) }]);
    return url;
  }

  let addresses: LookupAddress[];
  try {
    addresses = await (options.lookup ?? defaultLookupAll)(hostname);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException | undefined)?.code ?? String(err);
    throw new UnsafeUrlError("DNS_FAILED", raw, `${hostname} 의 DNS 조회에 실패했습니다 (${code}).`);
  }

  assertAddressesPublic(raw, hostname, addresses);
  return url;
}

type LookupCallback = (err: NodeJS.ErrnoException | null, address: string | LookupAddress[], family?: number) => void;

/**
 * 소켓을 열 때 실제로 연결할 IP 를 다시 검사하는 lookup. 검사와 연결이 같은 DNS 응답을 쓰므로
 * DNS 리바인딩(검사 때는 공인 IP, 연결 때는 내부 IP)을 막습니다.
 */
export function createGuardedLookup(lookupAll: LookupAllFn = defaultLookupAll) {
  return (hostname: string, options: LookupOptions, callback: LookupCallback): void => {
    lookupAll(hostname)
      .then((all) => {
        const family = options.family === 4 || options.family === "IPv4" ? 4 : options.family === 6 || options.family === "IPv6" ? 6 : 0;
        const addresses = family ? all.filter((a) => a.family === family) : all;
        assertAddressesPublic(`https://${hostname}`, hostname, addresses);
        if (options.all) callback(null, addresses);
        else callback(null, addresses[0]!.address, addresses[0]!.family);
      })
      .catch((err: NodeJS.ErrnoException) => callback(err, "", 0));
  };
}

const guardedAgent = new Agent({
  connect: { lookup: createGuardedLookup() as never },
});

export type SafeFetchInit = Omit<RequestInit, "redirect" | "dispatcher">;

/**
 * assertPublicHttpsUrl 로 URL 을 검사한 뒤 요청을 보냅니다.
 *
 * - 리다이렉트는 따라가지 않습니다. 3xx 응답을 그대로 돌려주므로 Location 으로 다시 요청하려면
 *   그 주소로 safeFetch 를 다시 호출하세요 (그래야 새 주소도 검사됩니다).
 * - 연결 시점에 IP 를 다시 검사해 DNS 리바인딩도 막습니다.
 * - 시간 제한은 기본으로 걸려 있지 않습니다. 필요하면 { signal: AbortSignal.timeout(5000) } 를 넘기세요.
 */
export async function safeFetch(input: string | URL, init: SafeFetchInit = {}): Promise<Response> {
  const url = await assertPublicHttpsUrl(input);
  return undiciFetch(url, { ...init, redirect: "manual", dispatcher: guardedAgent });
}
