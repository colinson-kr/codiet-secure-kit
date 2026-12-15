import type { LookupAddress, LookupOptions } from "node:dns";
import { type RequestInit, type Response } from "undici";
/**
 * 서버가 사용자가 넘긴 URL 로 요청을 보낼 때, 내부망·클라우드 메타데이터(169.254.169.254) 등을
 * 대신 찔러 보게 만드는 SSRF 공격을 막기 위한 도구입니다.
 */
export type UnsafeUrlReason = "INVALID_URL" | "NOT_HTTPS" | "BLOCKED_HOSTNAME" | "DNS_FAILED" | "PRIVATE_ADDRESS";
export declare class UnsafeUrlError extends Error {
    readonly reason: UnsafeUrlReason;
    readonly url: string;
    constructor(reason: UnsafeUrlReason, url: string, message: string);
}
/** dns.lookup(hostname, { all: true }) 와 같은 동작을 하는 함수 (테스트에서 바꿔 끼우기용). */
export type LookupAllFn = (hostname: string) => Promise<LookupAddress[]>;
export interface AssertPublicHttpsUrlOptions {
    lookup?: LookupAllFn;
}
/** IP 문자열이 사설·내부·예약 주소면 true. IP 가 아닌 값도 안전하게 true(차단)로 봅니다. */
export declare function isPrivateAddress(ip: string): boolean;
/**
 * URL 이 https 이고, 호스트가 공인 IP 로만 해석될 때 URL 객체를 돌려줍니다. 아니면 UnsafeUrlError 를 던집니다.
 *
 * 주의: 검사 후 직접 요청을 보내면, 그 사이에 DNS 응답이 내부 IP 로 바뀌는 DNS 리바인딩에 뚫릴 수 있습니다.
 * 실제 요청은 연결 시점에 다시 검사하는 safeFetch 로 보내세요.
 */
export declare function assertPublicHttpsUrl(input: string | URL, options?: AssertPublicHttpsUrlOptions): Promise<URL>;
type LookupCallback = (err: NodeJS.ErrnoException | null, address: string | LookupAddress[], family?: number) => void;
/**
 * 소켓을 열 때 실제로 연결할 IP 를 다시 검사하는 lookup. 검사와 연결이 같은 DNS 응답을 쓰므로
 * DNS 리바인딩(검사 때는 공인 IP, 연결 때는 내부 IP)을 막습니다.
 */
export declare function createGuardedLookup(lookupAll?: LookupAllFn): (hostname: string, options: LookupOptions, callback: LookupCallback) => void;
export type SafeFetchInit = Omit<RequestInit, "redirect" | "dispatcher">;
/**
 * assertPublicHttpsUrl 로 URL 을 검사한 뒤 요청을 보냅니다.
 *
 * - 리다이렉트는 따라가지 않습니다. 3xx 응답을 그대로 돌려주므로 Location 으로 다시 요청하려면
 *   그 주소로 safeFetch 를 다시 호출하세요 (그래야 새 주소도 검사됩니다).
 * - 연결 시점에 IP 를 다시 검사해 DNS 리바인딩도 막습니다.
 * - 시간 제한은 기본으로 걸려 있지 않습니다. 필요하면 { signal: AbortSignal.timeout(5000) } 를 넘기세요.
 */
export declare function safeFetch(input: string | URL, init?: SafeFetchInit): Promise<Response>;
export {};
