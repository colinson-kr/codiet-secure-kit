/**
 * 서버 시작 시 비밀값(세션 키, JWT 키, API 키 등) 환경변수를 검사합니다.
 * 운영에서 약한 키로 서버가 떠서 토큰 위조·세션 탈취가 가능해지는 사고를 막습니다.
 * 에러·경고 메시지에는 비밀값 자체를 절대 넣지 않습니다.
 */
export type Env = Readonly<Record<string, string | undefined>>;
export type WarnFn = (message: string) => void;
export interface RequireSecretOptions {
    /** 최소 길이. 기본 32. */
    minLength?: number;
    /** 읽을 환경변수. 기본 process.env (테스트용). */
    env?: Env;
    /** 개발 환경 경고 출력 함수. 기본 console.warn. */
    warn?: WarnFn;
}
export interface AssertDistinctSecretsOptions {
    env?: Env;
    warn?: WarnFn;
}
export declare class InsecureSecretError extends Error {
    readonly secretName: string;
    constructor(secretName: string, problem: string);
}
/**
 * 환경변수 비밀값을 읽어서 돌려줍니다.
 *
 * - NODE_ENV=production 에서 값이 없거나, 예시값이거나, minLength(기본 32) 미만이면 InsecureSecretError 를 던집니다.
 *   (앱 시작 코드에서 호출하면 서버가 아예 뜨지 않습니다.)
 * - 그 밖의 환경에서는 경고만 출력하고 값(없으면 빈 문자열)을 돌려줍니다.
 */
export declare function requireSecret(name: string, options?: RequireSecretOptions): string;
/**
 * 여러 비밀값 중 같은 값을 쓰는 것이 있으면 경고합니다. (키 하나를 여러 용도로 쓰면 하나가 새는 순간 전부 뚫립니다.)
 * 값이 없는 항목은 건너뜁니다. 같은 값을 쓰는 이름 묶음 목록을 돌려줍니다 (없으면 빈 배열).
 */
export declare function assertDistinctSecrets(names: readonly string[], options?: AssertDistinctSecretsOptions): string[][];
