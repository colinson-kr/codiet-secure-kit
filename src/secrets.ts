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

export class InsecureSecretError extends Error {
  readonly secretName: string;

  constructor(secretName: string, problem: string) {
    super(`비밀값 ${secretName} 이(가) 안전하지 않습니다: ${problem}`);
    this.name = "InsecureSecretError";
    this.secretName = secretName;
  }
}

const DEFAULT_MIN_LENGTH = 32;

// 영문·숫자만 남기고 소문자로 바꾼 뒤 비교합니다. ("Change_Me", "change-me" → "changeme")
const PLACEHOLDER_EXACT = new Set([
  "changeme",
  "replaceme",
  "secret",
  "password",
  "default",
  "example",
  "sample",
  "test",
  "dev",
  "todo",
  "placeholder",
  "null",
  "undefined",
]);
// 길게 늘려 써도 예시값인 경우 ("change-me-to-a-long-random-string-...")
const PLACEHOLDER_CONTAINS = ["changeme", "replaceme", "yoursecret", "placeholder", "changethis", "insertyour"];

/** 비밀값의 문제를 찾아 설명을 돌려줍니다. 문제가 없으면 null. */
function findProblem(value: string | undefined, minLength: number): string | null {
  if (value === undefined || value.trim() === "") return "값이 없습니다.";

  const normalized = value.toLowerCase().replace(/[^a-z0-9]/g, "");
  if (PLACEHOLDER_EXACT.has(normalized) || PLACEHOLDER_CONTAINS.some((p) => normalized.includes(p))) {
    return '"change-me" 같은 예시값입니다. 무작위 값으로 바꾸세요.';
  }
  if (value.length < minLength) {
    return `${value.length}자로 너무 짧습니다 (최소 ${minLength}자).`;
  }
  // "aaaaaaaa..." 나 "abababab..." 처럼 길이만 채운 값
  if (new Set(value).size < 8) {
    return "같은 문자가 반복된 값입니다. 무작위 값으로 바꾸세요.";
  }
  return null;
}

const HOW_TO_GENERATE = `생성 예: node -e "console.log(require('crypto').randomBytes(32).toString('base64url'))"`;

/**
 * 환경변수 비밀값을 읽어서 돌려줍니다.
 *
 * - NODE_ENV=production 에서 값이 없거나, 예시값이거나, minLength(기본 32) 미만이면 InsecureSecretError 를 던집니다.
 *   (앱 시작 코드에서 호출하면 서버가 아예 뜨지 않습니다.)
 * - 그 밖의 환경에서는 경고만 출력하고 값(없으면 빈 문자열)을 돌려줍니다.
 */
export function requireSecret(name: string, options: RequireSecretOptions = {}): string {
  const env = options.env ?? process.env;
  const warn = options.warn ?? console.warn;
  const minLength = options.minLength ?? DEFAULT_MIN_LENGTH;
  const value = env[name];

  const problem = findProblem(value, minLength);
  if (problem) {
    if (env.NODE_ENV === "production") {
      throw new InsecureSecretError(name, `${problem} ${HOW_TO_GENERATE}`);
    }
    warn(`[codiet-secure-kit] 경고: 비밀값 ${name} 이(가) 안전하지 않습니다: ${problem} 운영(production)에서는 서버가 시작되지 않습니다.`);
  }
  return value ?? "";
}

/**
 * 여러 비밀값 중 같은 값을 쓰는 것이 있으면 경고합니다. (키 하나를 여러 용도로 쓰면 하나가 새는 순간 전부 뚫립니다.)
 * 값이 없는 항목은 건너뜁니다. 같은 값을 쓰는 이름 묶음 목록을 돌려줍니다 (없으면 빈 배열).
 */
export function assertDistinctSecrets(names: readonly string[], options: AssertDistinctSecretsOptions = {}): string[][] {
  const env = options.env ?? process.env;
  const warn = options.warn ?? console.warn;

  const byValue = new Map<string, string[]>();
  for (const name of new Set(names)) {
    const value = env[name];
    if (value === undefined || value === "") continue;
    const group = byValue.get(value);
    if (group) group.push(name);
    else byValue.set(value, [name]);
  }

  const duplicates = [...byValue.values()].filter((group) => group.length > 1);
  for (const group of duplicates) {
    warn(`[codiet-secure-kit] 경고: ${group.join(", ")} 이(가) 같은 비밀값을 쓰고 있습니다. 용도별로 다른 값을 쓰세요.`);
  }
  return duplicates;
}
