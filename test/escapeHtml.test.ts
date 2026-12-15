import { describe, expect, it } from "vitest";
import { escapeHtml } from "../src";

describe("escapeHtml", () => {
  it("<script>alert(1)</script> 를 실행되지 않는 글자로만 바꾼다", () => {
    const out = escapeHtml("<script>alert(1)</script>");

    expect(out).toBe("&lt;script&gt;alert(1)&lt;/script&gt;");
    expect(out).not.toContain("<");
    expect(out).not.toContain(">");
  });

  it("큰따옴표와 작은따옴표를 엔티티로 바꾼다", () => {
    expect(escapeHtml(`"hi" 'there'`)).toBe("&quot;hi&quot; &#39;there&#39;");
  });

  it("속성값을 빠져나가는 입력을 막는다", () => {
    const html = `<input value="${escapeHtml('" onfocus="alert(1)')}">`;

    expect(html).toBe('<input value="&quot; onfocus=&quot;alert(1)">');
  });

  it("& 를 먼저 이중 처리 없이 한 번만 바꾼다", () => {
    expect(escapeHtml("a & b &lt;")).toBe("a &amp; b &amp;lt;");
  });

  it("null / undefined 는 빈 문자열로 처리한다", () => {
    expect(escapeHtml(null)).toBe("");
    expect(escapeHtml(undefined)).toBe("");
  });

  it("숫자 등 문자열이 아닌 값도 문자열로 바꾼다", () => {
    expect(escapeHtml(0)).toBe("0");
    expect(escapeHtml(12.5)).toBe("12.5");
    expect(escapeHtml(NaN)).toBe("NaN");
    expect(escapeHtml(false)).toBe("false");
    expect(escapeHtml(10n)).toBe("10");
  });

  it("특수문자가 없으면 그대로 돌려준다", () => {
    expect(escapeHtml("안녕하세요 review")).toBe("안녕하세요 review");
    expect(escapeHtml("")).toBe("");
  });
});
