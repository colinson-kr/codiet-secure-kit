"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.escapeHtml = escapeHtml;
const HTML_ESCAPES = {
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
};
const HTML_ESCAPE_PATTERN = /[&<>"']/g;
/**
 * 서버에서 HTML 을 문자열로 조립할 때, 사용자 입력 등 값을 안전한 텍스트로 바꿉니다 (XSS 방지).
 *
 * - & < > " ' 다섯 글자를 HTML 엔티티로 바꿉니다.
 * - null / undefined 는 빈 문자열, 그 밖의 값(숫자 등)은 String() 으로 바꾼 뒤 이스케이프합니다.
 *
 * 태그 사이 텍스트와 따옴표로 감싼 속성값(`<a title="${escapeHtml(v)}">`)에 쓰세요.
 * 따옴표 없는 속성값, <script>/<style> 안, href·src 의 URL(javascript: 등)은 이 함수만으로 안전하지 않습니다.
 */
function escapeHtml(value) {
    if (value === null || value === undefined)
        return "";
    return String(value).replace(HTML_ESCAPE_PATTERN, (ch) => HTML_ESCAPES[ch]);
}
