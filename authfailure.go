package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
)

// isUpstreamJSONAuthFailure 判断控制类请求（刷新令牌、额度查询等）的失败是否
// 由登录态失效引起。这类请求经 doJSONContext 发出，响应头保存在
// upstreamJSONError.header 里，因此同样能识别 WWW-Authenticate: invalid_token。
func isUpstreamJSONAuthFailure(status int, err error) bool {
	var upstream *upstreamJSONError
	if !errors.As(err, &upstream) {
		return false
	}
	return isAuthFailureWithHeaders(status, upstream.header, string(upstream.body))
}

// isAuthFailure 只识别上游明确返回的凭据失效信号，不按 HTTP 401/403 推断。
func isAuthFailure(status int, body string) bool {
	if status < 200 || status >= 500 {
		return false
	}
	body = strings.TrimSpace(body)
	if body == "" {
		return false
	}
	if body[0] == '<' {
		// 上游吊销会话时返回 HTML 错误页，正文里只有「Session has been revoked」
		// 这类文案；只认带下划线的 invalid_token 与明确的吊销短语，避免把
		// 普通的「invalid token」页面当成登录失效。
		return hasSessionRevokedMessage(body)
	}
	if body[0] != '{' {
		return hasAuthFailureMessage(body, false)
	}
	// 11140 由独立的风控分支处理，同一码也可能表示内容审核或模型限流。
	if parseRestrictionEnvelope([]byte(body)).usesCode() {
		return false
	}
	return authFailureInEnvelope([]byte(body))
}

// isAuthFailureWithHeaders 在 isAuthFailure 的基础上补充响应头判定。
// 上游吊销登录态时返回 401 + WWW-Authenticate:
// Bearer realm="copilot", error="invalid_token",
// error_description="Session has been revoked, please login again"，
// 而响应体往往是 HTML 或空，正文里没有任何可匹配的信号。
func isAuthFailureWithHeaders(status int, header http.Header, body string) bool {
	if isAuthFailure(status, body) {
		return true
	}
	if status != http.StatusUnauthorized && status != http.StatusForbidden {
		return false
	}
	return sessionRevokedHeader(header)
}

// sessionRevokedHeader 判断响应头是否声明了会话已吊销。
func sessionRevokedHeader(header http.Header) bool {
	if header == nil {
		return false
	}
	raw := strings.ToLower(strings.Join(header.Values("Www-Authenticate"), " "))
	if raw == "" {
		return false
	}
	return strings.Contains(raw, "invalid_token") ||
		strings.Contains(raw, "session has been revoked") ||
		strings.Contains(raw, "please login again")
}

// hasSessionRevokedMessage 识别 HTML/纯文本响应体里的会话吊销文案。
// 只匹配不会出现在普通报错页里的写法，保持 isAuthFailure 的保守语义。
func hasSessionRevokedMessage(body string) bool {
	low := strings.ToLower(body)
	return strings.Contains(low, "invalid_token") ||
		strings.Contains(low, "session has been revoked") ||
		strings.Contains(low, "please login again")
}

func authFailureInEnvelope(raw json.RawMessage) bool {
	var envelope struct {
		Code             json.RawMessage `json:"code"`
		Msg              string          `json:"msg"`
		Message          string          `json:"message"`
		Error            json.RawMessage `json:"error"`
		ErrorDescription string          `json:"error_description"`
	}
	if json.Unmarshal(raw, &envelope) != nil {
		var message string
		return json.Unmarshal(raw, &message) == nil && hasAuthFailureMessage(message, false)
	}
	code := string(envelope.Code)
	return code == "12153" || code == `"12153"` ||
		hasAuthFailureMessage(envelope.Msg, true) ||
		hasAuthFailureMessage(envelope.Message, true) ||
		hasAuthFailureMessage(envelope.ErrorDescription, true) ||
		(len(envelope.Error) > 0 && authFailureInEnvelope(envelope.Error))
}

func hasAuthFailureMessage(message string, structured bool) bool {
	message = strings.ToLower(strings.TrimSpace(message))
	for _, signal := range []string{
		"invalid token", "invalid_grant", "token is not active", "refresh token revoked",
		"offline user session not found", "登录已过期", "登录失效", "登录失效，请重新登录", "token 已失效",
	} {
		if message == signal || (structured && strings.Contains(message, signal)) {
			return true
		}
	}
	return false
}
