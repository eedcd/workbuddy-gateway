package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 上游吊销会话时返回 401 + WWW-Authenticate: invalid_token，正文往往是 HTML 或
// 空，只能靠响应头判定。
func TestIsAuthFailureWithHeaders(t *testing.T) {
	revoked := http.Header{}
	revoked.Set("Www-Authenticate", `Bearer realm="copilot", error="invalid_token", error_description="Session has been revoked, please login again"`)
	other := http.Header{}
	other.Set("Www-Authenticate", `Bearer realm="copilot"`)

	cases := []struct {
		name   string
		status int
		header http.Header
		body   string
		want   bool
	}{
		{"HTML 401 带吊销响应头", 401, revoked, "<html><body>401</body></html>", true},
		{"空正文带吊销响应头", 401, revoked, "", true},
		{"403 带吊销响应头", 403, revoked, "<html>forbidden</html>", true},
		{"无信号响应头", 401, other, "<html>401 Authorization Required</html>", false},
		{"无响应头", 401, nil, "", false},
		{"普通 401 页面不算登录失效", 401, other, "<html>invalid token 12153</html>", false},
		{"JSON 信号仍生效", 401, nil, `{"code":12153,"msg":"invalid_grant"}`, true},
		{"非 401/403 不看响应头", 400, revoked, "", false},
		{"500 不看响应头", 500, revoked, "", false},
		{"2xx 不看响应头", 200, revoked, "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := isAuthFailureWithHeaders(c.status, c.header, c.body); got != c.want {
				t.Fatalf("isAuthFailureWithHeaders(%d, %v, %q) = %v, want %v", c.status, c.header, c.body, got, c.want)
			}
		})
	}
}

// 会话吊销信号在 HTML 正文里也要能识别，但不能把普通的 "invalid token" 页面算进来。
func TestHasSessionRevokedMessage(t *testing.T) {
	for _, tc := range []struct {
		body string
		want bool
	}{
		{`<html>error="invalid_token"</html>`, true},
		{"<html>Session has been revoked</html>", true},
		{"<html>Please login again</html>", true},
		{"<html>invalid token 12153</html>", false},
		{"<html>401 Authorization Required</html>", false},
		{"", false},
	} {
		if got := hasSessionRevokedMessage(tc.body); got != tc.want {
			t.Fatalf("hasSessionRevokedMessage(%q) = %v, want %v", tc.body, got, tc.want)
		}
	}
}

// 上游拒绝后自愈成功：凭据被刷新、拒绝记录清零，调用方可以重试同一账号。
func TestHealAfterAuthRejectRefreshesCredential(t *testing.T) {
	chdirTemp(t)
	refreshTestServer(t, func(int) (int, string) {
		return 200, `{"code":0,"data":{"accessToken":"healed-access","refreshToken":"healed-refresh","expiresIn":3600}}`
	})
	acc := newTestAccount(t, "stale-access", "stale-refresh")
	if got := healAccountAfterAuthReject(acc, http.StatusUnauthorized, "heal-test"); got != authHealRefreshed {
		t.Fatalf("续期应成功，自愈结果=%v，期望 authHealRefreshed", got)
	}
	if acc.Auth.Auth.AccessToken != "healed-access" {
		t.Fatalf("凭据未刷新: %s", acc.Auth.Auth.AccessToken)
	}
	if acc.LastAuthRejectAt != 0 || acc.LastAuthRejectStatus != 0 {
		t.Fatal("自愈成功后应清除上游拒绝记录")
	}
	if acc.Disabled || acc.AuthInvalid {
		t.Fatal("自愈成功不应停用账号")
	}
}

// 续期接口也被上游拒绝时不自愈，并把账号交给调用方按原规则判定。
func TestHealAfterAuthRejectFailsWhenRefreshRejected(t *testing.T) {
	chdirTemp(t)
	refreshTestServer(t, func(int) (int, string) {
		return 401, `{"code":12153,"msg":"invalid_grant: Token is not active"}`
	})
	acc := newTestAccount(t, "access", "refresh")
	if got := healAccountAfterAuthReject(acc, http.StatusUnauthorized, "heal-test"); got != authHealRefreshRejected {
		t.Fatalf("续期被拒时自愈结果=%v，期望 authHealRefreshRejected", got)
	}
	if !acc.AuthInvalid || !acc.Disabled {
		t.Fatal("续期被明确拒绝应标记登录失效")
	}
	if acc.LastAuthRejectAt == 0 {
		t.Fatal("无论能否自愈都应留下上游拒绝记录")
	}
}

// 缺少刷新令牌时无法自愈，但仍要留下记录，让续期保活知道该账号需要重新登录。
func TestHealAfterAuthRejectWithoutRefreshToken(t *testing.T) {
	chdirTemp(t)
	acc := &Account{Path: "no-refresh.json", Auth: &StoredAuth{Edition: "cn", Auth: StoredTokens{AccessToken: "only-access"}}}
	if got := healAccountAfterAuthReject(acc, http.StatusUnauthorized, "heal-test"); got != authHealNoRefreshToken {
		t.Fatalf("缺少刷新令牌时自愈结果=%v，期望 authHealNoRefreshToken", got)
	}
	if acc.LastAuthRejectAt == 0 || acc.LastAuthRejectStatus != http.StatusUnauthorized {
		t.Fatal("缺少刷新令牌也应记录上游拒绝")
	}
}

// 同一账号连续被拒时节流，避免把刷新接口打成热点。
func TestHealAfterAuthRejectThrottles(t *testing.T) {
	chdirTemp(t)
	calls := 0
	refreshTestServer(t, func(int) (int, string) {
		calls++
		return 200, `{"code":0,"data":{"accessToken":"healed","expiresIn":3600}}`
	})
	acc := newTestAccount(t, "access", "refresh")
	acc.LastAuthRejectAt = time.Now().Unix()
	if got := healAccountAfterAuthReject(acc, http.StatusUnauthorized, "heal-test"); got != authHealThrottled {
		t.Fatalf("节流窗口内自愈结果=%v，期望 authHealThrottled", got)
	}
	if calls != 0 {
		t.Fatalf("节流窗口内不应请求刷新接口，实际调用 %d 次", calls)
	}
}

// 上游最近拒绝过登录态的账号，即使刚续期过也要进入启动补跑。
func TestKeepaliveOverdueIncludesAuthRejectedAccount(t *testing.T) {
	now := time.Now()
	acc := &Account{Auth: &StoredAuth{Auth: StoredTokens{LastRefreshTime: now.Unix()}}}
	if isKeepaliveOverdue(acc, now) {
		t.Fatal("刚续期且未被拒绝时不应判定为需要补跑")
	}
	acc.LastAuthRejectAt = now.Unix()
	if !isKeepaliveOverdue(acc, now) {
		t.Fatal("被上游拒绝过登录态的账号应进入补跑")
	}
}

// 登录失效的账号要在 /health 里可见，并给出重新登录指引。
func TestHealthReportsAccountsNeedingLogin(t *testing.T) {
	accountMu.Lock()
	oldAccounts := accounts
	accounts = []*Account{
		{Path: "healthy.json", Nickname: "正常账号", Auth: &StoredAuth{}},
		{Path: "expired.json", Nickname: "失效账号", Disabled: true, AuthInvalid: true,
			DisabledReason: "上游拒绝续期：登录失效，请重新登录", LastAuthRejectAt: 1700000000},
	}
	accountMu.Unlock()
	t.Cleanup(func() {
		accountMu.Lock()
		accounts = oldAccounts
		accountMu.Unlock()
	})

	w := httptest.NewRecorder()
	handleHealth(w, httptest.NewRequest(http.MethodGet, "/health", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("health=%d", w.Code)
	}
	var resp map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp["status"] != "healthy" {
		t.Fatalf("进程健康状态不应因账号失效改变: %v", resp["status"])
	}
	if resp["auth_invalid_count"] != float64(1) {
		t.Fatalf("auth_invalid_count=%v", resp["auth_invalid_count"])
	}
	raw, err := json.Marshal(resp["accounts_needing_login"])
	if err != nil || !strings.Contains(string(raw), "expired.json") {
		t.Fatalf("accounts_needing_login 缺少失效账号: %s", raw)
	}
	if action, _ := resp["action_required"].(string); !strings.Contains(action, "login") {
		t.Fatalf("action_required 未给出重新登录指引: %v", resp["action_required"])
	}
}

// 全部账号可用时不输出重新登录指引，避免干扰正常监控。
func TestHealthOmitsLoginHintWhenAllAccountsUsable(t *testing.T) {
	accountMu.Lock()
	oldAccounts := accounts
	accounts = []*Account{{Path: "healthy.json", Auth: &StoredAuth{}}}
	accountMu.Unlock()
	t.Cleanup(func() {
		accountMu.Lock()
		accounts = oldAccounts
		accountMu.Unlock()
	})

	w := httptest.NewRecorder()
	handleHealth(w, httptest.NewRequest(http.MethodGet, "/health", nil))
	var resp map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp["auth_invalid_count"] != float64(0) {
		t.Fatalf("auth_invalid_count=%v", resp["auth_invalid_count"])
	}
	if _, ok := resp["accounts_needing_login"]; ok {
		t.Fatal("没有失效账号时不应输出 accounts_needing_login")
	}
	if _, ok := resp["action_required"]; ok {
		t.Fatal("没有失效账号时不应输出 action_required")
	}
}

// 凭据写回（重新登录）后必须清掉上游拒绝记录，让账号立刻恢复调度。
func TestReloadClearsAuthRejectRecord(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "workbuddy-test.json")
	oldExplicit, oldFile, oldDir := cfg.AuthExplicit, cfg.AuthFile, cfg.AuthDir
	cfg.AuthExplicit, cfg.AuthFile, cfg.AuthDir = true, path, ""
	t.Cleanup(func() { cfg.AuthExplicit, cfg.AuthFile, cfg.AuthDir = oldExplicit, oldFile, oldDir })

	// 先保存调用前的账号池，再加载本测试的凭据，避免把临时账号残留在全局状态里影响后续用例。
	accountMu.Lock()
	oldAccounts := accounts
	accountMu.Unlock()
	t.Cleanup(func() {
		accountMu.Lock()
		accounts = oldAccounts
		accountMu.Unlock()
	})

	sa := &StoredAuth{Edition: "cn", Auth: StoredTokens{AccessToken: "old", RefreshToken: "old-refresh"}}
	if err := saveAuthTo(path, sa); err != nil {
		t.Fatal(err)
	}
	if err := loadAccounts(); err != nil {
		t.Fatal(err)
	}
	accountMu.Lock()
	acc := accounts[0]
	acc.Disabled = true
	acc.AuthInvalid = true
	acc.DisabledReason = "上游拒绝续期：登录失效，请重新登录"
	acc.LastAuthRejectAt = 1700000000
	acc.LastAuthRejectStatus = 401
	accountMu.Unlock()

	fresh := &StoredAuth{Edition: "cn", Auth: StoredTokens{AccessToken: "new", RefreshToken: "new-refresh"}}
	if err := saveAuthTo(path, fresh); err != nil {
		t.Fatal(err)
	}
	if _, err := reloadAccountsResult("reload-test"); err != nil {
		t.Fatal(err)
	}
	accountMu.Lock()
	got := acc
	accountMu.Unlock()
	if got.Disabled || got.AuthInvalid {
		t.Fatal("凭据写回后应自动恢复调度")
	}
	if got.LastAuthRejectAt != 0 || got.LastAuthRejectStatus != 0 {
		t.Fatal("凭据写回后应清除上游拒绝记录")
	}
	if _, err := os.Stat(markerPath(path)); !os.IsNotExist(err) {
		t.Fatal("凭据写回后应清除失效标记")
	}
}

// 端到端：模型转发遇到「401 + WWW-Authenticate: invalid_token」时先强制续期，
// 续期成功就用新凭据重试同一账号，账号不会被标记登录失效。
func TestModelChatHealsAfterRevokedSessionHeader(t *testing.T) {
	setRecoveryTestConfig(t, true, "official")
	useRecoveryAccount(t)
	acc := accounts[0]
	acc.Path = "workbuddy-heal.json"
	sa := &StoredAuth{Edition: "cn", Auth: StoredTokens{
		AccessToken:  "revoked-access",
		RefreshToken: "valid-refresh",
		ExpiresAt:    time.Now().Add(time.Hour).Unix(),
	}}
	if err := saveAuthTo(acc.Path, sa); err != nil {
		t.Fatal(err)
	}
	acc.Auth = sa
	rrIndex = 0

	var chatCalls, refreshCalls int
	cfg.HttpClient = &http.Client{Transport: retryTransportFunc(func(req *http.Request) (*http.Response, error) {
		respond := func(status int, body string, header http.Header) (*http.Response, error) {
			if header == nil {
				header = make(http.Header)
			}
			return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(body))}, nil
		}
		switch {
		case strings.HasSuffix(req.URL.Path, "/v2/plugin/auth/token/refresh"):
			refreshCalls++
			return respond(http.StatusOK, `{"code":0,"data":{"accessToken":"healed-access","refreshToken":"healed-refresh","expiresIn":3600}}`, nil)
		case strings.HasSuffix(req.URL.Path, "/billing/meter/get-user-resource-summary"):
			return respond(http.StatusOK, `{"code":0,"data":{"Packages":[]}}`, nil)
		default:
			chatCalls++
			if req.Header.Get("Authorization") == "Bearer healed-access" {
				return respond(http.StatusOK, recoverySuccessSSE(), nil)
			}
			revoked := http.Header{}
			revoked.Set("Www-Authenticate", `Bearer realm="copilot", error="invalid_token", error_description="Session has been revoked, please login again"`)
			return respond(http.StatusUnauthorized, "<html><body>401</body></html>", revoked)
		}
	})}

	w := serveRecoveryTest(t, "/v1/chat/completions", false, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("HTTP=%d body=%s", w.Code, w.Body.String())
	}
	if chatCalls != 2 || refreshCalls != 1 {
		t.Fatalf("上游调用 chat=%d refresh=%d，期望续期一次后重试同一账号", chatCalls, refreshCalls)
	}
	if acc.Disabled || acc.AuthInvalid {
		t.Fatal("续期成功时不应把账号标记为登录失效")
	}
	if acc.Auth.Auth.AccessToken != "healed-access" {
		t.Fatalf("凭据未更新: %s", acc.Auth.Auth.AccessToken)
	}
	if _, err := os.Stat(markerPath(acc.Path)); !os.IsNotExist(err) {
		t.Fatal("续期成功时不应写入失效标记")
	}
}

// 端到端：续期也被上游拒绝时才标记登录失效，并留下重新登录提醒。
func TestModelChatMarksInvalidOnlyWhenRefreshRejected(t *testing.T) {
	setRecoveryTestConfig(t, true, "official")
	useRecoveryAccount(t)
	acc := accounts[0]
	acc.Path = "workbuddy-dead.json"
	sa := &StoredAuth{Edition: "cn", Auth: StoredTokens{
		AccessToken:  "revoked-access",
		RefreshToken: "dead-refresh",
		ExpiresAt:    time.Now().Add(time.Hour).Unix(),
	}}
	if err := saveAuthTo(acc.Path, sa); err != nil {
		t.Fatal(err)
	}
	acc.Auth = sa
	rrIndex = 0

	var chatCalls, refreshCalls int
	cfg.HttpClient = &http.Client{Transport: retryTransportFunc(func(req *http.Request) (*http.Response, error) {
		respond := func(status int, body string, header http.Header) (*http.Response, error) {
			if header == nil {
				header = make(http.Header)
			}
			return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(body))}, nil
		}
		switch {
		case strings.HasSuffix(req.URL.Path, "/v2/plugin/auth/token/refresh"):
			refreshCalls++
			return respond(http.StatusUnauthorized, `{"code":12153,"msg":"invalid_grant: refresh token revoked"}`, nil)
		default:
			chatCalls++
			revoked := http.Header{}
			revoked.Set("Www-Authenticate", `Bearer realm="copilot", error="invalid_token"`)
			return respond(http.StatusUnauthorized, "<html><body>401</body></html>", revoked)
		}
	})}

	// 唯一的账号被停用后本请求没有可用账号，网关按 503 no_available_account 返回，
	// 但错误正文必须把「请重新登录」说清楚。
	w := serveRecoveryTest(t, "/v1/chat/completions", false, nil)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("HTTP=%d body=%s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "请重新登录") {
		t.Fatalf("应提示重新登录: %s", w.Body.String())
	}
	if chatCalls != 1 || refreshCalls != 1 {
		t.Fatalf("上游调用 chat=%d refresh=%d，续期被拒后不应继续重试", chatCalls, refreshCalls)
	}
	if !acc.Disabled || !acc.AuthInvalid {
		t.Fatal("续期被上游拒绝时应标记登录失效")
	}
	if _, err := os.Stat(markerPath(acc.Path)); err != nil {
		t.Fatalf("应写入失效标记: %v", err)
	}
}

// 端到端：401 页面既没有正文信号也没有响应头时，仍然先续期验证；续期成功就
// 用新凭据重试同一账号并成功，不把未确认的拒绝记为登录失效。
func TestModelChatVerifiesPlainHTML401BeforeJudging(t *testing.T) {
	setRecoveryTestConfig(t, true, "official")
	useRecoveryAccount(t)
	acc := accounts[0]
	acc.Path = "workbuddy-plain401.json"
	sa := &StoredAuth{Edition: "cn", Auth: StoredTokens{
		AccessToken:  "revoked-access",
		RefreshToken: "valid-refresh",
		ExpiresAt:    time.Now().Add(time.Hour).Unix(),
	}}
	if err := saveAuthTo(acc.Path, sa); err != nil {
		t.Fatal(err)
	}
	acc.Auth = sa
	rrIndex = 0

	var chatCalls, refreshCalls int
	cfg.HttpClient = &http.Client{Transport: retryTransportFunc(func(req *http.Request) (*http.Response, error) {
		respond := func(status int, body string, header http.Header) (*http.Response, error) {
			if header == nil {
				header = make(http.Header)
			}
			return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(body))}, nil
		}
		switch {
		case strings.HasSuffix(req.URL.Path, "/v2/plugin/auth/token/refresh"):
			refreshCalls++
			return respond(http.StatusOK, `{"code":0,"data":{"accessToken":"healed-access","refreshToken":"healed-refresh","expiresIn":3600}}`, nil)
		case strings.HasSuffix(req.URL.Path, "/billing/meter/get-user-resource-summary"):
			return respond(http.StatusOK, `{"code":0,"data":{"Packages":[]}}`, nil)
		default:
			chatCalls++
			if req.Header.Get("Authorization") == "Bearer healed-access" {
				return respond(http.StatusOK, recoverySuccessSSE(), nil)
			}
			return respond(http.StatusUnauthorized, "<html><body>401 Authorization Required</body></html>", nil)
		}
	})}

	w := serveRecoveryTest(t, "/v1/chat/completions", false, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("HTTP=%d body=%s", w.Code, w.Body.String())
	}
	if chatCalls != 2 || refreshCalls != 1 {
		t.Fatalf("上游调用 chat=%d refresh=%d，期望先续期验证再重试同一账号", chatCalls, refreshCalls)
	}
	if acc.Disabled || acc.AuthInvalid {
		t.Fatal("续期成功时不应把账号标记为登录失效")
	}
	if acc.Auth.Auth.AccessToken != "healed-access" {
		t.Fatalf("凭据未更新: %s", acc.Auth.Auth.AccessToken)
	}
}

// 端到端：刷新接口临时失败时登录态未获确认，账号保持可调度，不写失效标记。
func TestModelChatTransientRefreshKeepsAccountSchedulable(t *testing.T) {
	setRecoveryTestConfig(t, true, "official")
	useRecoveryAccount(t)
	acc := accounts[0]
	acc.Path = "workbuddy-transient401.json"
	sa := &StoredAuth{Edition: "cn", Auth: StoredTokens{
		AccessToken:  "revoked-access",
		RefreshToken: "valid-refresh",
		ExpiresAt:    time.Now().Add(time.Hour).Unix(),
	}}
	if err := saveAuthTo(acc.Path, sa); err != nil {
		t.Fatal(err)
	}
	acc.Auth = sa
	rrIndex = 0

	var refreshCalls int
	cfg.HttpClient = &http.Client{Transport: retryTransportFunc(func(req *http.Request) (*http.Response, error) {
		respond := func(status int, body string) (*http.Response, error) {
			return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
		}
		switch {
		case strings.HasSuffix(req.URL.Path, "/v2/plugin/auth/token/refresh"):
			refreshCalls++
			return respond(500, `{"code":500,"msg":"upstream busy"}`)
		default:
			return respond(401, "<html><body>401 Authorization Required</body></html>")
		}
	})}

	w := serveRecoveryTest(t, "/v1/chat/completions", false, nil)
	if w.Code == http.StatusOK {
		t.Fatalf("上游持续 401 时不应返回 200: %s", w.Body.String())
	}
	if refreshCalls != 1 {
		t.Fatalf("refresh=%d，期望先续期验证一次", refreshCalls)
	}
	if acc.Disabled || acc.AuthInvalid {
		t.Fatal("刷新临时失败不应标记登录失效")
	}
	if acc.LastAuthRejectAt == 0 {
		t.Fatal("应留下拒绝记录供续期保活复核")
	}
	if _, err := os.Stat(markerPath(acc.Path)); !os.IsNotExist(err) {
		t.Fatal("未确认登录失效时不应写入失效标记")
	}
}
