package main

import (
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// withPresenceAccounts 替换全局账号池并开启会话上报，测试结束后恢复。
func withPresenceAccounts(t *testing.T, accs ...*Account) {
	t.Helper()
	accountMu.Lock()
	old := accounts
	accounts = accs
	accountMu.Unlock()
	oldEnabled := sessionPresenceEnabled.Swap(true)
	t.Cleanup(func() {
		accountMu.Lock()
		accounts = old
		accountMu.Unlock()
		sessionPresenceEnabled.Store(oldEnabled)
		sessionPresenceMu.Lock()
		sessionPresenceStates = map[*Account]*sessionPresenceState{}
		sessionPresenceMu.Unlock()
	})
}

func presenceRespond(status int, body string) (*http.Response, error) {
	return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
}

// 会话上报每台设备只发一次，随后按心跳响应里的 next_heartbeat_seconds 周期心跳。
func TestSessionPresenceReportsOnceThenHeartbeats(t *testing.T) {
	chdirTemp(t)
	acc := newTestAccount(t, "access-1", "refresh-1")
	acc.Auth.Auth.Domain = "www.codebuddy.cn"
	withPresenceAccounts(t, acc)

	var mu sync.Mutex
	var paths, auths, deviceIDs, domains []string
	cfg.HttpClient = &http.Client{Transport: retryTransportFunc(func(req *http.Request) (*http.Response, error) {
		mu.Lock()
		paths = append(paths, req.URL.Path)
		auths = append(auths, req.Header.Get("Authorization"))
		deviceIDs = append(deviceIDs, req.Header.Get("X-Device-Id"))
		domains = append(domains, req.Header.Get("X-Domain"))
		mu.Unlock()
		if req.Header.Get("X-Channel-Device-Id") == "" || req.Header.Get("X-Device-Name") == "" {
			t.Errorf("缺少设备头: %v", req.Header)
		}
		switch {
		case strings.HasSuffix(req.URL.Path, "/v2/plugin/auth/sessions/report"):
			return presenceRespond(200, `{"code":0,"data":{}}`)
		case strings.HasSuffix(req.URL.Path, "/v2/plugin/auth/sessions/heartbeat"):
			return presenceRespond(200, `{"code":0,"data":{"next_heartbeat_seconds":120}}`)
		default:
			t.Errorf("非预期路径: %s", req.URL.Path)
			return presenceRespond(404, `{"code":1}`)
		}
	})}

	now := time.Now()
	sessionPresenceRunOnce(now)
	if len(paths) != 1 || paths[0] != "/v2/plugin/auth/sessions/report" {
		t.Fatalf("首轮应只上报一次: %v", paths)
	}
	if auths[0] != "Bearer access-1" || deviceIDs[0] == "" || domains[0] != "www.codebuddy.cn" {
		t.Fatalf("上报请求头不正确: auth=%q device=%q domain=%q", auths[0], deviceIDs[0], domains[0])
	}
	if _, err := os.Stat(acc.Path + sessionDeviceIDSuffix); err != nil {
		t.Fatalf("应保存设备标识: %v", err)
	}

	// 上报成功后要等到约定的心跳时间。
	sessionPresenceRunOnce(now.Add(30 * time.Second))
	if len(paths) != 1 {
		t.Fatalf("未到心跳时间不应发请求: %v", paths)
	}
	sessionPresenceRunOnce(now.Add(61 * time.Second))
	if len(paths) != 2 || paths[1] != "/v2/plugin/auth/sessions/heartbeat" {
		t.Fatalf("到点应发心跳: %v", paths)
	}
	// 心跳返回 120 秒后，在 119 秒内不应重复上报或心跳。
	sessionPresenceRunOnce(now.Add(61*time.Second + 119*time.Second))
	if len(paths) != 2 {
		t.Fatalf("心跳间隔未生效: %v", paths)
	}
}

// 会话接口返回没有任何信号的 HTML 401 时，也要先强制续期验证；续期成功就用
// 新令牌重试并成功，账号不标记登录失效。
func TestSessionPresenceVerifiesBeforeJudgingOn401(t *testing.T) {
	chdirTemp(t)
	acc := newTestAccount(t, "revoked-access", "valid-refresh")
	withPresenceAccounts(t, acc)

	var reportCalls, refreshCalls int
	cfg.HttpClient = &http.Client{Transport: retryTransportFunc(func(req *http.Request) (*http.Response, error) {
		switch {
		case strings.HasSuffix(req.URL.Path, "/v2/plugin/auth/token/refresh"):
			refreshCalls++
			return presenceRespond(200, `{"code":0,"data":{"accessToken":"healed-access","refreshToken":"healed-refresh","expiresIn":3600}}`)
		case strings.HasSuffix(req.URL.Path, "/billing/meter/get-user-resource-summary"):
			return presenceRespond(200, `{"code":0,"data":{"Packages":[]}}`)
		case strings.HasSuffix(req.URL.Path, "/v2/plugin/auth/sessions/report"):
			reportCalls++
			if req.Header.Get("Authorization") == "Bearer healed-access" {
				return presenceRespond(200, `{"code":0,"data":{}}`)
			}
			return presenceRespond(401, "<html><body>401 Authorization Required</body></html>")
		default:
			t.Errorf("非预期路径: %s", req.URL.Path)
			return presenceRespond(404, `{"code":1}`)
		}
	})}

	sessionPresenceRunOnce(time.Now())
	if reportCalls != 2 || refreshCalls != 1 {
		t.Fatalf("report=%d refresh=%d，期望续期一次后重试上报", reportCalls, refreshCalls)
	}
	if acc.Disabled || acc.AuthInvalid {
		t.Fatal("续期成功时不应标记登录失效")
	}
	if acc.Auth.Auth.AccessToken != "healed-access" {
		t.Fatalf("凭据未刷新: %s", acc.Auth.Auth.AccessToken)
	}
}

// 刷新接口临时失败时登录态未获确认：不标记登录失效，只留拒绝记录并退避重试。
func TestSessionPresenceTransientRefreshDoesNotMarkInvalid(t *testing.T) {
	chdirTemp(t)
	acc := newTestAccount(t, "revoked-access", "valid-refresh")
	withPresenceAccounts(t, acc)

	var reportCalls, refreshCalls int
	cfg.HttpClient = &http.Client{Transport: retryTransportFunc(func(req *http.Request) (*http.Response, error) {
		switch {
		case strings.HasSuffix(req.URL.Path, "/v2/plugin/auth/token/refresh"):
			refreshCalls++
			return presenceRespond(500, `{"code":500,"msg":"upstream busy"}`)
		case strings.HasSuffix(req.URL.Path, "/v2/plugin/auth/sessions/report"):
			reportCalls++
			return presenceRespond(401, "<html><body>401 Authorization Required</body></html>")
		default:
			t.Errorf("非预期路径: %s", req.URL.Path)
			return presenceRespond(404, `{"code":1}`)
		}
	})}

	now := time.Now()
	sessionPresenceRunOnce(now)
	sessionPresenceRunOnce(now.Add(time.Second))
	if reportCalls != 1 || refreshCalls != 1 {
		t.Fatalf("report=%d refresh=%d，刷新临时失败后应退避而不是立刻重试", reportCalls, refreshCalls)
	}
	if acc.Disabled || acc.AuthInvalid {
		t.Fatal("刷新接口临时失败不应标记登录失效")
	}
	if acc.LastAuthRejectAt == 0 {
		t.Fatal("应留下上游拒绝记录供续期保活复核")
	}
}
