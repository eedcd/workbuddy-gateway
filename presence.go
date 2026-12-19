package main

import (
	"encoding/json"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
)

// 设备会话上报与心跳。
//
// 官方桌面端在登录后会调用 /v2/plugin/auth/sessions/report 登记设备会话，并按
// 上游返回的 next_heartbeat_seconds 周期调用 /v2/plugin/auth/sessions/heartbeat。
// 网关以前完全不发这两类请求；补上之后，网关与桌面端在同一账号上的会话表现
// 一致，也便于上游把网关会话当作正常客户端维护。开关为 upstream.sessionPresence，
// 省略时默认开启，显式设为 false 关闭。
const (
	sessionReportPath    = "/v2/plugin/auth/sessions/report"
	sessionHeartbeatPath = "/v2/plugin/auth/sessions/heartbeat"

	sessionPresenceTick       = 5 * time.Second
	sessionHeartbeatDefault   = 60 * time.Second
	sessionHeartbeatMin       = 10 * time.Second
	sessionHeartbeatMax       = 3600 * time.Second
	sessionReportRetryBase    = 30 * time.Second
	sessionHeartbeatRetryBase = 60 * time.Second
	sessionPresenceBackoffMax = 300 * time.Second
	sessionDeviceNameDefault  = "Computer"
	sessionReportBody         = "{}"
)

// sessionPresenceEnabled 由 applyRuntimeConfig 写入：未配置时默认开启。
var sessionPresenceEnabled atomic.Bool

// sessionDeviceIDSuffix 是保存网关设备标识的辅助文件名后缀，与凭据文件同目录。
const sessionDeviceIDSuffix = ".session-device.json"

var sessionDeviceIDPattern = regexp.MustCompile(`^[a-z0-9-]{8,64}$`)

type sessionDeviceIdentity struct {
	DeviceID    string `json:"deviceId"`
	DeviceName  string `json:"deviceName"`
	Fingerprint string `json:"fingerprint,omitempty"`
}

// sessionPresenceState 记录一个账号当前的会话上报状态。reported 表示当前
// 设备指纹的上报请求已被上游接受；换账号、换设备指纹时整体重置。
type sessionPresenceState struct {
	fingerprint     string
	deviceID        string
	deviceName      string
	reported        bool
	nextReportAt    time.Time
	nextHeartbeatAt time.Time
	heartbeat       time.Duration
	failures        int
}

var (
	sessionPresenceMu     sync.Mutex
	sessionPresenceStates = map[*Account]*sessionPresenceState{}
)

// sessionHeartbeatData 是心跳接口返回的 data 段。
type sessionHeartbeatData struct {
	NextHeartbeatSeconds *float64 `json:"next_heartbeat_seconds"`
}

// sessionPresenceTarget 是账号池在某一时刻的只读快照。
type sessionPresenceTarget struct {
	acc     *Account
	auth    *StoredAuth
	uid     string
	entID   string
	edition string
	path    string
	profile *upstreamProfile
}

// sessionPresenceLoop 周期检查账号池并发送设备会话上报与心跳。
func sessionPresenceLoop() {
	ticker := time.NewTicker(sessionPresenceTick)
	defer ticker.Stop()
	for now := range ticker.C {
		sessionPresenceRunOnce(now)
	}
}

// sessionPresenceRunOnce 执行一轮检查；测试可直接调用。
func sessionPresenceRunOnce(now time.Time) {
	if !sessionPresenceEnabled.Load() {
		return
	}
	targets := sessionPresenceTargets()
	live := make(map[*Account]bool, len(targets))
	for _, t := range targets {
		live[t.acc] = true
		sessionPresenceAccount(t, now)
	}
	sessionPresenceMu.Lock()
	for acc := range sessionPresenceStates {
		if !live[acc] {
			delete(sessionPresenceStates, acc)
		}
	}
	sessionPresenceMu.Unlock()
}

// sessionPresenceTargets 在锁内拷贝一份账号快照，跳过已停用或登录失效的账号。
func sessionPresenceTargets() []sessionPresenceTarget {
	accountMu.Lock()
	defer accountMu.Unlock()
	list := make([]sessionPresenceTarget, 0, len(accounts))
	for _, acc := range accounts {
		if acc == nil || acc.Auth == nil || acc.Disabled || acc.AuthInvalid {
			continue
		}
		value := *acc.Auth
		prof := profileForEdition(value.Edition)
		uid := acc.UID
		if uid == "" {
			uid = value.Account.UID
		}
		list = append(list, sessionPresenceTarget{
			acc:     acc,
			auth:    &value,
			uid:     uid,
			entID:   value.Account.EnterpriseID,
			edition: value.Edition,
			path:    acc.Path,
			profile: prof,
		})
	}
	return list
}

// sessionPresenceAccount 处理单个账号本轮的上报与心跳。
func sessionPresenceAccount(t sessionPresenceTarget, now time.Time) {
	if strings.TrimSpace(t.auth.Auth.AccessToken) == "" {
		return
	}
	fingerprintPrefix := t.path + "\x00" + t.uid + "\x00" + t.entID + "\x00" + t.edition
	st, state := sessionPresenceEnsureState(t.acc, fingerprintPrefix, t.path, t.uid, t.entID)
	if !state {
		return
	}

	action := ""
	sessionPresenceMu.Lock()
	switch {
	case !st.reported:
		// 上报未被接受前不发心跳，按退避计划重试上报。
		if !now.Before(st.nextReportAt) {
			action = "report"
		}
	case now.Before(st.nextHeartbeatAt):
		action = ""
	default:
		action = "heartbeat"
	}
	if action == "" {
		sessionPresenceMu.Unlock()
		return
	}
	deviceID, deviceName := st.deviceID, st.deviceName
	heartbeat := st.heartbeat
	sessionPresenceMu.Unlock()

	if action == "report" {
		next, ok := sessionPresenceReport(t, deviceID, deviceName, heartbeat)
		sessionPresenceMu.Lock()
		if ok {
			st.reported = true
			st.failures = 0
			st.nextReportAt = time.Time{}
			if next <= 0 {
				next = sessionHeartbeatDefault
			}
			st.heartbeat = next
			st.nextHeartbeatAt = now.Add(next)
		} else {
			st.failures++
			st.nextReportAt = now.Add(sessionPresenceBackoff(sessionReportRetryBase, st.failures))
		}
		sessionPresenceMu.Unlock()
		return
	}

	next, ok := sessionPresenceHeartbeat(t, deviceID, deviceName, heartbeat)
	sessionPresenceMu.Lock()
	if ok {
		st.failures = 0
		st.heartbeat = next
		st.nextHeartbeatAt = now.Add(next)
	} else {
		st.failures++
		base := st.heartbeat
		if base <= 0 {
			base = sessionHeartbeatRetryBase
		}
		delay := base * time.Duration(1<<minInt(st.failures-1, 4))
		if delay > sessionPresenceBackoffMax {
			delay = sessionPresenceBackoffMax
		}
		if delay < sessionHeartbeatMin {
			delay = sessionHeartbeatMin
		}
		st.heartbeat = delay
		st.nextHeartbeatAt = now.Add(delay)
	}
	sessionPresenceMu.Unlock()
}

// sessionPresenceEnsureState 返回账号的会话状态；设备或账号指纹变化时重新
// 生成设备标识并重置上报/心跳计划。
func sessionPresenceEnsureState(acc *Account, fingerprintPrefix, path, uid, entID string) (*sessionPresenceState, bool) {
	sessionPresenceMu.Lock()
	st := sessionPresenceStates[acc]
	sessionPresenceMu.Unlock()

	// 指纹依赖持久化的设备标识，先解析再比较。
	deviceID, deviceName, savedFingerprint := loadSessionDeviceIdentity(path)
	if deviceID == "" {
		deviceID = uuid.NewString()
		deviceName = sessionDeviceNameDefault
		savedFingerprint = ""
	}
	fingerprint := fingerprintPrefix + "\x00" + deviceID + "\x00" + deviceName

	sessionPresenceMu.Lock()
	defer sessionPresenceMu.Unlock()
	if st != nil && st.fingerprint == fingerprint {
		return st, true
	}
	if st == nil {
		st = &sessionPresenceState{}
		sessionPresenceStates[acc] = st
	}
	*st = sessionPresenceState{
		fingerprint: fingerprint,
		deviceID:    deviceID,
		deviceName:  deviceName,
		heartbeat:   sessionHeartbeatDefault,
	}
	if savedFingerprint != "" && savedFingerprint != fingerprint {
		// 账号或站点已切换（同一凭据文件换了账号）：用新指纹重写辅助文件。
		persistSessionDeviceIdentity(path, deviceID, deviceName, fingerprint)
	} else if savedFingerprint == "" {
		persistSessionDeviceIdentity(path, deviceID, deviceName, fingerprint)
	}
	return st, true
}

// loadSessionDeviceIdentity 读取凭据文件旁的设备标识；环境变量
// WORKBUDDY_DEVICE_ID / WORKBUDDY_DEVICE_NAME 可覆盖（与官方客户端一致）。
func loadSessionDeviceIdentity(path string) (deviceID, deviceName, fingerprint string) {
	filePath := path + sessionDeviceIDSuffix
	if raw, err := os.ReadFile(filePath); err == nil {
		var id sessionDeviceIdentity
		if json.Unmarshal(raw, &id) == nil {
			deviceID = strings.TrimSpace(id.DeviceID)
			deviceName = strings.TrimSpace(id.DeviceName)
			fingerprint = strings.TrimSpace(id.Fingerprint)
		}
	}
	if v := strings.TrimSpace(os.Getenv("WORKBUDDY_DEVICE_ID")); sessionDeviceIDPattern.MatchString(v) {
		deviceID = v
	}
	if n := strings.TrimSpace(os.Getenv("WORKBUDDY_DEVICE_NAME")); n != "" {
		deviceName = n
	}
	if deviceName == "" {
		deviceName = sessionDeviceNameDefault
	}
	if deviceID != "" && !sessionDeviceIDPattern.MatchString(deviceID) {
		deviceID = ""
	}
	return deviceID, deviceName, fingerprint
}

func persistSessionDeviceIdentity(path, deviceID, deviceName, fingerprint string) {
	filePath := path + sessionDeviceIDSuffix
	raw, err := json.Marshal(sessionDeviceIdentity{DeviceID: deviceID, DeviceName: deviceName, Fingerprint: fingerprint})
	if err != nil {
		return
	}
	tmp := filePath + ".tmp"
	if err := os.WriteFile(tmp, raw, 0600); err != nil {
		log.Printf("[会话上报] 账号=%s 阶段=保存设备标识 结果=失败 原因=%s", filepath.Base(path), safeDebugError(err))
		return
	}
	if err := os.Rename(tmp, filePath); err != nil {
		_ = os.Remove(tmp)
		log.Printf("[会话上报] 账号=%s 阶段=保存设备标识 结果=失败 原因=%s", filepath.Base(path), safeDebugError(err))
	}
}

// sessionPresenceReport 发送一次设备会话上报，返回下次心跳间隔与上游是否接受
// （2xx）。上报响应里同样带 next_heartbeat_seconds，采纳它才能第一次心跳就按
// 服务端要求的节奏走；否则只能退回固定的默认间隔，形成机器特征。
func sessionPresenceReport(t sessionPresenceTarget, deviceID, deviceName string, current time.Duration) (time.Duration, bool) {
	next := current
	if next <= 0 {
		next = sessionHeartbeatDefault
	}
	ok := sessionPresenceCall(t, deviceID, deviceName, sessionReportPath, "上报", func(data json.RawMessage) bool {
		next = parseSessionHeartbeatInterval(data, next)
		return true
	})
	return next, ok
}

// sessionPresenceHeartbeat 发送一次心跳，并按响应里的 next_heartbeat_seconds
// 计算下次心跳间隔。
func sessionPresenceHeartbeat(t sessionPresenceTarget, deviceID, deviceName string, current time.Duration) (time.Duration, bool) {
	next := current
	if next <= 0 {
		next = sessionHeartbeatDefault
	}
	ok := sessionPresenceCall(t, deviceID, deviceName, sessionHeartbeatPath, "心跳", func(data json.RawMessage) bool {
		next = parseSessionHeartbeatInterval(data, next)
		return true
	})
	return next, ok
}

// sessionPresenceCall 调用会话接口。401/403 时先走强制续期验证：续期成功则
// 用新令牌立刻重试一次；刷新接口明确拒绝时账号会被标记为登录失效。
func sessionPresenceCall(t sessionPresenceTarget, deviceID, deviceName, endpoint, label string, onData func(json.RawMessage) bool) bool {
	for attempt := 0; attempt < 2; attempt++ {
		auth, prof := sessionPresenceAuthSnapshot(t.acc)
		if auth == nil || prof == nil {
			return false
		}
		data, status, err := postSessionPresence(auth, prof, deviceID, deviceName, endpoint)
		if err == nil && status >= 200 && status < 300 {
			onData(data)
			if attempt == 0 {
				log.Printf("[会话%s] 账号=%s 结果=成功 HTTP=%d", label, filepath.Base(t.path), status)
			}
			return true
		}
		if status == http.StatusUnauthorized || status == http.StatusForbidden {
			outcome := healAccountAfterAuthReject(t.acc, status, newTraceID())
			log.Printf("[会话%s] 账号=%s HTTP=%d 阶段=鉴权 结果=%s", label, filepath.Base(t.path), status, authHealOutcomeLabel(outcome))
			if outcome == authHealRefreshed && attempt == 0 {
				continue
			}
			return false
		}
		log.Printf("[会话%s] 账号=%s HTTP=%d 结果=失败 原因=%s", label, filepath.Base(t.path), status, safeDebugError(err))
		return false
	}
	return false
}

// sessionPresenceAuthSnapshot 在锁内取当前账号的凭据与站点参数。
func sessionPresenceAuthSnapshot(acc *Account) (*StoredAuth, *upstreamProfile) {
	accountMu.Lock()
	defer accountMu.Unlock()
	if acc == nil || acc.Auth == nil || acc.Disabled || acc.AuthInvalid {
		return nil, nil
	}
	value := *acc.Auth
	return &value, profileForEdition(value.Edition)
}

// postSessionPresence 发送会话接口请求。设备身份只放在请求头与本地辅助文件里。
func postSessionPresence(auth *StoredAuth, prof *upstreamProfile, deviceID, deviceName, endpoint string) (json.RawMessage, int, error) {
	headers := func(r *http.Request) {
		commonHeaders(r, prof)
		r.Header.Set("Authorization", "Bearer "+strings.TrimSpace(auth.Auth.AccessToken))
		if d := strings.TrimSpace(auth.Auth.Domain); d != "" {
			r.Header.Set("X-Domain", d)
		}
		r.Header.Set("X-Device-Id", deviceID)
		r.Header.Set("X-Channel-Device-Id", deviceID)
		r.Header.Set("X-Device-Name", encodeDeviceNameHeader(deviceName))
	}
	return doJSON(cfg.HttpClient, http.MethodPost, prof.Base+endpoint, headers, strings.NewReader(sessionReportBody))
}

// encodeDeviceNameHeader 与官方客户端一致：按字符截断到 64 个字符后做 URI 编码。
func encodeDeviceNameHeader(name string) string {
	runes := []rune(name)
	if len(runes) > 64 {
		name = string(runes[:64])
	}
	return strings.ReplaceAll(url.QueryEscape(name), "+", "%20")
}

// parseSessionHeartbeatInterval 解析心跳响应里的 next_heartbeat_seconds 并夹到
// [10s, 3600s]；字段缺失或无法解析时沿用 fallback。
func parseSessionHeartbeatInterval(data json.RawMessage, fallback time.Duration) time.Duration {
	var hb sessionHeartbeatData
	if err := json.Unmarshal(data, &hb); err != nil || hb.NextHeartbeatSeconds == nil {
		return fallback
	}
	if *hb.NextHeartbeatSeconds <= 0 {
		return fallback
	}
	next := time.Duration(*hb.NextHeartbeatSeconds * float64(time.Second))
	if next < sessionHeartbeatMin {
		next = sessionHeartbeatMin
	}
	if next > sessionHeartbeatMax {
		next = sessionHeartbeatMax
	}
	return next
}

// sessionPresenceBackoff 返回第 failures 次连续失败后的重试间隔。
func sessionPresenceBackoff(base time.Duration, failures int) time.Duration {
	if failures < 1 {
		failures = 1
	}
	delay := base * time.Duration(1<<minInt(failures-1, 4))
	if delay > sessionPresenceBackoffMax {
		delay = sessionPresenceBackoffMax
	}
	return delay
}

// authHealOutcomeLabel 把自愈结果转成日志里的简短中文标签。
func authHealOutcomeLabel(outcome authHealOutcome) string {
	switch outcome {
	case authHealRefreshed:
		return "续期成功并已重试"
	case authHealRefreshRejected:
		return "刷新接口确认登录失效"
	case authHealNoRefreshToken:
		return "缺少刷新令牌，未确认登录失效"
	case authHealThrottled:
		return "节流跳过，未确认登录失效"
	case authHealRefreshTransient:
		return "续期临时失败，未确认登录失效"
	default:
		return "未尝试续期，未确认登录失效"
	}
}
