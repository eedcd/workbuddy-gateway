package main

import (
	"log"
	"path/filepath"
	"time"
)

// 上游以 401/403 拒绝某个账号后，网关的处理顺序是「先验证、再判定」：
//  1. 任何非风控的 401/403 都先强制续期一次（不看响应头或正文是否已声明失效，
//     也不看访问令牌是否临近过期），成功就重试同一账号；
//  2. 只有刷新接口本身也被上游明确拒绝，才把账号标记为登录失效并提醒重新登录；
//  3. 刷新接口临时失败、节流或缺少刷新令牌时，登录态未获确认，不标记失效。
//
// 之前的实现只在响应里已经出现吊销信号时才续期：HTML 形式的 401 不带信号时
// 既不重试也不验证，会话被上游吊销后网关只能一直拿死令牌打上游。
const (
	// authHealReason 强制续期的触发方式。refreshAccountToken 只在
	// reason == "按需续期" 时按令牌有效期跳过，其它取值一律真正请求刷新接口。
	authHealReason = "上游拒绝后强制续期"
	// authHealThrottle 同一账号两次强制续期的间隔，避免上游持续 401 时把刷新
	// 接口打成热点。
	authHealThrottle = 30 * time.Second
)

// authHealOutcome 描述一次「上游 401/403 后强制续期验证」的结果。
type authHealOutcome int

const (
	// authHealNotAttempted 没有请求刷新接口（账号已停用或本轮自愈预算已用完）。
	authHealNotAttempted authHealOutcome = iota
	// authHealThrottled 距上次强制续期过近，本轮节流跳过。
	authHealThrottled
	// authHealNoRefreshToken 账号没有刷新令牌，无法用刷新接口验证登录态。
	authHealNoRefreshToken
	// authHealRefreshed 续期成功、凭据已写回，调用方应重试同一账号。
	authHealRefreshed
	// authHealRefreshTransient 刷新接口临时失败（网络或 5xx），登录态未被确认。
	authHealRefreshTransient
	// authHealRefreshRejected 刷新接口明确拒绝，账号已被标记为登录失效。
	authHealRefreshRejected
)

// noteAccountAuthReject 记录上游最近一次以 401/403 拒绝本账号的时间与状态码。
func noteAccountAuthReject(acc *Account, status int) {
	if acc == nil {
		return
	}
	accountMu.Lock()
	acc.LastAuthRejectAt = time.Now().Unix()
	acc.LastAuthRejectStatus = status
	accountMu.Unlock()
}

// clearAccountAuthReject 在续期成功后清除拒绝记录，让下次拒绝可以立即再自愈。
func clearAccountAuthReject(acc *Account) {
	if acc == nil {
		return
	}
	accountMu.Lock()
	acc.LastAuthRejectAt = 0
	acc.LastAuthRejectStatus = 0
	accountMu.Unlock()
}

// accountNeedingLogin 描述一个需要用户重新登录的账号，用于 /health 与日志提醒。
type accountNeedingLogin struct {
	File     string `json:"file"`
	Nickname string `json:"nickname,omitempty"`
	UID      string `json:"uid,omitempty"`
	Edition  string `json:"edition,omitempty"`
	Reason   string `json:"reason,omitempty"`
	Since    int64  `json:"since,omitempty"`
}

// accountsNeedingLogin 列出当前已被判定登录失效、需要用户重新登录的账号。
// 只读账号池，调用方无需持锁。
func accountsNeedingLogin() []accountNeedingLogin {
	accountMu.Lock()
	defer accountMu.Unlock()
	list := make([]accountNeedingLogin, 0, 1)
	for _, acc := range accounts {
		if acc == nil || !acc.AuthInvalid {
			continue
		}
		entry := accountNeedingLogin{
			File:     filepath.Base(acc.Path),
			Nickname: acc.Nickname,
			UID:      acc.UID,
			Edition:  acc.Edition,
			Reason:   acc.DisabledReason,
		}
		if entry.Nickname == "" && acc.Auth != nil {
			entry.Nickname = acc.Auth.Account.Nickname
		}
		if entry.UID == "" && acc.Auth != nil {
			entry.UID = acc.Auth.Account.UID
		}
		if acc.LastAuthRejectAt > 0 {
			entry.Since = acc.LastAuthRejectAt
		}
		list = append(list, entry)
	}
	return list
}

// logAccountsNeedingLogin 在启动与状态变化后打一条醒目提醒，把「需要重新登录」
// 从沉默的状态位变成日志里能看到的一句话。
func logAccountsNeedingLogin(trace string) {
	list := accountsNeedingLogin()
	if len(list) == 0 {
		return
	}
	for _, item := range list {
		log.Printf("[Auth] traceId=%s 账号=%s 结果=需要重新登录 原因=%s 处理建议=执行 workbuddy-gateway login -auth <凭据文件> 重新扫码，写盘后网关会自动恢复调度",
			trace, item.File, ifEmpty(item.Reason, "上游确认登录态已失效"))
	}
}

// healAccountAfterAuthReject 在上游以 401/403 拒绝后强制续期一次，用刷新接口
// 的结果验证登录态。
//
// 返回 authHealRefreshed 表示续期成功、凭据已写回，调用方应该用同一账号重试本次
// 请求；返回 authHealRefreshRejected 表示刷新接口明确拒绝，账号已被标记为登录
// 失效；其余取值表示登录态未获确认，调用方不应标记失效。
func healAccountAfterAuthReject(acc *Account, status int, trace string) authHealOutcome {
	if acc == nil {
		return authHealNotAttempted
	}
	accountMu.Lock()
	disabled := acc.Disabled
	hasRefresh := acc.Auth != nil && acc.Auth.Auth.RefreshToken != ""
	prevReject := acc.LastAuthRejectAt
	accountMu.Unlock()
	if disabled {
		return authHealNotAttempted
	}
	// 无论能否自愈都要留痕：续期保活据此判断该账号是否还需要重新验证。
	noteAccountAuthReject(acc, status)
	if !hasRefresh {
		log.Printf("[Auth] traceId=%s 账号=%s 阶段=上游拒绝后自愈 HTTP=%d 结果=跳过 原因=缺少刷新令牌，无法自愈 业务影响=登录态未获确认",
			trace, acc.Path, status)
		return authHealNoRefreshToken
	}
	now := time.Now()
	if prevReject > 0 && now.Sub(time.Unix(prevReject, 0)) < authHealThrottle {
		log.Printf("[Auth] traceId=%s 账号=%s 阶段=上游拒绝后自愈 HTTP=%d 结果=节流跳过 距离上次强制续期=%s 阈值=%s 业务影响=本轮不重复请求刷新接口",
			trace, acc.Path, status, now.Sub(time.Unix(prevReject, 0)).Truncate(time.Second), authHealThrottle)
		return authHealThrottled
	}
	log.Printf("[Auth] traceId=%s 账号=%s 阶段=上游拒绝后自愈 HTTP=%d 结果=开始强制续期 说明=不看访问令牌有效期，直接请求刷新接口",
		trace, acc.Path, status)
	if err := refreshAccountToken(acc, authHealReason, trace); err != nil {
		accountMu.Lock()
		invalid := acc.AuthInvalid
		accountMu.Unlock()
		if invalid {
			log.Printf("[Auth] traceId=%s 账号=%s 阶段=上游拒绝后自愈 结果=刷新接口明确拒绝，已标记登录失效 业务影响=需要重新登录",
				trace, acc.Path)
			return authHealRefreshRejected
		}
		log.Printf("[Auth] traceId=%s 账号=%s 阶段=上游拒绝后自愈 结果=续期临时失败 业务影响=登录态未获确认，不标记登录失效 原因=%s",
			trace, acc.Path, safeDebugError(err))
		return authHealRefreshTransient
	}
	clearAccountAuthReject(acc)
	log.Printf("[Auth] traceId=%s 账号=%s 阶段=上游拒绝后自愈 结果=续期成功 业务影响=使用新凭据重试同一账号，不标记登录失效",
		trace, acc.Path)
	return authHealRefreshed
}
