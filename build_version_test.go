package main

import (
	"strings"
	"testing"
)

func TestResolveVersionUsesInjectedBuildVersion(t *testing.T) {
	original := buildVersion
	t.Cleanup(func() { buildVersion = original })

	buildVersion = "d182ec2"
	if got := resolveVersion(); got != "d182ec2" {
		t.Fatalf("注入构建版本后 resolveVersion() = %q，期望 d182ec2", got)
	}

	// 构建脚本总是传短哈希；即便有人传了带空白的值，展示层也不应带空格。
	buildVersion = "  d182ec2\t"
	if got := resolveVersion(); got != "d182ec2" {
		t.Fatalf("注入值应去掉首尾空白，得到 %q", got)
	}

	for _, blank := range []string{"", "   ", "\t"} {
		buildVersion = blank
		if got := resolveVersion(); got != baseVersion {
			t.Fatalf("未注入构建版本（%q）时应退回 baseVersion，得到 %q", blank, got)
		}
	}
}

func TestBaseVersionRemainsFunctionalBaseline(t *testing.T) {
	// 发行版标签改成提交哈希后，baseVersion 只作为源码直编时的功能基线，
	// 因此它必须存在且是纯数字点分形式，不能反过来伪装成提交哈希。
	if baseVersion == "" {
		t.Fatal("baseVersion 不能为空")
	}
	if strings.ContainsAny(baseVersion, "abcdefghijklmnopqrstuvwxyz") {
		t.Fatalf("baseVersion 不应写成提交哈希形式，得到 %q", baseVersion)
	}
	if !strings.Contains(baseVersion, ".") {
		t.Fatalf("baseVersion 应是点分功能基线，得到 %q", baseVersion)
	}
}
