package protocol

import "strings"

// ProbeDiagnostic returns a display-safe reason, including for older stored errors.
// Network and HTTP errors may contain both endpoints, paths and headers.
func ProbeDiagnostic(raw string) string {
	if raw == "" {
		return ""
	}
	msg := strings.ToLower(raw)
	switch {
	case strings.Contains(msg, "timeout"), strings.Contains(msg, "deadline exceeded"), strings.Contains(msg, "连接超时"):
		return "连接超时（请检查防火墙与安全组）"
	case strings.Contains(msg, "refused"), strings.Contains(msg, "连接被拒绝"):
		return "端口连接被拒绝（请确认端口监听与映射）"
	case strings.Contains(msg, "热切换端口失败"):
		return "热切换端口失败（请检查端口占用和权限）"
	case strings.Contains(msg, "port_not_allowed"), strings.Contains(msg, "不在允许范围"):
		return "PORT_NOT_ALLOWED"
	case strings.Contains(msg, "spki mismatch"), strings.Contains(msg, "证书指纹不匹配"):
		return "TLS 证书指纹不匹配"
	case strings.Contains(msg, "signature verification failed"):
		return "probe signature verification failed"
	case strings.Contains(msg, "tls"), strings.Contains(msg, "certificate"):
		return "TLS 连接失败（请检查证书和节点配置）"
	case strings.Contains(msg, "入站失败"):
		return "连续入站失败，已临时降级为 NAT"
	case strings.Contains(msg, "http "):
		return "HTTP 探测响应异常"
	}
	switch raw {
	case "目标地址不符合安全策略", "传统端口探测失败", "传统探测失败（请检查防火墙/端口）",
		"平台已要求 hash_path_v1，请升级 Agent", "NAT 模式（未监听端口）", "invalid node public key":
		return raw
	}
	return "网络探测失败（请检查节点连接和端口）"
}
