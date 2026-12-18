package wsclient

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"syscall"

	"fluxnet/agent/internal/quota"
)

func reachabilityLabel(value string) string {
	switch value {
	case "", "public", "nat":
		return value
	}
	return "unknown"
}

// Only emit fixed categories. Even wrapped errors can contain both socket addresses.
func networkReason(err error) string {
	var maintenance *maintenanceRetryError
	var dns *net.DNSError
	var network net.Error
	switch {
	case err == nil:
		return ""
	case errors.As(err, &maintenance):
		return "maintenance"
	case errors.Is(err, quota.ErrQuotaExceeded):
		return "quota_exceeded"
	case errors.Is(err, quota.ErrQuotaCorrupt):
		return "quota_state_corrupt"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.As(err, &dns):
		return "dns_failure"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &network) && network.Timeout():
		return "timeout"
	case errors.Is(err, syscall.EADDRINUSE):
		return "address_in_use"
	case errors.Is(err, syscall.EACCES):
		return "permission_denied"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection_refused"
	case errors.Is(err, syscall.ECONNRESET), errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "connection_closed"
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH):
		return "unreachable"
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "timeout"):
		return "timeout"
	case strings.Contains(msg, "spki"), strings.Contains(msg, "certificate"):
		return "certificate_error"
	case strings.Contains(msg, "invalid task token"), strings.Contains(msg, "signature verification"):
		return "verification_failed"
	case strings.Contains(msg, "peer address"), strings.Contains(msg, "peer port"), strings.Contains(msg, "peer host"):
		return "peer_address_rejected"
	case strings.Contains(msg, "tls"):
		return "tls_failure"
	}
	return "network_error"
}

// Receipt errors come from the coordinator, not from the local transport.
func receiptReason(message string) string {
	switch message {
	case "unknown task", "forbidden", "idempotency conflict", "task is already terminal or expired",
		"node pair daily limit reached", "invalid receipt", "node or account unavailable",
		"invalid sample_hash hex", "invalid full_hash hex", "invalid sig_a hex", "invalid sig_b hex",
		"sample_hash verification failed", "dual Ed25519 signature verification failed", "invalid transfer duration":
		return message
	}
	return "receipt settlement failed"
}
