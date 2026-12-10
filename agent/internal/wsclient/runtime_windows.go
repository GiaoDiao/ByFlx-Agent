//go:build windows

package wsclient

import (
	"syscall"
	"unsafe"
)

var (
	modAdvapi32                  = syscall.NewLazyDLL("advapi32.dll")
	procOpenProcessToken         = modAdvapi32.NewProc("OpenProcessToken")
	procGetTokenInformation      = modAdvapi32.NewProc("GetTokenInformation")
	procAllocateAndInitializeSid = modAdvapi32.NewProc("AllocateAndInitializeSid")
	procCheckTokenMembership     = modAdvapi32.NewProc("CheckTokenMembership")
	procFreeSid                  = modAdvapi32.NewProc("FreeSid")
)

const (
	tokenQuery              = 0x0008
	tokenElevationInfoClass = 20
	securityBuiltinDomain   = 32
	domainAliasRidAdmins    = 544
	securityLocalSystemRid  = 18
)

type sidIdentifierAuthority struct {
	Value [6]byte
}

// IsRunningAsRoot detects whether the Windows process holds elevated Administrator or NT AUTHORITY\SYSTEM privileges (AGENT-09).
func IsRunningAsRoot() bool {
	if isProcessTokenElevated() {
		return true
	}
	if isTokenMemberOfNTAuthority(securityBuiltinDomain, domainAliasRidAdmins) {
		return true
	}
	if isTokenMemberOfNTAuthority(securityLocalSystemRid) {
		return true
	}
	return false
}

func isProcessTokenElevated() bool {
	procHandle, err := syscall.GetCurrentProcess()
	if err != nil {
		return false
	}
	var token syscall.Token
	r1, _, _ := procOpenProcessToken.Call(
		uintptr(procHandle),
		uintptr(tokenQuery),
		uintptr(unsafe.Pointer(&token)),
	)
	if r1 == 0 {
		return false
	}
	defer token.Close()

	var elevation uint32
	var outLen uint32
	r1, _, _ = procGetTokenInformation.Call(
		uintptr(token),
		uintptr(tokenElevationInfoClass),
		uintptr(unsafe.Pointer(&elevation)),
		uintptr(unsafe.Sizeof(elevation)),
		uintptr(unsafe.Pointer(&outLen)),
	)
	return r1 != 0 && elevation != 0
}

func isTokenMemberOfNTAuthority(subAuths ...uint32) bool {
	if len(subAuths) == 0 || len(subAuths) > 8 {
		return false
	}
	var ntAuthority sidIdentifierAuthority
	ntAuthority.Value[5] = 5 // SECURITY_NT_AUTHORITY
	var subs [8]uint32
	copy(subs[:], subAuths)
	var sid uintptr
	r1, _, _ := procAllocateAndInitializeSid.Call(
		uintptr(unsafe.Pointer(&ntAuthority)),
		uintptr(byte(len(subAuths))),
		uintptr(subs[0]),
		uintptr(subs[1]),
		uintptr(subs[2]),
		uintptr(subs[3]),
		uintptr(subs[4]),
		uintptr(subs[5]),
		uintptr(subs[6]),
		uintptr(subs[7]),
		uintptr(unsafe.Pointer(&sid)),
	)
	if r1 == 0 || sid == 0 {
		return false
	}
	defer procFreeSid.Call(sid)

	var isMember int32
	r1, _, _ = procCheckTokenMembership.Call(
		0, // current process impersonation/primary token
		sid,
		uintptr(unsafe.Pointer(&isMember)),
	)
	return r1 != 0 && isMember != 0
}
