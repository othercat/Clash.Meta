//go:build !windows

package dialer

import "syscall"

const (
	hostUnreachable    = syscall.EHOSTUNREACH
	networkUnreachable = syscall.ENETUNREACH
)
