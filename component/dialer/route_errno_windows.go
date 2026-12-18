package dialer

import "golang.org/x/sys/windows"

const (
	hostUnreachable    = windows.WSAEHOSTUNREACH
	networkUnreachable = windows.WSAENETUNREACH
)
