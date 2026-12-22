//go:build !darwin

package uplink

import "net"

type socketMonitor struct{}

func (*Policy) track(c net.Conn) net.Conn { return c }
