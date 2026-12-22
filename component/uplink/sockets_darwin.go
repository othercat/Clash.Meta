package uplink

import (
	"net"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// Capture the last sample on Close for short probes. A single bounded sampler
// also covers long-lived downloads and connections stalled before a response.
type socketMonitor struct {
	mu     sync.Mutex
	active map[*trackedTCP]struct{}
	timer  *time.Timer
}

type trackedTCP struct {
	*net.TCPConn
	p             *Policy
	sent, retrans uint64 // guarded by sockets.mu
}

func (c *trackedTCP) Upstream() any           { return c.TCPConn }
func (c *trackedTCP) ReaderReplaceable() bool { return true }
func (c *trackedTCP) WriterReplaceable() bool { return true }

func (p *Policy) track(conn net.Conn) net.Conn {
	tcp, ok := conn.(*net.TCPConn)
	if !ok {
		return conn
	}
	c := &trackedTCP{TCPConn: tcp, p: p}
	m := &p.sockets
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.active == nil {
		m.active = make(map[*trackedTCP]struct{})
	}
	if len(m.active) < 96 {
		m.active[c] = struct{}{}
		if m.timer == nil {
			m.timer = time.AfterFunc(2*time.Second, p.sampleSockets)
		}
	}
	return c
}

func (c *trackedTCP) delta() (sent, retrans uint64) {
	raw, err := c.SyscallConn()
	if err != nil {
		return
	}
	var info *unix.TCPConnectionInfo
	err = raw.Control(func(fd uintptr) {
		v, e := unix.GetsockoptTCPConnectionInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_CONNECTION_INFO)
		if e == nil {
			info = v
		}
	})
	if err != nil || info == nil {
		return
	}
	if info.Txpackets >= c.sent && info.Txretransmitpackets >= c.retrans {
		sent, retrans = info.Txpackets-c.sent, info.Txretransmitpackets-c.retrans
	}
	c.sent, c.retrans = info.Txpackets, info.Txretransmitpackets
	return
}

func (p *Policy) sampleSockets() {
	m := &p.sockets
	m.mu.Lock()
	if p != Current() || len(m.active) == 0 {
		m.active, m.timer = nil, nil
		m.mu.Unlock()
		return
	}
	var sent, retrans uint64
	for c := range m.active {
		s, r := c.delta()
		sent += s
		retrans += r
	}
	m.timer.Reset(2 * time.Second)
	m.mu.Unlock()
	p.record(time.Now(), sent, retrans)
}

func (c *trackedTCP) Close() error {
	m := &c.p.sockets
	m.mu.Lock()
	delete(m.active, c)
	var sent, retrans uint64
	if c.p == Current() {
		sent, retrans = c.delta()
	}
	m.mu.Unlock()
	err := c.TCPConn.Close()
	c.p.record(time.Now(), sent, retrans)
	return err
}
