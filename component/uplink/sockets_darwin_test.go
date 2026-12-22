package uplink

import (
	"io"
	"net"
	"testing"
	"time"
)

func TestReadDarwinCountersOnIsolatedTCP(t *testing.T) {
	p := cellular(t)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.DialTimeout("tcp4", listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	peer, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	_ = peer.SetDeadline(time.Now().Add(2 * time.Second))
	c := p.track(client).(*trackedTCP)
	defer c.Close()
	if _, err = c.Write([]byte("loopback")); err != nil {
		t.Fatal(err)
	}
	if _, err = io.ReadFull(peer, make([]byte, 8)); err != nil {
		t.Fatal(err)
	}
	p.sockets.mu.Lock()
	sent, retries := c.delta()
	againSent, againRetries := c.delta()
	p.sockets.mu.Unlock()
	if sent == 0 {
		t.Fatal("Darwin did not report any TCP packets")
	}
	t.Logf("local TCP_INFO sent=%d retransmits=%d next=%d/%d", sent, retries, againSent, againRetries)
	if retries != 0 || againRetries != 0 || p.Paused() {
		t.Fatal("unexpected congestion")
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	p.sockets.mu.Lock()
	defer p.sockets.mu.Unlock()
	if len(p.sockets.active) != 0 {
		t.Fatal("closed socket retained")
	}
}
