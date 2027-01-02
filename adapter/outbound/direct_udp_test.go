package outbound

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/loopback"
	C "github.com/metacubex/mihomo/constant"
)

type testUDPBind struct {
	net.PacketConn
	addr   *net.UDPAddr
	closed int
}

func (b *testUDPBind) LocalAddr() net.Addr { return b.addr }
func (b *testUDPBind) Close() error {
	b.closed++
	return nil
}

func TestDirectUDPPortSelection(t *testing.T) {
	for _, tc := range []struct {
		name, src, bind string
		inbound         C.Type
		port            int
		rebind          bool
	}{
		{"same endpoint", "127.0.0.1", "127.0.0.1", C.TUN, 54000, true},
		{"wildcard IPv4", "127.0.0.1", "0.0.0.0", C.TUN, 54000, true},
		{"dual stack", "127.0.0.1", "::", C.TUN, 54000, true},
		{"mapped IPv4", "::ffff:127.0.0.1", "127.0.0.1", C.TUN, 54000, true},
		{"wildcard IPv6", "::1", "::", C.TUN, 54000, true},
		{"IPv4 only", "::1", "0.0.0.0", C.TUN, 54000, false},
		{"other port", "127.0.0.1", "::", C.TUN, 54001, false},
		{"different address", "127.0.0.1", "127.0.0.2", C.TUN, 54000, false},
		{"forwarded client", "192.0.2.9", "::", C.TUN, 54000, false},
		{"SOCKS association", "127.0.0.1", "::", C.SOCKS5, 54000, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			meta := &C.Metadata{Type: tc.inbound, SrcIP: netip.MustParseAddr(tc.src), SrcPort: 54000}
			first := &testUDPBind{addr: &net.UDPAddr{IP: net.ParseIP(tc.bind), Port: tc.port}}
			next := &testUDPBind{addr: &net.UDPAddr{IP: net.IPv6unspecified, Port: 54002}}
			calls := 0
			pc, err := listenDirectUDP(meta, func() (net.PacketConn, error) {
				calls++
				if calls == 1 {
					return first, nil
				}
				if first.closed != 0 || calls > 2 {
					t.Fatal("old port not reserved during bounded rebind")
				}
				return next, nil
			})
			if err != nil || next.closed != 0 {
				t.Fatalf("unexpected result: %v", err)
			}
			if tc.rebind {
				if pc != next || calls != 2 || first.closed != 1 {
					t.Fatal("colliding socket not replaced and released exactly once")
				}
			} else if pc != first || calls != 1 || first.closed != 0 {
				t.Fatal("unrelated socket replaced")
			}
			_ = pc.Close()
		})
	}
}

func TestDirectUDPRebindFailure(t *testing.T) {
	meta := &C.Metadata{Type: C.TUN, SrcIP: netip.MustParseAddr("127.0.0.1"), SrcPort: 54000}
	for _, cause := range []error{context.Canceled, loopback.ErrReject} {
		var opened []*testUDPBind
		pc, err := listenDirectUDP(meta, func() (net.PacketConn, error) {
			if len(opened) == 2 {
				t.Fatal("unbounded retry")
			}
			if len(opened) == 1 && cause == context.Canceled {
				return nil, cause
			}
			socket := &testUDPBind{addr: &net.UDPAddr{IP: net.IPv4zero, Port: 54000}}
			opened = append(opened, socket)
			return socket, nil
		})
		if pc != nil || !errors.Is(err, cause) {
			t.Fatalf("expected %v and no active socket, got %v, %v", cause, pc, err)
		}
		for _, socket := range opened {
			if socket.closed != 1 {
				t.Errorf("socket closed %d times", socket.closed)
			}
		}
	}
}

func TestDirectUDPRebindLoopback(t *testing.T) {
	bind := func() (*net.UDPConn, error) {
		return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	}
	first, err := bind()
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	addr := first.LocalAddr().(*net.UDPAddr)
	meta := &C.Metadata{Type: C.TUN, SrcIP: addr.AddrPort().Addr().Unmap(), SrcPort: uint16(addr.Port)}
	calls := 0
	pc, err := listenDirectUDP(meta, func() (net.PacketConn, error) {
		calls++
		if calls == 1 {
			return first, nil
		}
		return bind()
	})
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	// The original endpoint must be free to receive a real local reply.
	client, err := net.ListenUDP("udp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := client.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := pc.WriteTo([]byte("reply"), addr); err != nil {
		t.Fatal(err)
	}
	var buf [16]byte
	n, from, err := client.ReadFromUDP(buf[:])
	if err != nil || string(buf[:n]) != "reply" || from.Port == addr.Port || calls != 2 {
		t.Fatalf("unexpected local delivery: %v, calls=%d, bytes=%d", err, calls, n)
	}
}
