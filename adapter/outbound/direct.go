package outbound

import (
	"context"
	"fmt"
	"net"

	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/component/iface/anet"
	"github.com/metacubex/mihomo/component/loopback"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
)

type Direct struct {
	*Base
	loopBack            *loopback.Detector
	failFastIPv6NoRoute bool
}

type DirectOption struct {
	BasicOption
	Name                string `proxy:"name"`
	FailFastIPv6NoRoute bool   `proxy:"fail-fast-ipv6-no-route,omitempty"`
}

func (d *Direct) DialOptions() []dialer.Option {
	opts := d.Base.DialOptions()
	if d.failFastIPv6NoRoute {
		opts = append(opts, dialer.WithFailFastIPv6NoRoute())
	}
	return opts
}

// DialContext implements C.ProxyAdapter
func (d *Direct) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	if err := d.loopBack.CheckConn(metadata); err != nil {
		return nil, err
	}
	opts := d.DialOptions()
	opts = append(opts, dialer.WithResolver(resolver.DirectHostResolver))
	c, err := dialer.DialContext(ctx, "tcp", metadata.RemoteAddress(), opts...)
	if err != nil {
		return nil, err
	}
	return d.loopBack.NewConn(NewConn(c, d)), nil
}

// ListenPacketContext implements C.ProxyAdapter
func (d *Direct) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (C.PacketConn, error) {
	if err := d.loopBack.CheckPacketConn(metadata); err != nil {
		return nil, err
	}
	if err := d.ResolveUDP(ctx, metadata); err != nil {
		return nil, err
	}
	dial := dialer.NewDialer(d.DialOptions()...)
	pc, err := listenDirectUDP(metadata, func() (net.PacketConn, error) {
		return dial.ListenPacket(ctx, "udp", "", metadata.AddrPort())
	})
	if err != nil {
		return nil, err
	}
	return d.loopBack.NewPacketConn(newPacketConn(pc, d)), nil
}

// The pre-dial loopback check only knows about previously opened sockets.
// If the app releases its port during setup, TUN replies can be delivered
// straight back to our new socket. Check before registering it for readback.
func listenDirectUDP(metadata *C.Metadata, listen func() (net.PacketConn, error)) (net.PacketConn, error) {
	pc, err := listen()
	if err != nil || metadata.Type != C.TUN || !receivesTUNReply(metadata, pc.LocalAddr()) {
		return pc, err
	}

	// Hold the colliding port until the OS has allocated a replacement.
	defer pc.Close()
	replacement, err := listen()
	if err != nil {
		return nil, err
	}
	if receivesTUNReply(metadata, replacement.LocalAddr()) {
		_ = replacement.Close()
		return nil, fmt.Errorf("%w: direct UDP socket would receive its own TUN replies", loopback.ErrReject)
	}
	return replacement, nil
}

func receivesTUNReply(metadata *C.Metadata, local net.Addr) bool {
	udp, ok := local.(*net.UDPAddr)
	if !ok || udp == nil || metadata.SrcPort == 0 || udp.Port != int(metadata.SrcPort) {
		return false
	}
	src := metadata.SrcIP.Unmap()
	if !src.IsValid() || src.IsUnspecified() {
		return false
	}
	bound := udp.AddrPort().Addr().Unmap()
	if bound.IsValid() && !bound.IsUnspecified() {
		return bound.WithZone("") == src.WithZone("") && (bound.Zone() == "" || src.Zone() == "" || bound.Zone() == src.Zone())
	}
	if bound.Is4() && src.Is6() {
		return false
	}
	if src.IsLoopback() {
		return true
	}

	// A forwarded LAN client can legitimately use the same port. Only
	// consult live interfaces on a port match, including a newly created TUN.
	addrs, err := anet.InterfaceAddrs()
	if err != nil {
		return true // Prefer a fresh ephemeral port if local ownership is unknown.
	}
	ip := net.IP(src.AsSlice())
	for _, addr := range addrs {
		var localIP net.IP
		switch a := addr.(type) {
		case *net.IPNet:
			localIP = a.IP
		case *net.IPAddr:
			localIP = a.IP
		}
		if localIP.Equal(ip) {
			return true
		}
	}
	return false
}

func (d *Direct) ResolveUDP(ctx context.Context, metadata *C.Metadata) error {
	if (!metadata.Resolved() || resolver.DirectHostResolver != resolver.DefaultResolver) && metadata.Host != "" {
		ip, err := resolveIPWithResolver(ctx, metadata.Host, d.prefer, resolver.DirectHostResolver)
		if err != nil {
			return fmt.Errorf("can't resolve ip: %w", err)
		}
		metadata.DstIP = ip
	}
	return nil
}

func (d *Direct) IsL3Protocol(metadata *C.Metadata) bool {
	return true // tell DNSDialer don't send domain to DialContext, avoid lookback to DefaultResolver
}

func NewDirectWithOption(option DirectOption) *Direct {
	return &Direct{
		Base: NewBase(BaseOption{
			Name:         option.Name,
			Type:         C.Direct,
			ProviderName: option.ProviderName,
			UDP:          true,
			TFO:          option.TFO,
			MPTCP:        option.MPTCP,
			Interface:    option.Interface,
			RoutingMark:  option.RoutingMark,
			Prefer:       option.IPVersion,
		}),
		loopBack:            loopback.NewDetector(),
		failFastIPv6NoRoute: option.FailFastIPv6NoRoute,
	}
}

func NewDirect() *Direct {
	return &Direct{
		Base: NewBase(BaseOption{
			Name:   "DIRECT",
			Type:   C.Direct,
			UDP:    true,
			Prefer: C.DualStack,
		}),
		loopBack: loopback.NewDetector(),
	}
}

func NewCompatible() *Direct {
	return &Direct{
		Base: NewBase(BaseOption{
			Name:   "COMPATIBLE",
			Type:   C.Compatible,
			UDP:    true,
			Prefer: C.DualStack,
		}),
		loopBack: loopback.NewDetector(),
	}
}
