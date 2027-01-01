package resolver

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/common/pool"

	D "github.com/miekg/dns"
)

const DefaultDnsReadTimeout = time.Second * 10
const DefaultDnsRelayTimeout = time.Second * 5

const SafeDnsPacketSize = 2 * 1024 // safe size which is 1232 from https://dnsflagday.net/2020/, so 2048 is enough

func RelayDnsConn(ctx context.Context, conn net.Conn, readTimeout time.Duration) error {
	return relayDnsConn(ctx, conn, readTimeout, "relay")
}

func RelayTunDNSConn(ctx context.Context, conn net.Conn, readTimeout time.Duration) error {
	return relayDnsConn(ctx, conn, readTimeout, "tun_tcp")
}

func relayDnsConn(ctx context.Context, conn net.Conn, readTimeout time.Duration, via string) error {
	buff := pool.Get(pool.UDPBufferSize)
	defer func() {
		_ = pool.Put(buff)
		_ = conn.Close()
	}()
	for {
		if readTimeout > 0 {
			_ = conn.SetReadDeadline(time.Now().Add(readTimeout))
		}

		length := uint16(0)
		if err := binary.Read(conn, binary.BigEndian, &length); err != nil {
			break
		}

		if int(length) > len(buff) {
			break
		}

		n, err := io.ReadFull(conn, buff[:length])
		if err != nil {
			break
		}

		err = func() error {
			ctx, cancel := context.WithTimeout(ctx, DefaultDnsRelayTimeout)
			defer cancel()
			inData := buff[:n]
			outBuff := buff[2:]
			msg, report, err := relayDnsPacket(ctx, inData, outBuff, 0, via)
			if err != nil {
				return err
			}

			if &msg[0] == &outBuff[0] { // msg is still in the buff
				binary.BigEndian.PutUint16(buff[:2], uint16(len(msg)))
				outBuff = buff[:2+len(msg)]
			} else { // buff not big enough (WTF???)
				newBuff := pool.Get(len(msg) + 2)
				defer pool.Put(newBuff)
				binary.BigEndian.PutUint16(newBuff[:2], uint16(len(msg)))
				copy(newBuff[2:], msg)
				outBuff = newBuff
			}

			_, err = conn.Write(outBuff)
			report.Written(err)
			if err != nil {
				return err
			}
			return nil
		}()
		if err != nil {
			return err
		}
	}
	return nil
}

// DNSWriteReport stays with a single packet until its transport write returns.
type DNSWriteReport struct {
	trace *WakeDNSQuery
	msg   *D.Msg
	err   error
}

func (r DNSWriteReport) Written(err error) {
	r.trace.Written(r.msg, r.err, err)
}

type tunAddressKey struct{}

// Local to a single UDP relay. The input buffer belongs to the relay until
// ServeMsg returns. Only a tracked cache miss takes an immutable copy.
var trackDatagrams atomic.Bool

func TrackTunRetransmissions(on bool) { trackDatagrams.Store(on) }

type tunDatagramKey struct{}
type tunDatagram struct {
	source, dest netip.AddrPort
	data         []byte
}
type TunUDPTransaction struct {
	source, dest netip.AddrPort
	wire         string
}

var ErrTunRetransmission = errors.New("DNS transaction has a later UDP retransmission")

func TunTransaction(ctx context.Context) (TunUDPTransaction, bool) {
	d, ok := ctx.Value(tunDatagramKey{}).(tunDatagram)
	if !ok || !d.source.IsValid() || !d.dest.IsValid() || d.source.Port() == 0 || d.dest.Port() == 0 || d.source.Addr().IsUnspecified() || d.dest.Addr().IsUnspecified() || len(d.data) < 12 || len(d.data) > SafeDnsPacketSize {
		return TunUDPTransaction{}, false
	}
	return TunUDPTransaction{d.source, d.dest, string(d.data)}, true
}

// Only an unmodified, single-question TUN address request may opt in.
// Hosts rewrites and internal lookups cannot inherit eligibility.
func IsTunAddressQuery(ctx context.Context, q D.Question) bool {
	original, ok := ctx.Value(tunAddressKey{}).(D.Question)
	return ok && original == q
}

func relayDnsPacket(ctx context.Context, payload []byte, target []byte, maxSize int, via string) ([]byte, DNSWriteReport, error) {
	var report DNSWriteReport
	msg := &D.Msg{}
	if err := msg.Unpack(payload); err != nil {
		return nil, report, err
	}
	if (via == "tun_udp" || via == "tun_tcp") && !msg.Response && msg.Opcode == D.OpcodeQuery && len(msg.Question) == 1 {
		q := msg.Question[0]
		if q.Qclass == D.ClassINET && (q.Qtype == D.TypeA || q.Qtype == D.TypeAAAA) {
			ctx = context.WithValue(ctx, tunAddressKey{}, q)
		}
	}
	ctx, report.trace = BeginWakeDNS(ctx, msg, via)
	r, err := ServeMsg(ctx, msg)
	if via == "tun_udp" && err == ErrTunRetransmission {
		report.trace.Finish("dark_merged", nil, context.DeadlineExceeded)
		return nil, report, err
	}
	if err != nil {
		m := new(D.Msg)
		m.SetRcode(msg, D.RcodeServerFailure)
		r = m
	} else {
		r.SetRcode(msg, r.Rcode)
		if maxSize > 0 {
			r.Truncate(maxSize)
		}
		r.Compress = true
	}
	report.msg, report.err = r, err
	packet, packErr := r.PackBuffer(target)
	if packErr != nil {
		report.trace.Finish("pack_failed", r, packErr)
	}
	return packet, report, packErr
}

// RelayDnsPacket will truncate udp message up to SafeDnsPacketSize
func RelayDnsPacket(ctx context.Context, payload []byte, target []byte) ([]byte, error) {
	b, report, err := relayDnsPacket(ctx, payload, target, SafeDnsPacketSize, "relay")
	if err == nil {
		report.trace.Finish("packed", report.msg, report.err)
	}
	return b, err
}

func RelayTunDatagram(ctx context.Context, payload, target []byte, source, dest netip.AddrPort) ([]byte, DNSWriteReport, error) {
	if trackDatagrams.Load() {
		ctx = context.WithValue(ctx, tunDatagramKey{}, tunDatagram{source, dest, payload})
	}
	return RelayTunDNSPacket(ctx, payload, target)
}

func RelayTunDNSPacket(ctx context.Context, payload, target []byte) ([]byte, DNSWriteReport, error) {
	return relayDnsPacket(ctx, payload, target, SafeDnsPacketSize, "tun_udp")
}
