package ipsec

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

const (
	userspaceNICID = 1
	// Leave headroom for outer IPv4(20) + UDP(8) + ESP(8+16+16+12=52) = 80 bytes.
	userspaceMTU = 1380
)

// UserspaceTunnel runs a pure-Go IKEv1 + ESP tunnel terminated directly into
// an in-process gVisor TCP/IP stack. It requires zero privileges, creates no
// TUN/utun interface, and leaves system routes, DNS, and proxies untouched.
type UserspaceTunnel struct {
	cfg     Config
	ike     *ikeSession
	inSA    *espSA
	outSA   *espSA
	conn    *net.UDPConn
	ep      *channel.Endpoint
	stack   *stack.Stack
	log     func(level, format string, args ...any)
	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	closeMu sync.Mutex
	closed  bool

	txPackets atomic.Uint64
	rxPackets atomic.Uint64
}

// StartUserspace establishes the IKEv1/ESP tunnel and attaches a userspace
// TCP/IP stack bound to cfg.VirtualIP.
func StartUserspace(ctx context.Context, cfg Config, logger func(string, string, ...any)) (*UserspaceTunnel, error) {
	if logger == nil {
		logger = func(string, string, ...any) {}
	}
	vipAddr, err := netip.ParseAddr(strings.TrimSpace(cfg.VirtualIP))
	if err != nil || !vipAddr.Is4() {
		return nil, fmt.Errorf("invalid IPv4 virtual IP %q", cfg.VirtualIP)
	}

	peerHost := strings.TrimSpace(cfg.PeerAddress)
	if peerHost == "" {
		peerHost = strings.TrimSpace(cfg.Server)
	}
	peerPort := cfg.ServerPort
	if peerPort == 0 {
		peerPort = ikePort
	}
	remoteAddr, err := net.ResolveUDPAddr("udp4", net.JoinHostPort(peerHost, strconv.Itoa(peerPort)))
	if err != nil {
		return nil, fmt.Errorf("resolve IKE peer %s:%d: %w", peerHost, peerPort, err)
	}
	conn, err := net.DialUDP("udp4", nil, remoteAddr)
	if err != nil {
		return nil, fmt.Errorf("dial IKE peer %s: %w", remoteAddr, err)
	}

	ike := &ikeSession{
		cfg:     cfg,
		ike:     resolveIKESuite(cfg.IKEProposal),
		esp:     resolveESPSuite(cfg.ESPProposal),
		conn:    conn,
		useNATT: true, // Non-ESP marker (0x00000000) on UDP 1194 / 4500
		log:     logger,
	}

	hsCtx, hsCancel := context.WithTimeout(ctx, 20*time.Second)
	defer hsCancel()
	inSA, outSA, err := ike.handshake(hsCtx)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("IKEv1 handshake with %s failed: %w", remoteAddr, err)
	}
	// Clear read deadline used during handshake.
	_ = conn.SetReadDeadline(time.Time{})

	ep := channel.New(512, userspaceMTU, "")
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	if tcpipErr := s.CreateNIC(userspaceNICID, ep); tcpipErr != nil {
		_ = conn.Close()
		ep.Close()
		return nil, fmt.Errorf("create userspace NIC: %s", tcpipErr)
	}
	protoAddr := tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: netip.PrefixFrom(vipAddr, 32),
	}
	if tcpipErr := s.AddProtocolAddress(userspaceNICID, protoAddr, stack.AddressProperties{}); tcpipErr != nil {
		_ = conn.Close()
		ep.Close()
		s.Close()
		return nil, fmt.Errorf("assign virtual IP %s: %s", cfg.VirtualIP, tcpipErr)
	}
	s.SetRouteTable([]tcpip.Route{
		{
			Destination: header.IPv4EmptySubnet,
			NIC:         userspaceNICID,
		},
	})

	runCtx, cancel := context.WithCancel(context.Background())
	t := &UserspaceTunnel{
		cfg:    cfg,
		ike:    ike,
		inSA:   inSA,
		outSA:  outSA,
		conn:   conn,
		ep:     ep,
		stack:  s,
		log:    logger,
		ctx:    runCtx,
		cancel: cancel,
	}

	t.wg.Add(3)
	go t.txLoop()
	go t.rxLoop()
	go t.keepaliveLoop()
	return t, nil
}

// DialContext opens a TCP connection through the userspace IPsec tunnel.
func (t *UserspaceTunnel) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	t.closeMu.Lock()
	closed := t.closed
	t.closeMu.Unlock()
	if closed {
		return nil, fmt.Errorf("userspace IPsec tunnel is closed")
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("invalid target address %q: %w", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("invalid target port %q", portStr)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.Is4() {
		return nil, fmt.Errorf("userspace IPsec only supports IPv4 targets, got %q", host)
	}
	full := tcpip.FullAddress{
		NIC:  userspaceNICID,
		Addr: tcpip.AddrFrom4(ip.As4()),
		Port: uint16(port),
	}
	return gonet.DialContextTCP(ctx, t.stack, full, ipv4.ProtocolNumber)
}

func (t *UserspaceTunnel) txLoop() {
	defer t.wg.Done()
	for {
		pkt := t.ep.ReadContext(t.ctx)
		if pkt == nil {
			return
		}
		v := pkt.ToView()
		raw := v.AsSlice()
		espPkt, err := t.outSA.encrypt(raw)
		v.Release()
		pkt.DecRef()
		if err != nil {
			continue
		}
		if _, err := t.conn.Write(espPkt); err == nil {
			t.txPackets.Add(1)
		}
	}
}

func (t *UserspaceTunnel) rxLoop() {
	defer t.wg.Done()
	buf := make([]byte, 4096)
	for {
		n, err := t.conn.Read(buf)
		if err != nil {
			if t.ctx.Err() != nil {
				return
			}
			continue
		}
		if n == 1 && buf[0] == 0xff {
			continue // RFC 3948 NAT-T keepalive
		}
		if n >= 32 && buf[0] == 0 && buf[1] == 0 && buf[2] == 0 && buf[3] == 0 {
			t.ike.handleInformational(append([]byte(nil), buf[4:n]...))
			continue
		}
		inner, err := t.inSA.decrypt(buf[:n])
		if err != nil {
			continue
		}
		t.rxPackets.Add(1)
		pktBuf := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData(inner),
		})
		t.ep.InjectInbound(ipv4.ProtocolNumber, pktBuf)
		pktBuf.DecRef()
	}
}

func (t *UserspaceTunnel) keepaliveLoop() {
	defer t.wg.Done()
	ticker := time.NewTicker(20 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-t.ctx.Done():
			return
		case <-ticker.C:
			_, _ = t.conn.Write([]byte{0xff})
		}
	}
}

// Stats returns the current outbound and inbound ESP packet counts.
func (t *UserspaceTunnel) Stats() (tx, rx uint64) {
	return t.txPackets.Load(), t.rxPackets.Load()
}

// Close tears down the userspace stack and UDP socket.
func (t *UserspaceTunnel) Close() error {
	t.closeMu.Lock()
	if t.closed {
		t.closeMu.Unlock()
		return nil
	}
	t.closed = true
	t.closeMu.Unlock()

	t.cancel()
	_ = t.conn.Close()
	t.ep.Close()
	t.stack.Close()
	t.wg.Wait()
	return nil
}
