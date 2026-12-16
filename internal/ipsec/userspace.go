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

	// Minimum cooldown between reactive re-establish attempts (e.g. on dial timeout).
	rekeyMinCooldown = 15 * time.Second
)

// UserspaceTunnel runs a pure-Go IKEv1 + ESP tunnel terminated directly into
// an in-process gVisor TCP/IP stack. It requires zero privileges, creates no
// TUN/utun interface, and leaves system routes, DNS, and proxies untouched.
type UserspaceTunnel struct {
	cfg        Config
	remoteAddr *net.UDPAddr

	saMu  sync.RWMutex
	ike   *ikeSession
	inSA  *espSA
	outSA *espSA
	conn  *net.UDPConn

	rekeyMu           sync.Mutex
	rekeyInterval     time.Duration
	lastHandshakeWall time.Time
	lastRekeyAttempt  time.Time
	rekeyCh           chan string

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

func computeRekeyInterval(ikeLife, espLife int) time.Duration {
	life := espLife
	if ikeLife > 0 && (life <= 0 || ikeLife < life) {
		life = ikeLife
	}
	if life <= 0 {
		life = 3600
	}
	// Rekey at 80% of SA lifetime so we refresh well before gateway expiry
	// (e.g. 48 minutes for a 3600s ESP SA).
	d := time.Duration(life*4/5) * time.Second
	if d < 60*time.Second {
		d = 60 * time.Second
	}
	return d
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
	nowWall := time.Now().Round(0)
	t := &UserspaceTunnel{
		cfg:               cfg,
		remoteAddr:        remoteAddr,
		ike:               ike,
		inSA:              inSA,
		outSA:             outSA,
		conn:              conn,
		rekeyInterval:     computeRekeyInterval(ike.ike.lifetime, ike.esp.lifetime),
		lastHandshakeWall: nowWall,
		rekeyCh:           make(chan string, 1),
		ep:                ep,
		stack:             s,
		log:               logger,
		ctx:               runCtx,
		cancel:            cancel,
	}

	t.wg.Add(3)
	go t.txLoop()
	go t.rxLoop()
	go t.keepaliveLoop()
	return t, nil
}

func (t *UserspaceTunnel) currentTx() (*net.UDPConn, *espSA) {
	t.saMu.RLock()
	defer t.saMu.RUnlock()
	return t.conn, t.outSA
}

func (t *UserspaceTunnel) currentRx() (*net.UDPConn, *ikeSession, *espSA) {
	t.saMu.RLock()
	defer t.saMu.RUnlock()
	return t.conn, t.ike, t.inSA
}

func (t *UserspaceTunnel) currentConn() *net.UDPConn {
	t.saMu.RLock()
	defer t.saMu.RUnlock()
	return t.conn
}

func (t *UserspaceTunnel) triggerRekey(reason string) {
	select {
	case t.rekeyCh <- reason:
	default:
	}
}

// reestablish performs a make-before-break IKEv1 Main Mode + Quick Mode
// handshake on a fresh UDP socket and atomically swaps the active ESP SAs
// without disturbing the gVisor TCP/IP stack.
func (t *UserspaceTunnel) reestablish(reason string) {
	t.rekeyMu.Lock()
	defer t.rekeyMu.Unlock()

	if t.ctx.Err() != nil {
		return
	}
	if !t.lastRekeyAttempt.IsZero() && time.Since(t.lastRekeyAttempt) < rekeyMinCooldown {
		return
	}
	t.lastRekeyAttempt = time.Now()

	t.log("INFO", "IPsec 隧道触发自动重协商 (%s)...", reason)
	newConn, err := net.DialUDP("udp4", nil, t.remoteAddr)
	if err != nil {
		t.log("WARN", "IPsec 自动重协商拨号失败: %v", err)
		return
	}
	newIKE := &ikeSession{
		cfg:     t.cfg,
		ike:     resolveIKESuite(t.cfg.IKEProposal),
		esp:     resolveESPSuite(t.cfg.ESPProposal),
		conn:    newConn,
		useNATT: true,
		log:     t.log,
	}
	hsCtx, hsCancel := context.WithTimeout(t.ctx, 20*time.Second)
	newInSA, newOutSA, err := newIKE.handshake(hsCtx)
	hsCancel()
	if err != nil {
		_ = newConn.Close()
		if t.ctx.Err() == nil {
			t.log("WARN", "IPsec 自动重协商握手失败: %v", err)
		}
		return
	}
	_ = newConn.SetReadDeadline(time.Time{})

	t.saMu.Lock()
	if t.ctx.Err() != nil {
		t.saMu.Unlock()
		_ = newConn.Close()
		return
	}
	oldConn := t.conn
	t.conn = newConn
	t.ike = newIKE
	t.inSA = newInSA
	t.outSA = newOutSA
	t.lastHandshakeWall = time.Now().Round(0)
	t.saMu.Unlock()

	if oldConn != nil {
		_ = oldConn.Close()
	}
	t.log("SUCCESS", "IPsec 隧道自动重协商成功 (%s)", reason)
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
	conn, err := gonet.DialContextTCP(ctx, t.stack, full, ipv4.ProtocolNumber)
	if err != nil && ctx.Err() == context.DeadlineExceeded {
		t.triggerRekey("连接超时自动恢复")
	}
	return conn, err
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
		conn, outSA := t.currentTx()
		espPkt, err := outSA.encrypt(raw)
		v.Release()
		pkt.DecRef()
		if err != nil {
			continue
		}
		if _, err := conn.Write(espPkt); err == nil {
			t.txPackets.Add(1)
		}
	}
}

func (t *UserspaceTunnel) rxLoop() {
	defer t.wg.Done()
	buf := make([]byte, 4096)
	for {
		conn, ike, inSA := t.currentRx()
		n, err := conn.Read(buf)
		if err != nil {
			if t.ctx.Err() != nil {
				return
			}
			// If conn was replaced during reestablish, loop immediately to pick up
			// the new socket; otherwise back off briefly to avoid a busy loop.
			if t.currentConn() == conn {
				time.Sleep(50 * time.Millisecond)
			}
			continue
		}
		if n == 1 && buf[0] == 0xff {
			continue // RFC 3948 NAT-T keepalive
		}
		if n >= 32 && buf[0] == 0 && buf[1] == 0 && buf[2] == 0 && buf[3] == 0 {
			if ike.handleInformational(append([]byte(nil), buf[4:n]...)) {
				t.triggerRekey("收到网关 SA 删除通知")
			}
			continue
		}
		inner, err := inSA.decrypt(buf[:n])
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
		case reason := <-t.rekeyCh:
			t.reestablish(reason)
		case <-ticker.C:
			if conn := t.currentConn(); conn != nil {
				_, _ = conn.Write([]byte{0xff})
			}
			t.saMu.RLock()
			elapsed := time.Now().Round(0).Sub(t.lastHandshakeWall)
			t.saMu.RUnlock()
			if elapsed >= t.rekeyInterval {
				t.reestablish("SA 即将到期自动续期")
			}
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
	if conn := t.currentConn(); conn != nil {
		_ = conn.Close()
	}
	t.ep.Close()
	t.stack.Close()
	t.wg.Wait()
	return nil
}
