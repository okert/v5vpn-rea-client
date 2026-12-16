package ipsec

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash"
	"math/big"
	"net"
	"strings"
	"time"
)

// IKEv1 payload types (RFC 2408 / RFC 3947)
const (
	payloadNone      uint8 = 0
	payloadSA        uint8 = 1
	payloadProposal  uint8 = 2
	payloadTransform uint8 = 3
	payloadKE        uint8 = 4
	payloadID        uint8 = 5
	payloadHash      uint8 = 8
	payloadNonce     uint8 = 10
	payloadNotify    uint8 = 11
	payloadDelete    uint8 = 12
	payloadVID       uint8 = 13
	payloadNATD      uint8 = 20
)

// IKEv1 exchange types
const (
	exchIdentityProtection uint8 = 2  // Main Mode
	exchInformational      uint8 = 5  // Informational (DPD / Delete)
	exchQuickMode          uint8 = 32 // Quick Mode
)

// IKEv1 flags
const (
	flagEncryption uint8 = 0x01
)

// IKEv1 ID types
const (
	idIPv4Addr       uint8 = 1
	idIPv4AddrSubnet uint8 = 4
	idKeyID          uint8 = 11
)

// Protocol IDs
const (
	protoISAKMP   uint8 = 1
	protoIPsecESP uint8 = 3
)

// Notify message types (RFC 3706 DPD)
const (
	notifyRUThere    uint16 = 36136
	notifyRUThereAck uint16 = 36137
)

var (
	vidRFC3947NATT = mustHex("4a131c81070358455c5728f20e95452f")
	vidRFC3706DPD  = mustHex("afcad71368a1f1c96b8696fc77570100")
)

// Well-known Oakley / IKE MODP primes (RFC 2409 / RFC 3526).
var (
	modp1024Prime = mustBigHex(
		"FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1" +
			"29024E088A67CC74020BBEA63B139B22514A08798E3404DD" +
			"EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245" +
			"E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
			"EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381" +
			"FFFFFFFFFFFFFFFF",
	)
	modp1536Prime = mustBigHex(
		"FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1" +
			"29024E088A67CC74020BBEA63B139B22514A08798E3404DD" +
			"EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245" +
			"E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
			"EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D" +
			"C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F" +
			"83655D23DCA3AD961C62F356208552BB9ED529077096966D" +
			"670C354E4ABC9804F1746C08CA237327FFFFFFFFFFFFFFFF",
	)
	modp2048Prime = mustBigHex(
		"FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1" +
			"29024E088A67CC74020BBEA63B139B22514A08798E3404DD" +
			"EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245" +
			"E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
			"EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D" +
			"C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F" +
			"83655D23DCA3AD961C62F356208552BB9ED529077096966D" +
			"670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B" +
			"E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9" +
			"DE2BCBF6955817183995497CEA956AE515D2261898FA0510" +
			"15728E5A8AACAA68FFFFFFFFFFFFFFFF",
	)
)

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func mustBigHex(s string) *big.Int {
	n, ok := new(big.Int).SetString(s, 16)
	if !ok {
		panic("invalid hex prime")
	}
	return n
}

type ikeSuite struct {
	encKeyBytes int
	hashAlgID   uint16 // 2=SHA1, 4=SHA256
	hashSize    int
	newHash     func() hash.Hash
	dhGroup     uint16 // 2=MODP1024, 5=MODP1536, 14=MODP2048
	dhPrime     *big.Int
	dhBytes     int
	lifetime    int
}

type espSuite struct {
	encKeyBytes  int
	authAlgID    uint16 // 2=HMAC-SHA1-96, 5=HMAC-SHA256-128
	authKeyBytes int
	icvBytes     int
	newHash      func() hash.Hash
	lifetime     int
}

func resolveIKESuite(p Proposal) ikeSuite {
	s := ikeSuite{
		encKeyBytes: 24,
		hashAlgID:   2,
		hashSize:    sha1.Size,
		newHash:     sha1.New,
		dhGroup:     2,
		dhPrime:     modp1024Prime,
		dhBytes:     128,
		lifetime:    28800,
	}
	switch strings.ToLower(p.Enc) {
	case "aes128", "aes-128", "aes":
		s.encKeyBytes = 16
	case "aes192", "aes-192":
		s.encKeyBytes = 24
	case "aes256", "aes-256":
		s.encKeyBytes = 32
	}
	switch strings.ToLower(p.Hash) {
	case "sha256", "sha2-256":
		s.hashAlgID = 4
		s.hashSize = sha256.Size
		s.newHash = sha256.New
	}
	switch strings.ToLower(p.DH) {
	case "g5", "modp1536", "5":
		s.dhGroup = 5
		s.dhPrime = modp1536Prime
		s.dhBytes = 192
	case "g14", "modp2048", "14":
		s.dhGroup = 14
		s.dhPrime = modp2048Prime
		s.dhBytes = 256
	}
	if p.Lifetime > 0 {
		s.lifetime = p.Lifetime
	}
	return s
}

func resolveESPSuite(p Proposal) espSuite {
	s := espSuite{
		encKeyBytes:  24,
		authAlgID:    2,
		authKeyBytes: 20,
		icvBytes:     12,
		newHash:      sha1.New,
		lifetime:     3600,
	}
	switch strings.ToLower(p.Enc) {
	case "aes128", "aes-128", "aes":
		s.encKeyBytes = 16
	case "aes192", "aes-192":
		s.encKeyBytes = 24
	case "aes256", "aes-256":
		s.encKeyBytes = 32
	}
	switch strings.ToLower(p.Hash) {
	case "sha256", "sha2-256":
		s.authAlgID = 5
		s.authKeyBytes = 32
		s.icvBytes = 16
		s.newHash = sha256.New
	}
	if p.Lifetime > 0 {
		s.lifetime = p.Lifetime
	}
	return s
}

// ikeSession holds Phase 1 (ISAKMP SA) state needed for Quick Mode and DPD.
type ikeSession struct {
	cfg      Config
	ike      ikeSuite
	esp      espSuite
	conn     *net.UDPConn
	useNATT  bool
	initSPI  [8]byte
	respSPI  [8]byte
	skeyid   []byte
	skeyidD  []byte
	skeyidA  []byte
	skeyidE  []byte
	encKey   []byte
	lastP1IV []byte
	log      func(level, format string, args ...any)
}

func (s *ikeSession) prf(key []byte, parts ...[]byte) []byte {
	mac := hmac.New(s.ike.newHash, key)
	for _, p := range parts {
		mac.Write(p)
	}
	return mac.Sum(nil)
}

func (s *ikeSession) hashSum(parts ...[]byte) []byte {
	h := s.ike.newHash()
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

func (s *ikeSession) sendIKE(pkt []byte) error {
	if s.useNATT {
		buf := make([]byte, 4+len(pkt))
		copy(buf[4:], pkt)
		_, err := s.conn.Write(buf)
		return err
	}
	_, err := s.conn.Write(pkt)
	return err
}

func (s *ikeSession) recvIKE(ctx context.Context, timeout time.Duration) ([]byte, error) {
	deadline := time.Now().Add(timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = s.conn.SetReadDeadline(deadline)
	buf := make([]byte, 4096)
	for {
		n, err := s.conn.Read(buf)
		if err != nil {
			return nil, err
		}
		if s.useNATT {
			if n < 32 || buf[0] != 0 || buf[1] != 0 || buf[2] != 0 || buf[3] != 0 {
				continue // ignore non-IKE / ESP packets during handshake
			}
			return append([]byte(nil), buf[4:n]...), nil
		}
		if n < 28 {
			continue
		}
		return append([]byte(nil), buf[:n]...), nil
	}
}

type ikePayload struct {
	typ  uint8
	body []byte
}

func encodePayloads(payloads []ikePayload) (uint8, []byte) {
	if len(payloads) == 0 {
		return payloadNone, nil
	}
	var out bytes.Buffer
	for i, p := range payloads {
		next := payloadNone
		if i+1 < len(payloads) {
			next = payloads[i+1].typ
		}
		var hdr [4]byte
		hdr[0] = next
		binary.BigEndian.PutUint16(hdr[2:4], uint16(4+len(p.body)))
		out.Write(hdr[:])
		out.Write(p.body)
	}
	return payloads[0].typ, out.Bytes()
}

func parsePayloads(firstType uint8, data []byte) ([]ikePayload, error) {
	var out []ikePayload
	cur := firstType
	off := 0
	for cur != payloadNone && off < len(data) {
		if off+4 > len(data) {
			return nil, fmt.Errorf("truncated IKE payload header at offset %d", off)
		}
		next := data[off]
		plen := int(binary.BigEndian.Uint16(data[off+2 : off+4]))
		if plen < 4 || off+plen > len(data) {
			return nil, fmt.Errorf("invalid IKE payload length %d at offset %d (total %d)", plen, off, len(data))
		}
		out = append(out, ikePayload{
			typ:  cur,
			body: append([]byte(nil), data[off+4:off+plen]...),
		})
		off += plen
		cur = next
	}
	return out, nil
}

func buildIKEHeader(initSPI, respSPI [8]byte, next, exch, flags uint8, msgID uint32, bodyLen int) []byte {
	var hdr [28]byte
	copy(hdr[0:8], initSPI[:])
	copy(hdr[8:16], respSPI[:])
	hdr[16] = next
	hdr[17] = 0x10 // IKE v1.0
	hdr[18] = exch
	hdr[19] = flags
	binary.BigEndian.PutUint32(hdr[20:24], msgID)
	binary.BigEndian.PutUint32(hdr[24:28], uint32(28+bodyLen))
	return hdr[:]
}

func (s *ikeSession) encryptCBC(iv, plaintext []byte) (ciphertext, nextIV []byte, err error) {
	blk, err := aes.NewCipher(s.encKey)
	if err != nil {
		return nil, nil, err
	}
	bs := blk.BlockSize()
	padLen := (bs - (len(plaintext) % bs)) % bs
	padded := make([]byte, len(plaintext)+padLen)
	copy(padded, plaintext)
	ct := make([]byte, len(padded))
	cipher.NewCBCEncrypter(blk, iv).CryptBlocks(ct, padded)
	return ct, append([]byte(nil), ct[len(ct)-bs:]...), nil
}

func (s *ikeSession) decryptCBC(iv, ciphertext []byte) (plaintext, nextIV []byte, err error) {
	blk, err := aes.NewCipher(s.encKey)
	if err != nil {
		return nil, nil, err
	}
	bs := blk.BlockSize()
	if len(ciphertext) == 0 || len(ciphertext)%bs != 0 {
		return nil, nil, fmt.Errorf("invalid IKE ciphertext length %d", len(ciphertext))
	}
	pt := make([]byte, len(ciphertext))
	cipher.NewCBCDecrypter(blk, iv).CryptBlocks(pt, ciphertext)
	return pt, append([]byte(nil), ciphertext[len(ciphertext)-bs:]...), nil
}

func (s *ikeSession) phase2IV(msgID uint32) []byte {
	var idBytes [4]byte
	binary.BigEndian.PutUint32(idBytes[:], msgID)
	return s.hashSum(s.lastP1IV, idBytes[:])[:aes.BlockSize]
}

func (s *ikeSession) buildPhase1SABody() []byte {
	var attrs bytes.Buffer
	writeTV := func(t, v uint16) {
		var b [4]byte
		binary.BigEndian.PutUint16(b[0:2], 0x8000|t)
		binary.BigEndian.PutUint16(b[2:4], v)
		attrs.Write(b[:])
	}
	writeTV(1, 7)                            // Encryption = AES-CBC (7)
	writeTV(14, uint16(s.ike.encKeyBytes*8)) // Key Length
	writeTV(2, s.ike.hashAlgID)              // Hash
	writeTV(3, 1)                            // Auth = PSK (1)
	writeTV(4, s.ike.dhGroup)                // DH Group
	writeTV(11, 1)                           // Life Type = Seconds
	writeTV(12, uint16(s.ike.lifetime))      // Life Duration

	// Transform payload
	var tBuf bytes.Buffer
	tHdr := [8]byte{0, 0, 0, 0, 1, 1, 0, 0} // num=1, id=KEY_IKE(1)
	binary.BigEndian.PutUint16(tHdr[2:4], uint16(8+attrs.Len()))
	tBuf.Write(tHdr[:])
	tBuf.Write(attrs.Bytes())

	// Proposal payload
	var pBuf bytes.Buffer
	pHdr := [8]byte{0, 0, 0, 0, 1, protoISAKMP, 0, 1} // num=1, proto=ISAKMP, spiSize=0, numTransforms=1
	binary.BigEndian.PutUint16(pHdr[2:4], uint16(8+tBuf.Len()))
	pBuf.Write(pHdr[:])
	pBuf.Write(tBuf.Bytes())

	// SA body: DOI=1 (IPSEC), Situation=1 (SIT_IDENTITY_ONLY)
	var sa bytes.Buffer
	var doiSit [8]byte
	binary.BigEndian.PutUint32(doiSit[0:4], 1)
	binary.BigEndian.PutUint32(doiSit[4:8], 1)
	sa.Write(doiSit[:])
	sa.Write(pBuf.Bytes())
	return sa.Bytes()
}

func (s *ikeSession) buildPhase2SABody(inboundSPI uint32) []byte {
	var attrs bytes.Buffer
	writeTV := func(t, v uint16) {
		var b [4]byte
		binary.BigEndian.PutUint16(b[0:2], 0x8000|t)
		binary.BigEndian.PutUint16(b[2:4], v)
		attrs.Write(b[:])
	}
	writeTV(1, 1) // SA Life Type = Seconds
	if s.esp.lifetime <= 65535 {
		writeTV(2, uint16(s.esp.lifetime))
	} else {
		var b [8]byte
		binary.BigEndian.PutUint16(b[0:2], 2)
		binary.BigEndian.PutUint16(b[2:4], 4)
		binary.BigEndian.PutUint32(b[4:8], uint32(s.esp.lifetime))
		attrs.Write(b[:])
	}
	encapMode := uint16(1) // Tunnel
	if s.useNATT {
		encapMode = 3 // UDP-Encapsulated-Tunnel (RFC 3947)
	}
	writeTV(4, encapMode)
	writeTV(5, s.esp.authAlgID)
	writeTV(6, uint16(s.esp.encKeyBytes*8))

	// Transform payload: num=1, id=12 (ENCR_AES_CBC)
	var tBuf bytes.Buffer
	tHdr := [8]byte{0, 0, 0, 0, 1, 12, 0, 0}
	binary.BigEndian.PutUint16(tHdr[2:4], uint16(8+attrs.Len()))
	tBuf.Write(tHdr[:])
	tBuf.Write(attrs.Bytes())

	// Proposal payload: num=1, proto=ESP(3), spiSize=4, numTransforms=1
	var pBuf bytes.Buffer
	pHdr := [8]byte{0, 0, 0, 0, 1, protoIPsecESP, 4, 1}
	binary.BigEndian.PutUint16(pHdr[2:4], uint16(12+tBuf.Len()))
	pBuf.Write(pHdr[:])
	var spiBytes [4]byte
	binary.BigEndian.PutUint32(spiBytes[:], inboundSPI)
	pBuf.Write(spiBytes[:])
	pBuf.Write(tBuf.Bytes())

	// SA body: DOI=1 (IPSEC), Situation=1 (SIT_IDENTITY_ONLY)
	var sa bytes.Buffer
	var doiSit [8]byte
	binary.BigEndian.PutUint32(doiSit[0:4], 1)
	binary.BigEndian.PutUint32(doiSit[4:8], 1)
	sa.Write(doiSit[:])
	sa.Write(pBuf.Bytes())
	return sa.Bytes()
}

func (s *ikeSession) natDHash(ip net.IP, port int) []byte {
	v4 := ip.To4()
	if v4 == nil {
		v4 = net.IPv4zero.To4()
	}
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], uint16(port))
	return s.hashSum(s.initSPI[:], s.respSPI[:], v4, p[:])
}

func (s *ikeSession) derivePhase1Keys(dhSecret, ni, nr, keI, keR []byte) {
	s.skeyid = s.prf([]byte(s.cfg.PSK), ni, nr)
	s.skeyidD = s.prf(s.skeyid, dhSecret, s.initSPI[:], s.respSPI[:], []byte{0})
	s.skeyidA = s.prf(s.skeyid, s.skeyidD, dhSecret, s.initSPI[:], s.respSPI[:], []byte{1})
	s.skeyidE = s.prf(s.skeyid, s.skeyidA, dhSecret, s.initSPI[:], s.respSPI[:], []byte{2})

	if len(s.skeyidE) >= s.ike.encKeyBytes {
		s.encKey = append([]byte(nil), s.skeyidE[:s.ike.encKeyBytes]...)
	} else {
		// RFC 2409 Appendix B key expansion
		var ka []byte
		prev := s.prf(s.skeyidE, []byte{0})
		ka = append(ka, prev...)
		for len(ka) < s.ike.encKeyBytes {
			prev = s.prf(s.skeyidE, prev)
			ka = append(ka, prev...)
		}
		s.encKey = ka[:s.ike.encKeyBytes]
	}
	s.lastP1IV = s.hashSum(keI, keR)[:aes.BlockSize]
}

func (s *ikeSession) deriveESPKeymat(spi uint32, ni, nr []byte) (encKey, authKey []byte) {
	var spiBytes [4]byte
	binary.BigEndian.PutUint32(spiBytes[:], spi)
	need := s.esp.encKeyBytes + s.esp.authKeyBytes
	var mat []byte
	prev := s.prf(s.skeyidD, []byte{protoIPsecESP}, spiBytes[:], ni, nr)
	mat = append(mat, prev...)
	for len(mat) < need {
		prev = s.prf(s.skeyidD, prev, []byte{protoIPsecESP}, spiBytes[:], ni, nr)
		mat = append(mat, prev...)
	}
	return mat[:s.esp.encKeyBytes], mat[s.esp.encKeyBytes:need]
}

func padBigInt(n *big.Int, size int) []byte {
	b := n.Bytes()
	if len(b) >= size {
		return b[len(b)-size:]
	}
	out := make([]byte, size)
	copy(out[size-len(b):], b)
	return out
}

// handshake runs IKEv1 Main Mode (MM1-MM6) and Quick Mode (QM1-QM3),
// returning the established inbound/outbound ESP security associations.
func (s *ikeSession) handshake(ctx context.Context) (*espSA, *espSA, error) {
	if _, err := rand.Read(s.initSPI[:]); err != nil {
		return nil, nil, err
	}

	// ---- MM1: SA + VID(NAT-T) + VID(DPD) ----
	saiBody := s.buildPhase1SABody()
	mm1Next, mm1Body := encodePayloads([]ikePayload{
		{typ: payloadSA, body: saiBody},
		{typ: payloadVID, body: vidRFC3947NATT},
		{typ: payloadVID, body: vidRFC3706DPD},
	})
	mm1 := append(buildIKEHeader(s.initSPI, s.respSPI, mm1Next, exchIdentityProtection, 0, 0, len(mm1Body)), mm1Body...)

	var mm2 []byte
	var err error
	for attempt := 0; attempt < 3; attempt++ {
		if err = s.sendIKE(mm1); err != nil {
			return nil, nil, fmt.Errorf("send MM1: %w", err)
		}
		mm2, err = s.recvIKE(ctx, 4*time.Second)
		if err == nil {
			break
		}
	}
	if err != nil {
		return nil, nil, fmt.Errorf("recv MM2: %w", err)
	}
	if !bytes.Equal(mm2[0:8], s.initSPI[:]) {
		return nil, nil, fmt.Errorf("MM2 initiator SPI mismatch")
	}
	copy(s.respSPI[:], mm2[8:16])
	if mm2[18] == exchInformational {
		return nil, nil, fmt.Errorf("gateway rejected Phase 1 proposal (Informational response)")
	}
	mm2Payloads, err := parsePayloads(mm2[16], mm2[28:])
	if err != nil {
		return nil, nil, fmt.Errorf("parse MM2: %w", err)
	}
	hasSA := false
	for _, p := range mm2Payloads {
		if p.typ == payloadSA {
			hasSA = true
		}
	}
	if !hasSA {
		return nil, nil, fmt.Errorf("MM2 missing SA payload")
	}

	// ---- MM3: KE + Nonce + NAT-D(remote) + NAT-D(local) ----
	privBytes := make([]byte, 32)
	if _, err := rand.Read(privBytes); err != nil {
		return nil, nil, err
	}
	priv := new(big.Int).SetBytes(privBytes)
	pub := new(big.Int).Exp(big.NewInt(2), priv, s.ike.dhPrime)
	keI := padBigInt(pub, s.ike.dhBytes)

	ni := make([]byte, 20)
	if _, err := rand.Read(ni); err != nil {
		return nil, nil, err
	}

	remoteUDP := s.conn.RemoteAddr().(*net.UDPAddr)
	localUDP := s.conn.LocalAddr().(*net.UDPAddr)
	mm3List := []ikePayload{
		{typ: payloadKE, body: keI},
		{typ: payloadNonce, body: ni},
	}
	if s.useNATT {
		mm3List = append(mm3List,
			ikePayload{typ: payloadNATD, body: s.natDHash(remoteUDP.IP, remoteUDP.Port)},
			ikePayload{typ: payloadNATD, body: s.natDHash(localUDP.IP, localUDP.Port)},
		)
	}
	mm3Next, mm3Body := encodePayloads(mm3List)
	mm3 := append(buildIKEHeader(s.initSPI, s.respSPI, mm3Next, exchIdentityProtection, 0, 0, len(mm3Body)), mm3Body...)

	var mm4 []byte
	for attempt := 0; attempt < 3; attempt++ {
		if err = s.sendIKE(mm3); err != nil {
			return nil, nil, fmt.Errorf("send MM3: %w", err)
		}
		mm4, err = s.recvIKE(ctx, 4*time.Second)
		if err == nil {
			break
		}
	}
	if err != nil {
		return nil, nil, fmt.Errorf("recv MM4: %w", err)
	}
	mm4Payloads, err := parsePayloads(mm4[16], mm4[28:])
	if err != nil {
		return nil, nil, fmt.Errorf("parse MM4: %w", err)
	}
	var keR, nr []byte
	for _, p := range mm4Payloads {
		switch p.typ {
		case payloadKE:
			keR = p.body
		case payloadNonce:
			nr = p.body
		}
	}
	if len(keR) == 0 || len(nr) == 0 {
		return nil, nil, fmt.Errorf("MM4 missing KE or Nonce")
	}

	dhShared := new(big.Int).Exp(new(big.Int).SetBytes(keR), priv, s.ike.dhPrime)
	dhBytes := padBigInt(dhShared, s.ike.dhBytes)
	s.derivePhase1Keys(dhBytes, ni, nr, keI, keR)

	// ---- MM5 (Encrypted): IDii (KEY_ID) + HASH_I ----
	idiiBody := make([]byte, 4+len(s.cfg.ClientID))
	idiiBody[0] = idKeyID
	copy(idiiBody[4:], s.cfg.ClientID)
	hashI := s.prf(s.skeyid, keI, keR, s.initSPI[:], s.respSPI[:], saiBody, idiiBody)

	mm5Next, mm5Plain := encodePayloads([]ikePayload{
		{typ: payloadID, body: idiiBody},
		{typ: payloadHash, body: hashI},
	})
	mm5CT, iv5, err := s.encryptCBC(s.lastP1IV, mm5Plain)
	if err != nil {
		return nil, nil, fmt.Errorf("encrypt MM5: %w", err)
	}
	mm5 := append(buildIKEHeader(s.initSPI, s.respSPI, mm5Next, exchIdentityProtection, flagEncryption, 0, len(mm5CT)), mm5CT...)

	var mm6 []byte
	for attempt := 0; attempt < 3; attempt++ {
		if err = s.sendIKE(mm5); err != nil {
			return nil, nil, fmt.Errorf("send MM5: %w", err)
		}
		mm6, err = s.recvIKE(ctx, 4*time.Second)
		if err == nil {
			break
		}
	}
	if err != nil {
		return nil, nil, fmt.Errorf("recv MM6: %w", err)
	}
	if mm6[18] == exchInformational {
		return nil, nil, fmt.Errorf("gateway rejected Phase 1 authentication (check PSK/ClientID)")
	}
	if mm6[19]&flagEncryption == 0 {
		return nil, nil, fmt.Errorf("MM6 is not encrypted")
	}
	mm6Plain, iv6, err := s.decryptCBC(iv5, mm6[28:])
	if err != nil {
		return nil, nil, fmt.Errorf("decrypt MM6: %w", err)
	}
	mm6Payloads, err := parsePayloads(mm6[16], mm6Plain)
	if err != nil {
		return nil, nil, fmt.Errorf("parse MM6: %w", err)
	}
	var idirBody, hashR []byte
	for _, p := range mm6Payloads {
		switch p.typ {
		case payloadID:
			idirBody = p.body
		case payloadHash:
			hashR = p.body
		}
	}
	if len(idirBody) == 0 || len(hashR) == 0 {
		return nil, nil, fmt.Errorf("MM6 missing ID or HASH")
	}
	expectedHashR := s.prf(s.skeyid, keR, keI, s.respSPI[:], s.initSPI[:], saiBody, idirBody)
	if !hmac.Equal(hashR, expectedHashR) {
		return nil, nil, fmt.Errorf("MM6 HASH_R verification failed")
	}
	s.lastP1IV = iv6
	s.log("INFO", "IKEv1 Phase 1 (Main Mode) established with %s", s.conn.RemoteAddr())

	// ---- Quick Mode (QM1 - QM3) ----
	var msgIDBuf [4]byte
	if _, err := rand.Read(msgIDBuf[:]); err != nil {
		return nil, nil, err
	}
	msgID := binary.BigEndian.Uint32(msgIDBuf[:])
	if msgID == 0 {
		msgID = 1
	}

	var inSPIBuf [4]byte
	for {
		if _, err := rand.Read(inSPIBuf[:]); err != nil {
			return nil, nil, err
		}
		if binary.BigEndian.Uint32(inSPIBuf[:]) >= 256 {
			break
		}
	}
	inboundSPI := binary.BigEndian.Uint32(inSPIBuf[:])

	qmNi := make([]byte, 20)
	if _, err := rand.Read(qmNi); err != nil {
		return nil, nil, err
	}

	vip := net.ParseIP(s.cfg.VirtualIP).To4()
	if vip == nil {
		return nil, nil, fmt.Errorf("invalid virtual IP %q", s.cfg.VirtualIP)
	}
	idci := append([]byte{idIPv4Addr, 0, 0, 0}, vip...)
	idcr := []byte{idIPv4AddrSubnet, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}

	qmSABody := s.buildPhase2SABody(inboundSPI)
	_, qm1AfterHash := encodePayloads([]ikePayload{
		{typ: payloadSA, body: qmSABody},
		{typ: payloadNonce, body: qmNi},
		{typ: payloadID, body: idci},
		{typ: payloadID, body: idcr},
	})
	binary.BigEndian.PutUint32(msgIDBuf[:], msgID)
	hash1 := s.prf(s.skeyidA, msgIDBuf[:], qm1AfterHash)

	qm1Next, qm1Plain := encodePayloads([]ikePayload{
		{typ: payloadHash, body: hash1},
		{typ: payloadSA, body: qmSABody},
		{typ: payloadNonce, body: qmNi},
		{typ: payloadID, body: idci},
		{typ: payloadID, body: idcr},
	})
	qmIV := s.phase2IV(msgID)
	qm1CT, qmIV1, err := s.encryptCBC(qmIV, qm1Plain)
	if err != nil {
		return nil, nil, fmt.Errorf("encrypt QM1: %w", err)
	}
	qm1 := append(buildIKEHeader(s.initSPI, s.respSPI, qm1Next, exchQuickMode, flagEncryption, msgID, len(qm1CT)), qm1CT...)

	var qm2 []byte
	for attempt := 0; attempt < 3; attempt++ {
		if err = s.sendIKE(qm1); err != nil {
			return nil, nil, fmt.Errorf("send QM1: %w", err)
		}
		qm2, err = s.recvIKE(ctx, 4*time.Second)
		if err == nil {
			break
		}
	}
	if err != nil {
		return nil, nil, fmt.Errorf("recv QM2: %w", err)
	}
	if qm2[18] == exchInformational {
		return nil, nil, fmt.Errorf("gateway rejected Quick Mode proposal")
	}
	qm2Plain, qmIV2, err := s.decryptCBC(qmIV1, qm2[28:])
	if err != nil {
		return nil, nil, fmt.Errorf("decrypt QM2: %w", err)
	}
	qm2Payloads, err := parsePayloads(qm2[16], qm2Plain)
	if err != nil {
		return nil, nil, fmt.Errorf("parse QM2: %w", err)
	}
	var qmNr []byte
	var outboundSPI uint32
	for _, p := range qm2Payloads {
		switch p.typ {
		case payloadSA:
			spi, spiErr := extractESPSPI(p.body)
			if spiErr != nil {
				return nil, nil, fmt.Errorf("extract QM2 ESP SPI: %w", spiErr)
			}
			outboundSPI = spi
		case payloadNonce:
			qmNr = p.body
		}
	}
	if outboundSPI == 0 || len(qmNr) == 0 {
		return nil, nil, fmt.Errorf("QM2 missing ESP SPI or Nonce")
	}

	// ---- QM3: HASH(3) ----
	hash3 := s.prf(s.skeyidA, []byte{0}, msgIDBuf[:], qmNi, qmNr)
	qm3Next, qm3Plain := encodePayloads([]ikePayload{
		{typ: payloadHash, body: hash3},
	})
	qm3CT, _, err := s.encryptCBC(qmIV2, qm3Plain)
	if err != nil {
		return nil, nil, fmt.Errorf("encrypt QM3: %w", err)
	}
	qm3 := append(buildIKEHeader(s.initSPI, s.respSPI, qm3Next, exchQuickMode, flagEncryption, msgID, len(qm3CT)), qm3CT...)
	if err := s.sendIKE(qm3); err != nil {
		return nil, nil, fmt.Errorf("send QM3: %w", err)
	}

	outEnc, outAuth := s.deriveESPKeymat(outboundSPI, qmNi, qmNr)
	inEnc, inAuth := s.deriveESPKeymat(inboundSPI, qmNi, qmNr)
	outSA, err := newESPSA(outboundSPI, outEnc, outAuth, s.esp)
	if err != nil {
		return nil, nil, err
	}
	inSA, err := newESPSA(inboundSPI, inEnc, inAuth, s.esp)
	if err != nil {
		return nil, nil, err
	}

	s.log("SUCCESS", "IKEv1 Phase 2 (Quick Mode) established: inSPI=0x%08x outSPI=0x%08x VIP=%s",
		inboundSPI, outboundSPI, s.cfg.VirtualIP)
	return inSA, outSA, nil
}

// extractESPSPI extracts the 4-byte ESP SPI from a Quick Mode SA payload body.
func extractESPSPI(saBody []byte) (uint32, error) {
	// SA body: DOI(4) + Situation(4) + Proposal(next(1), res(1), len(2), num(1), proto(1), spiSize(1), numTrans(1), spi(4)...)
	if len(saBody) < 20 {
		return 0, fmt.Errorf("SA body too short (%d bytes)", len(saBody))
	}
	spiSize := saBody[8+6]
	if spiSize != 4 {
		return 0, fmt.Errorf("unexpected ESP SPI size %d", spiSize)
	}
	return binary.BigEndian.Uint32(saBody[16:20]), nil
}

// handleInformational responds to DPD R-U-THERE requests from the gateway and
// reports whether the gateway sent a Delete notification (indicating the SA
// was torn down and must be re-established).
func (s *ikeSession) handleInformational(pkt []byte) (deleted bool) {
	if len(pkt) < 28 || pkt[18] != exchInformational || pkt[19]&flagEncryption == 0 {
		return false
	}
	msgID := binary.BigEndian.Uint32(pkt[20:24])
	iv := s.phase2IV(msgID)
	plain, _, err := s.decryptCBC(iv, pkt[28:])
	if err != nil {
		return false
	}
	payloads, err := parsePayloads(pkt[16], plain)
	if err != nil {
		return false
	}
	for _, p := range payloads {
		if p.typ == payloadDelete {
			deleted = true
			continue
		}
		if p.typ != payloadNotify || len(p.body) < 8 {
			continue
		}
		// Notify body: DOI(4) + Proto(1) + SPISize(1) + NotifyType(2) + SPI(spiSize) + NotifyData
		spiSize := int(p.body[5])
		nType := binary.BigEndian.Uint16(p.body[6:8])
		if nType == notifyRUThere && len(p.body) >= 8+spiSize+4 {
			seqData := p.body[8+spiSize : 8+spiSize+4]
			s.sendDPDAck(seqData)
		}
	}
	return deleted
}

func (s *ikeSession) sendDPDAck(seqData []byte) {
	var msgIDBuf [4]byte
	_, _ = rand.Read(msgIDBuf[:])
	msgID := binary.BigEndian.Uint32(msgIDBuf[:])
	if msgID == 0 {
		msgID = 1
	}
	binary.BigEndian.PutUint32(msgIDBuf[:], msgID)

	// Notify R-U-THERE-ACK: DOI=1, Proto=ISAKMP(1), SPISize=16 (initSPI+respSPI), Type=36137, SPI(16), Seq(4)
	var notify bytes.Buffer
	var hdr [8]byte
	binary.BigEndian.PutUint32(hdr[0:4], 1)
	hdr[4] = protoISAKMP
	hdr[5] = 16
	binary.BigEndian.PutUint16(hdr[6:8], notifyRUThereAck)
	notify.Write(hdr[:])
	notify.Write(s.initSPI[:])
	notify.Write(s.respSPI[:])
	notify.Write(seqData)

	_, afterHash := encodePayloads([]ikePayload{{typ: payloadNotify, body: notify.Bytes()}})
	h := s.prf(s.skeyidA, msgIDBuf[:], afterHash)
	next, plain := encodePayloads([]ikePayload{
		{typ: payloadHash, body: h},
		{typ: payloadNotify, body: notify.Bytes()},
	})
	ct, _, err := s.encryptCBC(s.phase2IV(msgID), plain)
	if err != nil {
		return
	}
	pkt := append(buildIKEHeader(s.initSPI, s.respSPI, next, exchInformational, flagEncryption, msgID, len(ct)), ct...)
	_ = s.sendIKE(pkt)
}
