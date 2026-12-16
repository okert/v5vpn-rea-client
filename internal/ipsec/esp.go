package ipsec

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"sync/atomic"
)

const ipProtoIPv4 = 4

// espSA implements RFC 4303 ESP (AES-CBC + HMAC-SHA1-96 / HMAC-SHA256-128) in tunnel mode.
type espSA struct {
	spi     uint32
	block   cipher.Block
	authKey []byte
	suite   espSuite
	seq     atomic.Uint32
}

func newESPSA(spi uint32, encKey, authKey []byte, suite espSuite) (*espSA, error) {
	blk, err := aes.NewCipher(encKey)
	if err != nil {
		return nil, fmt.Errorf("init ESP AES cipher: %w", err)
	}
	return &espSA{
		spi:     spi,
		block:   blk,
		authKey: append([]byte(nil), authKey...),
		suite:   suite,
	}, nil
}

// encrypt wraps an inner IPv4 packet into an ESP packet (SPI | Seq | IV | Ciphertext | ICV).
func (sa *espSA) encrypt(ipv4Pkt []byte) ([]byte, error) {
	bs := sa.block.BlockSize()
	// ESP trailer: padding (0..bs-1) + padLen(1) + nextHeader(1)
	// Total (len(ipv4Pkt) + padLen + 2) must be a multiple of bs.
	rem := (len(ipv4Pkt) + 2) % bs
	padLen := 0
	if rem != 0 {
		padLen = bs - rem
	}

	plainLen := len(ipv4Pkt) + padLen + 2
	out := make([]byte, 8+bs+plainLen+sa.suite.icvBytes)
	binary.BigEndian.PutUint32(out[0:4], sa.spi)
	binary.BigEndian.PutUint32(out[4:8], sa.seq.Add(1))

	iv := out[8 : 8+bs]
	if _, err := rand.Read(iv); err != nil {
		return nil, err
	}

	plain := out[8+bs : 8+bs+plainLen]
	copy(plain, ipv4Pkt)
	for i := 0; i < padLen; i++ {
		plain[len(ipv4Pkt)+i] = byte(i + 1)
	}
	plain[plainLen-2] = byte(padLen)
	plain[plainLen-1] = ipProtoIPv4

	cipher.NewCBCEncrypter(sa.block, iv).CryptBlocks(plain, plain)

	mac := hmac.New(sa.suite.newHash, sa.authKey)
	mac.Write(out[:8+bs+plainLen])
	copy(out[8+bs+plainLen:], mac.Sum(nil)[:sa.suite.icvBytes])
	return out, nil
}

// decrypt verifies the ESP ICV, decrypts AES-CBC, strips padding, and returns the inner IPv4 packet.
func (sa *espSA) decrypt(espPkt []byte) ([]byte, error) {
	bs := sa.block.BlockSize()
	minLen := 8 + bs + bs + sa.suite.icvBytes
	if len(espPkt) < minLen {
		return nil, fmt.Errorf("ESP packet too short (%d bytes)", len(espPkt))
	}
	spi := binary.BigEndian.Uint32(espPkt[0:4])
	if spi != sa.spi {
		return nil, fmt.Errorf("ESP SPI mismatch: got 0x%08x want 0x%08x", spi, sa.spi)
	}
	authEnd := len(espPkt) - sa.suite.icvBytes
	ct := espPkt[8+bs : authEnd]
	if len(ct) == 0 || len(ct)%bs != 0 {
		return nil, fmt.Errorf("ESP ciphertext length %d not a multiple of %d", len(ct), bs)
	}

	mac := hmac.New(sa.suite.newHash, sa.authKey)
	mac.Write(espPkt[:authEnd])
	expectedICV := mac.Sum(nil)[:sa.suite.icvBytes]
	if !hmac.Equal(espPkt[authEnd:], expectedICV) {
		return nil, fmt.Errorf("ESP ICV mismatch")
	}

	plain := make([]byte, len(ct))
	cipher.NewCBCDecrypter(sa.block, espPkt[8:8+bs]).CryptBlocks(plain, ct)
	padLen := int(plain[len(plain)-2])
	nextHdr := plain[len(plain)-1]
	if nextHdr != ipProtoIPv4 {
		return nil, fmt.Errorf("unsupported ESP next header %d", nextHdr)
	}
	if padLen+2 > len(plain) {
		return nil, fmt.Errorf("invalid ESP pad length %d", padLen)
	}
	return plain[:len(plain)-padLen-2], nil
}
