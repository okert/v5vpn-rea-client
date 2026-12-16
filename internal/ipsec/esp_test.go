package ipsec

import (
	"bytes"
	"testing"
)

func TestESPRoundTripAES128SHA1(t *testing.T) {
	suite := resolveESPSuite(Proposal{Enc: "aes128", Hash: "sha1"})
	encKey := bytes.Repeat([]byte{0x11}, suite.encKeyBytes)
	authKey := bytes.Repeat([]byte{0x22}, suite.authKeyBytes)

	sa, err := newESPSA(0x12345678, encKey, authKey, suite)
	if err != nil {
		t.Fatalf("newESPSA: %v", err)
	}
	inner := []byte{0x45, 0x00, 0x00, 0x28, 0x01, 0x02, 0x03, 0x04, 0x40, 0x06, 0x00, 0x00, 10, 10, 21, 224, 192, 168, 0, 127}
	pkt, err := sa.encrypt(inner)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	got, err := sa.decrypt(pkt)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if !bytes.Equal(got, inner) {
		t.Fatalf("roundtrip mismatch: got %x want %x", got, inner)
	}

	// Tampered ICV must be rejected.
	pkt[len(pkt)-1] ^= 0x01
	if _, err := sa.decrypt(pkt); err == nil {
		t.Fatal("expected error for tampered ICV")
	}
}
