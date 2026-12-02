package crypto

import (
	"errors"
	"io"
	"testing"
)

func TestTruncatedEncryptedPacketReturnsError(t *testing.T) {
	for n := 0; n < 8; n++ {
		if _, err := Decode(make([]byte, n), make([]byte, 32)); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("length %d: %v", n, err)
		}
	}
}
