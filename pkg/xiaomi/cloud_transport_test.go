package xiaomi

import (
	"net/http"
	"testing"
)

func TestCloudOwnsItsConnectionPool(t *testing.T) {
	a, b := NewCloud("a"), NewCloud("b")
	defer a.Close()
	defer b.Close()
	ta, oka := a.client.Transport.(*http.Transport)
	tb, okb := b.client.Transport.(*http.Transport)
	if !oka || !okb || ta == tb || ta == http.DefaultTransport || tb == http.DefaultTransport {
		t.Fatal("account clients share a connection pool")
	}
	if ta.TLSHandshakeTimeout != http.DefaultTransport.(*http.Transport).TLSHandshakeTimeout {
		t.Fatal("default transport settings lost")
	}
}
