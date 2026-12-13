package transport

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"fluxnet/pkg/protocol"
)

func BenchmarkTLSWriteBatch(b *testing.B) {
	_, priv, id, err := protocol.GenerateKeyPair()
	if err != nil {
		b.Fatal(err)
	}
	cert, err := protocol.GenerateNodeTLSCert(priv)
	if err != nil {
		b.Fatal(err)
	}
	for _, kib := range []int{64, 128, 256} {
		b.Run(fmt.Sprint(kib, "KiB"), func(b *testing.B) {
			listener, err := tls.Listen("tcp4", "127.0.0.1:0", protocol.NewNodeServerTLSConfig(cert))
			if err != nil {
				b.Fatal(err)
			}
			defer listener.Close()
			drained := make(chan error, 1)
			go func() {
				peer, err := listener.Accept()
				if err != nil {
					drained <- err
					return
				}
				defer peer.Close()
				_, err = io.Copy(io.Discard, peer)
				drained <- err
			}()
			conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp4", listener.Addr().String(), protocol.NewNodeClientTLSConfig(cert, id, protocol.ALPNData))
			if err != nil {
				b.Fatal(err)
			}
			defer conn.Close()
			payload := make([]byte, kib*1024)
			b.SetBytes(int64(len(payload)))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := conn.Write(payload); err != nil {
					b.Fatal(err)
				}
			}
			if err := conn.CloseWrite(); err != nil {
				b.Fatal(err)
			}
			if err := <-drained; err != nil {
				b.Fatal(err)
			}
		})
	}
}
