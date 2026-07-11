package yaohuo

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestExchangeRetriesTransientResponseAndParsesProfile(t *testing.T) {
	var attempts atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if attempts.Add(1) == 1 {
			http.Error(w, "temporary", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"upstream-secret","token_type":"bearer","user_info":{"userid":123,"nickname":"Nick","level":7}}`)
	}))
	defer upstream.Close()
	client, err := NewClient(Config{
		TokenURL: upstream.URL, ClientID: "id", ClientSecret: "secret",
		Timeout: 2 * time.Second, MaxAttempts: 2,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	profile, err := client.Exchange(context.Background(), "code", "https://example.com/oauth/yaohuo")
	if err != nil {
		t.Fatal(err)
	}
	if profile.UserID != "123" || profile.Nickname != "Nick" || profile.Level != 7 || attempts.Load() != 2 {
		t.Fatalf("unexpected exchange result: profile=%+v attempts=%d", profile, attempts.Load())
	}
}

func TestSOCKS5DialContextRoutesConnectionThroughProxy(t *testing.T) {
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		conn, err := target.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buffer := make([]byte, 4)
		_, _ = io.ReadFull(conn, buffer)
		_, _ = conn.Write([]byte("pong"))
	}()

	proxyListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyListener.Close()
	var proxyConnections atomic.Int32
	go serveTestSOCKS5(proxyListener, &proxyConnections)

	dialContext, err := buildDialContext("socks5://" + proxyListener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	conn, err := dialContext(ctx, "tcp", target.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, 4)
	if _, err := io.ReadFull(conn, buffer); err != nil {
		t.Fatal(err)
	}
	if string(buffer) != "pong" || proxyConnections.Load() != 1 {
		t.Fatalf("SOCKS proxy was not used: response=%q connections=%d", buffer, proxyConnections.Load())
	}
}

func serveTestSOCKS5(listener net.Listener, connections *atomic.Int32) {
	for {
		client, err := listener.Accept()
		if err != nil {
			return
		}
		connections.Add(1)
		go handleTestSOCKS5(client)
	}
}

func handleTestSOCKS5(client net.Conn) {
	defer client.Close()
	header := make([]byte, 2)
	if _, err := io.ReadFull(client, header); err != nil || header[0] != 5 {
		return
	}
	methods := make([]byte, int(header[1]))
	if _, err := io.ReadFull(client, methods); err != nil {
		return
	}
	if _, err := client.Write([]byte{5, 0}); err != nil {
		return
	}
	request := make([]byte, 4)
	if _, err := io.ReadFull(client, request); err != nil || request[0] != 5 || request[1] != 1 {
		return
	}
	var host string
	switch request[3] {
	case 1:
		address := make([]byte, 4)
		if _, err := io.ReadFull(client, address); err != nil {
			return
		}
		host = net.IP(address).String()
	case 3:
		length := make([]byte, 1)
		if _, err := io.ReadFull(client, length); err != nil {
			return
		}
		address := make([]byte, int(length[0]))
		if _, err := io.ReadFull(client, address); err != nil {
			return
		}
		host = string(address)
	default:
		return
	}
	portBytes := make([]byte, 2)
	if _, err := io.ReadFull(client, portBytes); err != nil {
		return
	}
	upstream, err := net.Dial("tcp", net.JoinHostPort(host, fmt.Sprint(binary.BigEndian.Uint16(portBytes))))
	if err != nil {
		_, _ = client.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer upstream.Close()
	if _, err := client.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	done := make(chan struct{}, 1)
	go func() {
		_, _ = io.Copy(upstream, client)
		done <- struct{}{}
	}()
	_, _ = io.Copy(client, upstream)
	<-done
}
