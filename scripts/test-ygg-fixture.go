// Local-only Yggdrasil peer for the browser carrier integration test.
// Build inside the pinned asciimoth/ygg web module (see test-ygg-browser.cjs).
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/asciimoth/gonnect"
	"github.com/asciimoth/gonnect-netstack/helpers"
	"github.com/asciimoth/gonnect-netstack/vtun"
	"github.com/asciimoth/ygg/ygglib/config"
	"github.com/asciimoth/ygg/ygglib/core"
	"github.com/asciimoth/ygg/ygglib/ipv6rwc"
	ygglogger "github.com/asciimoth/ygg/ygglib/logger"
	"github.com/asciimoth/ygg/ygglib/transport"
	yggtun "github.com/asciimoth/ygg/ygglib/tun"
	"github.com/coder/websocket"
)

type wsTransport struct{ cert tls.Certificate }

func (*wsTransport) Schemes() []string { return []string{"ws", "wss"} }
func (*wsTransport) Dial(context.Context, transport.Network, *url.URL, transport.Options) (net.Conn, error) {
	return nil, fmt.Errorf("fixture has no outbound transport")
}
func (t *wsTransport) Listen(ctx context.Context, _ transport.Network, u *url.URL, _ transport.Options) (net.Listener, error) {
	if u.Host != "127.0.0.1:0" {
		return nil, fmt.Errorf("fixture must bind loopback")
	}
	raw, err := net.Listen("tcp4", u.Host)
	if err != nil {
		return nil, err
	}
	l := &wsListener{raw: raw, ch: make(chan net.Conn), done: make(chan struct{})}
	mux := http.NewServeMux()
	mux.HandleFunc("/ygg", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery != "" {
			http.Error(w, "expected the published path without peering options", http.StatusBadRequest)
			return
		}
		c, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{"ygg-ws"}, OriginPatterns: []string{"http://127.0.0.1:*", "http://localhost:*"}})
		if err != nil {
			log.Printf("WebSocket accept: %v", err)
			return
		}
		if c.Subprotocol() != "ygg-ws" {
			_ = c.Close(websocket.StatusPolicyViolation, "ygg-ws required")
			return
		}
		select {
		case l.ch <- websocket.NetConn(ctx, c, websocket.MessageBinary):
			log.Print("WebSocket accepted")
		case <-l.done:
			_ = c.Close(websocket.StatusGoingAway, "closing")
		}
	})
	l.srv = &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	var listener net.Listener = raw
	if u.Scheme == "wss" {
		listener = tls.NewListener(raw, &tls.Config{Certificates: []tls.Certificate{t.cert}, MinVersion: tls.VersionTLS12})
	}
	go func() { _ = l.srv.Serve(listener) }()
	return l, nil
}

type wsListener struct {
	raw  net.Listener
	srv  *http.Server
	ch   chan net.Conn
	done chan struct{}
}

func (l *wsListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}
func (l *wsListener) Addr() net.Addr { return l.raw.Addr() }
func (l *wsListener) Close() error {
	select {
	case <-l.done:
	default:
		close(l.done)
	}
	_ = l.srv.Close()
	return l.raw.Close()
}

func cert() (tls.Certificate, string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	now := time.Now()
	tpl := x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, &tpl, &tpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	sum := sha256.Sum256(spki)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, base64.StdEncoding.EncodeToString(sum[:]), nil
}
func run() error {
	tlsCert, pin, err := cert()
	if err != nil {
		return err
	}
	cfg := config.GenerateConfig()
	if err = cfg.GenerateSelfSignedCertificate(); err != nil {
		return err
	}
	manager := transport.NewManager(&gonnect.NativeNetwork{})
	if err = manager.RegisterTransport(&wsTransport{cert: tlsCert}); err != nil {
		return err
	}
	logger := ygglogger.Discard()
	node, err := core.New(cfg.Certificate, logger, core.TransportManager{Manager: manager})
	if err != nil {
		return err
	}
	defer node.Stop()
	rwc := ipv6rwc.NewReadWriteCloser(node)
	defer rwc.Close()
	if dir := os.Getenv("I2PHONE_YGG_MESH_DIR"); dir != "" {
		return runMesh(node, rwc, pin, dir)
	}
	adapter, err := yggtun.New(rwc, logger, yggtun.InterfaceMTU(1500))
	if err != nil {
		return err
	}
	defer adapter.Stop()
	addr, ok := netip.AddrFromSlice(node.Address())
	if !ok {
		return fmt.Errorf("invalid address")
	}
	vt, err := (&vtun.Opts{Name: "echo-fixture", LocalAddrs: []netip.Addr{addr}, NoLoopbackAddr: true, NetStackOpts: &helpers.Opts{MTU: 1500}}).Build()
	if err != nil {
		return err
	}
	if err = adapter.Attach(vt, yggtun.AttachmentType("vtun")); err != nil {
		return err
	}
	echo, err := vt.Listen(context.Background(), "tcp6", net.JoinHostPort(addr.String(), "0"))
	if err != nil {
		return err
	}
	defer echo.Close()
	go func() {
		for {
			c, e := echo.Accept()
			if e != nil {
				return
			}
			go func() { defer c.Close(); log.Print("TCP echo accepted"); _, _ = io.Copy(c, c) }()
		}
	}()
	scheme := "wss"
	if os.Getenv("I2PHONE_YGG_WS_FIXTURE") == "1" {
		scheme = "ws"
	}
	u, _ := url.Parse(scheme + "://127.0.0.1:0/ygg")
	listener, err := node.Listen(u, "")
	if err != nil {
		return err
	}
	defer listener.Stop()
	info := map[string]any{"peer": scheme + "://" + listener.Addr().String() + "/ygg", "endpoint": echo.Addr().String(), "spki": pin}
	if scheme == "ws" {
		info["peer"] = fmt.Sprintf("%s?key=%x", info["peer"], node.GetSelf().Key)
	}
	if portText := os.Getenv("I2PHONE_YGG_NTCP2_FIXTURE_PORT"); portText != "" {
		port, parseErr := strconv.Atoi(portText)
		if parseErr != nil || port < 1 || port > 65535 {
			return fmt.Errorf("invalid I2PHONE_YGG_NTCP2_FIXTURE_PORT")
		}
		ntcp, listenErr := vt.Listen(context.Background(), "tcp6", net.JoinHostPort(addr.String(), "19992"))
		if listenErr != nil {
			return listenErr
		}
		defer ntcp.Close()
		info["ntcp2_endpoint"] = ntcp.Addr().String()
		// Test-only adapter. The target is restricted to this machine; production
		// Yggdrasil and I2P traffic does not pass through this adapter.
		go func() {
			for {
				client, acceptErr := ntcp.Accept()
				if acceptErr != nil {
					return
				}
				go func() {
					defer client.Close()
					upstream, dialErr := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", portText), 5*time.Second)
					if dialErr != nil {
						log.Printf("test NTCP2 adapter: %v", dialErr)
						return
					}
					defer upstream.Close()
					finished := make(chan struct{}, 2)
					go func() {
						n, copyErr := io.Copy(upstream, client)
						log.Printf("test NTCP2 client to i2pd: %d bytes, %v", n, copyErr)
						finished <- struct{}{}
					}()
					go func() {
						n, copyErr := io.Copy(client, upstream)
						log.Printf("test NTCP2 i2pd to client: %d bytes, %v", n, copyErr)
						finished <- struct{}{}
					}()
					<-finished
				}()
			}
		}()
	}
	if err = json.NewEncoder(os.Stdout).Encode(info); err != nil {
		return err
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	<-sig
	return nil
}

// Only the isolated native-i2pd test uses this packet link. It attaches the
// real Ygg node to the test container's TUN over private Unix datagrams.
func runMesh(node *core.Core, rwc *ipv6rwc.ReadWriteCloser, pin, dir string) error {
	if !filepath.IsAbs(dir) {
		return fmt.Errorf("mesh directory must be absolute")
	}
	rwc.SetMTU(1500)
	local := &net.UnixAddr{Name: filepath.Join(dir, "peer.sock"), Net: "unixgram"}
	guest := &net.UnixAddr{Name: filepath.Join(dir, "guest.sock"), Net: "unixgram"}
	link, err := net.ListenUnixgram("unixgram", local)
	if err != nil {
		return err
	}
	defer link.Close()
	go func() {
		buf := make([]byte, 65536)
		for {
			n, readErr := rwc.Read(buf)
			if readErr != nil {
				return
			}
			if _, writeErr := link.WriteToUnix(buf[:n], guest); writeErr != nil {
				log.Print(writeErr)
			}
		}
	}()
	go func() {
		buf := make([]byte, 65536)
		for {
			n, from, readErr := link.ReadFromUnix(buf)
			if readErr != nil {
				return
			}
			if from == nil || !strings.HasSuffix(from.Name, "/guest.sock") || n > 1500 {
				continue
			}
			if _, writeErr := rwc.Write(buf[:n]); writeErr != nil {
				log.Print(writeErr)
			}
		}
	}()
	u, _ := url.Parse("wss://127.0.0.1:0/ygg")
	listener, err := node.Listen(u, "")
	if err != nil {
		return err
	}
	defer listener.Stop()
	if err = json.NewEncoder(os.Stdout).Encode(map[string]any{"peer": "wss://" + listener.Addr().String() + "/ygg", "ip": node.Address().String(), "spki": pin}); err != nil {
		return err
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	<-sig
	return nil
}
func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
