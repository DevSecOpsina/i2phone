//go:build js && wasm

// Adapter is compiled alongside the pinned upstream web demo. The transport
// remains a real Yggdrasil node and a userspace TCP/IP stack, not a proxy.
package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"syscall/js"
	"time"
)

const phoneFrame = 64 * 1024
const phoneSockets = 64
const phoneAcceptBacklog = 16

type phoneConnection struct {
	conn  net.Conn
	read  sync.Mutex
	write sync.Mutex
}
type phoneRuntime struct {
	ctx         context.Context
	cancel      context.CancelFunc
	node        *browserNode
	connections map[int]*phoneConnection
	pending     int
	dials       map[int]context.CancelFunc
	cancelled   map[int]bool
	listener    net.Listener
	endpoint    string
	accepting   bool
}

var phoneMu sync.Mutex
var phoneCurrent *phoneRuntime
var phoneNext int
var phoneFunctions []js.Func

// Handler is released immediately after Promise construction; the invoked Go
// goroutine retains resolve/reject, not a permanently registered js.Func.
func phoneAsync(work func([]js.Value) (js.Value, error)) js.Func {
	return js.FuncOf(func(_ js.Value, args []js.Value) any {
		handler := js.FuncOf(func(_ js.Value, callbacks []js.Value) any {
			resolve, reject := callbacks[0], callbacks[1]
			go func() {
				value, err := work(args)
				if err != nil {
					reject.Invoke(jsError(err))
					return
				}
				resolve.Invoke(value)
			}()
			return nil
		})
		promise := js.Global().Get("Promise").New(handler)
		handler.Release()
		return promise
	})
}

func phoneBind(name string, fn func([]js.Value) (js.Value, error)) {
	f := phoneAsync(fn)
	phoneFunctions = append(phoneFunctions, f)
	js.Global().Set(name, f)
}

func phonePeerList(args []js.Value) ([]string, error) {
	if len(args) != 1 || args[0].Type() != js.TypeString {
		return nil, errors.New("peer list JSON required")
	}
	var peers []string
	if json.Unmarshal([]byte(args[0].String()), &peers) != nil || len(peers) == 0 {
		return nil, errors.New("at least one Yggdrasil peer required")
	}
	for _, s := range peers {
		u, err := url.Parse(s)
		if err != nil || (u.Scheme != "ws" && u.Scheme != "wss") || u.Hostname() == "" || u.User != nil || u.Fragment != "" || strings.ContainsAny(s, "\r\n\t ,") || u.ForceQuery {
			return nil, errors.New("Yggdrasil peers must be ws or wss URLs without credentials")
		}
		if u.RawQuery != "" {
			key := strings.TrimPrefix(u.RawQuery, "key=")
			if !strings.HasPrefix(u.RawQuery, "key=") || len(key) != 64 {
				return nil, errors.New("invalid Yggdrasil peer key")
			}
			if _, err := hex.DecodeString(key); err != nil {
				return nil, errors.New("invalid Yggdrasil peer key")
			}
		}
	}
	return peers, nil
}

func phoneStart(args []js.Value) (js.Value, error) {
	peers, err := phonePeerList(args)
	if err != nil {
		return js.Undefined(), err
	}
	phoneMu.Lock()
	defer phoneMu.Unlock()
	if phoneCurrent != nil {
		return js.Undefined(), errors.New("Yggdrasil carrier already running")
	}
	// Upstream newBrowserNode builds an ephemeral node certificate, VTun and
	// WebSocket peering. Its autopeer is removed by the pinned build script.
	n, err := newBrowserNode(startConfig{ManualPeers: strings.Join(peers, "\n")})
	if err != nil {
		return js.Undefined(), err
	}
	ctx, cancel := context.WithCancel(context.Background())
	phoneCurrent = &phoneRuntime{ctx: ctx, cancel: cancel, node: n, connections: make(map[int]*phoneConnection), dials: make(map[int]context.CancelFunc), cancelled: make(map[int]bool)}
	return js.Undefined(), nil
}

func phoneReady(_ []js.Value) (js.Value, error) {
	phoneMu.Lock()
	defer phoneMu.Unlock()
	if phoneCurrent == nil {
		return js.Undefined(), errors.New("Yggdrasil carrier stopped")
	}
	for _, peer := range phoneCurrent.node.core.GetPeers() {
		if peer.Up {
			return js.ValueOf(true), nil
		}
	}
	return js.ValueOf(false), nil
}

// Count remote identities once, even if several URLs reach the same node.
func phonePeerCount(_ []js.Value) (js.Value, error) {
	phoneMu.Lock()
	defer phoneMu.Unlock()
	keys := make(map[string]struct{})
	if phoneCurrent != nil {
		for _, peer := range phoneCurrent.node.core.GetPeers() {
			if peer.Up && !peer.Inbound && len(peer.Key) == 32 {
				keys[string(peer.Key)] = struct{}{}
			}
		}
	}
	return js.ValueOf(len(keys)), nil
}

func phoneRetryPeers(_ []js.Value) (js.Value, error) {
	phoneMu.Lock()
	defer phoneMu.Unlock()
	if phoneCurrent == nil {
		return js.ValueOf(false), nil
	}
	phoneCurrent.node.core.RetryPeersNow()
	return js.ValueOf(true), nil
}

// Listen only inside VTun on this node's ephemeral cryptographic Ygg address.
// No host network bind or persistent listener is created.
func phoneListen(_ []js.Value) (js.Value, error) {
	phoneMu.Lock()
	defer phoneMu.Unlock()
	r := phoneCurrent
	if r == nil {
		return js.Undefined(), errors.New("Yggdrasil carrier stopped")
	}
	if r.listener != nil {
		return js.ValueOf(r.endpoint), nil
	}
	addr, ok := netip.AddrFromSlice(r.node.core.Address())
	if !ok || !addr.Is6() || !netip.MustParsePrefix("200::/7").Contains(addr) {
		return js.Undefined(), errors.New("invalid local Yggdrasil identity")
	}
	for range 64 {
		var bytes [2]byte
		if _, err := rand.Read(bytes[:]); err != nil {
			return js.Undefined(), errors.New("listener port generation failed")
		}
		port := uint16(49152) + binary.BigEndian.Uint16(bytes[:])%16384
		endpoint := netip.AddrPortFrom(addr, port)
		listener, err := r.node.vt.ListenTCPBounded(endpoint, phoneAcceptBacklog)
		if err != nil {
			continue
		}
		r.listener = listener
		r.endpoint = endpoint.String()
		return js.ValueOf(r.endpoint), nil
	}
	return js.Undefined(), errors.New("Yggdrasil listener bind failed")
}

func phoneAccept(_ []js.Value) (js.Value, error) {
	phoneMu.Lock()
	r := phoneCurrent
	if r == nil || r.listener == nil || r.accepting {
		phoneMu.Unlock()
		return js.Undefined(), errors.New("Yggdrasil listener unavailable")
	}
	listener := r.listener
	r.accepting = true
	phoneMu.Unlock()
	defer func() { phoneMu.Lock(); r.accepting = false; phoneMu.Unlock() }()
	for {
		conn, err := listener.Accept()
		if err != nil {
			return js.Undefined(), errors.New("Yggdrasil listener closed")
		}
		remote, err := netip.ParseAddrPort(conn.RemoteAddr().String())
		if err != nil || !remote.Addr().Is6() || !netip.MustParsePrefix("200::/7").Contains(remote.Addr()) || remote.Port() == 0 {
			_ = conn.Close()
			continue
		}
		phoneMu.Lock()
		if phoneCurrent != r || r.listener != listener || r.ctx.Err() != nil {
			phoneMu.Unlock()
			_ = conn.Close()
			return js.Undefined(), errors.New("Yggdrasil listener closed")
		}
		if len(r.connections)+r.pending >= phoneSockets {
			phoneMu.Unlock()
			_ = conn.Close()
			continue
		}
		phoneNext++
		id := phoneNext
		r.connections[id] = &phoneConnection{conn: conn}
		phoneMu.Unlock()
		result := js.Global().Get("Object").New()
		result.Set("id", id)
		result.Set("peer", remote.String())
		return result, nil
	}
}

func phoneUnlisten(_ []js.Value) (js.Value, error) {
	phoneMu.Lock()
	var listener net.Listener
	if phoneCurrent != nil {
		listener = phoneCurrent.listener
		phoneCurrent.listener = nil
		phoneCurrent.endpoint = ""
	}
	phoneMu.Unlock()
	if listener != nil {
		_ = listener.Close()
	}
	return js.Undefined(), nil
}

func phoneDial(args []js.Value) (js.Value, error) {
	if len(args) != 2 || args[0].Type() != js.TypeString || args[1].Type() != js.TypeNumber {
		return js.Undefined(), errors.New("IPv6 endpoint required")
	}
	address := args[0].String()
	token := args[1].Int()
	ap, err := netip.ParseAddrPort(address)
	if err != nil || !ap.Addr().Is6() || ap.Port() == 0 || !netip.MustParsePrefix("200::/7").Contains(ap.Addr()) {
		return js.Undefined(), errors.New("Yggdrasil IPv6 endpoint required")
	}
	phoneMu.Lock()
	r := phoneCurrent
	if r == nil || len(r.connections)+r.pending >= phoneSockets {
		phoneMu.Unlock()
		return js.Undefined(), errors.New("Yggdrasil carrier unavailable or socket limit reached")
	}
	if r.cancelled[token] {
		delete(r.cancelled, token)
		phoneMu.Unlock()
		return js.Undefined(), errors.New("Yggdrasil dial cancelled")
	}
	ctx, cancel := context.WithTimeout(r.ctx, 30*time.Second)
	r.dials[token] = cancel
	r.pending++
	phoneMu.Unlock()
	defer func() { phoneMu.Lock(); r.pending--; delete(r.dials, token); phoneMu.Unlock() }()
	defer cancel()
	conn, err := r.node.vt.Dial(ctx, "tcp", address)
	if err != nil {
		return js.Undefined(), errors.New("Yggdrasil TCP connection failed")
	}
	phoneMu.Lock()
	defer phoneMu.Unlock()
	if phoneCurrent != r || r.ctx.Err() != nil || len(r.connections) >= phoneSockets {
		conn.Close()
		return js.Undefined(), errors.New("Yggdrasil carrier stopped")
	}
	phoneNext++
	r.connections[phoneNext] = &phoneConnection{conn: conn}
	return js.ValueOf(phoneNext), nil
}

func phoneCancelDial(args []js.Value) (js.Value, error) {
	if len(args) != 1 || args[0].Type() != js.TypeNumber {
		return js.Undefined(), errors.New("invalid dial token")
	}
	phoneMu.Lock()
	defer phoneMu.Unlock()
	if phoneCurrent == nil {
		return js.Undefined(), nil
	}
	token := args[0].Int()
	if cancel := phoneCurrent.dials[token]; cancel != nil {
		cancel()
	} else if len(phoneCurrent.cancelled) < phoneSockets*2 {
		phoneCurrent.cancelled[token] = true
	}
	return js.Undefined(), nil
}

func phoneConnectionFor(args []js.Value) (*phoneConnection, error) {
	if len(args) < 1 || args[0].Type() != js.TypeNumber {
		return nil, errors.New("invalid socket")
	}
	phoneMu.Lock()
	defer phoneMu.Unlock()
	if phoneCurrent == nil {
		return nil, errors.New("Yggdrasil carrier stopped")
	}
	c := phoneCurrent.connections[args[0].Int()]
	if c == nil {
		return nil, errors.New("Yggdrasil socket closed")
	}
	return c, nil
}

func phoneRead(args []js.Value) (js.Value, error) {
	c, err := phoneConnectionFor(args)
	if err != nil {
		return js.Undefined(), err
	}
	c.read.Lock()
	defer c.read.Unlock()
	buf := make([]byte, phoneFrame)
	n, err := c.conn.Read(buf)
	if n > 0 {
		result := js.Global().Get("Uint8Array").New(n)
		js.CopyBytesToJS(result, buf[:n])
		return result, nil
	}
	if err == io.EOF {
		return js.Null(), nil
	}
	if err != nil {
		return js.Undefined(), errors.New("Yggdrasil TCP read failed")
	}
	return js.Undefined(), errors.New("Yggdrasil TCP read returned no data")
}

func phoneWrite(args []js.Value) (js.Value, error) {
	c, err := phoneConnectionFor(args)
	if err != nil {
		return js.Undefined(), err
	}
	if len(args) != 2 || !args[1].InstanceOf(js.Global().Get("Uint8Array")) {
		return js.Undefined(), errors.New("binary bytes required")
	}
	length := args[1].Get("byteLength").Int()
	if length < 1 || length > phoneFrame {
		return js.Undefined(), errors.New("invalid write size")
	}
	buf := make([]byte, length)
	js.CopyBytesToGo(buf, args[1])
	c.write.Lock()
	defer c.write.Unlock()
	for len(buf) > 0 {
		n, err := c.conn.Write(buf)
		if err != nil || n <= 0 {
			return js.Undefined(), errors.New("Yggdrasil TCP write failed")
		}
		buf = buf[n:]
	}
	return js.Undefined(), nil
}

func phoneClose(args []js.Value) (js.Value, error) {
	if len(args) != 1 || args[0].Type() != js.TypeNumber {
		return js.Undefined(), errors.New("invalid socket")
	}
	phoneMu.Lock()
	var c *phoneConnection
	if phoneCurrent != nil {
		id := args[0].Int()
		c = phoneCurrent.connections[id]
		delete(phoneCurrent.connections, id)
	}
	phoneMu.Unlock()
	if c != nil {
		_ = c.conn.Close()
	}
	return js.Undefined(), nil
}

func phoneStop(_ []js.Value) (js.Value, error) {
	phoneMu.Lock()
	r := phoneCurrent
	phoneCurrent = nil
	if r != nil {
		r.cancel()
	}
	phoneMu.Unlock()
	if r == nil {
		return js.Undefined(), nil
	}
	if r.listener != nil {
		_ = r.listener.Close()
	}
	for _, c := range r.connections {
		_ = c.conn.Close()
	}
	if err := r.node.close(); err != nil {
		return js.Undefined(), fmt.Errorf("Yggdrasil shutdown: %w", err)
	}
	return js.Undefined(), nil
}

func registerPhoneAPI() {
	phoneBind("i2phoneYggStart", phoneStart)
	phoneBind("i2phoneYggReady", phoneReady)
	phoneBind("i2phoneYggPeerCount", phonePeerCount)
	phoneBind("i2phoneYggRetryPeers", phoneRetryPeers)
	phoneBind("i2phoneYggListen", phoneListen)
	phoneBind("i2phoneYggAccept", phoneAccept)
	phoneBind("i2phoneYggUnlisten", phoneUnlisten)
	phoneBind("i2phoneYggDial", phoneDial)
	phoneBind("i2phoneYggCancelDial", phoneCancelDial)
	phoneBind("i2phoneYggRead", phoneRead)
	phoneBind("i2phoneYggWrite", phoneWrite)
	phoneBind("i2phoneYggClose", phoneClose)
	phoneBind("i2phoneYggStop", phoneStop)
}
