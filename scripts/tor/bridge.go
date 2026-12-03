// Browser WebSocket carrier for Tor's published Snowflake bridges.
// Arti performs the inner Tor handshake and verifies the configured identities.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"sync"
	"syscall/js"
	"time"

	"github.com/DevSecOpsina/i2phone/browser-tor/encapsulation"
	"github.com/coder/websocket"
	kcp "github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"
)

// These are the synthetic bridge addresses used by Tor Browser's Snowflake
// configuration. They are passed only between Arti and this transport.
var bridges = map[string]string{
	"192.0.2.5:80": "wss://snowflake.torproject.net/",
	"192.0.2.6:80": "wss://02.snowflake.torproject.net/",
}

type packetStream struct {
	net.Conn
	reader *bufio.Reader
	remote net.Addr
}

func (p *packetStream) ReadFrom(b []byte) (int, net.Addr, error) {
	n, err := encapsulation.ReadData(p.reader, b)
	return n, p.remote, err
}

func (p *packetStream) WriteTo(b []byte, _ net.Addr) (int, error) {
	var frame bytes.Buffer
	if _, err := encapsulation.WriteData(&frame, b); err != nil {
		return 0, err
	}
	if _, err := p.Write(frame.Bytes()); err != nil {
		return 0, err
	}
	return len(b), nil
}

func openBridge(ctx context.Context, address string) (_ net.Conn, err error) {
	endpoint, ok := bridges[address]
	if !ok {
		return nil, errors.New("unconfigured Tor bridge")
	}
	ws, _, err := websocket.Dial(ctx, endpoint, nil)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			ws.CloseNow()
		}
	}()
	wire := websocket.NetConn(ctx, ws, websocket.MessageBinary)
	// Snowflake Turbo Tunnel's published magic followed by a fresh client ID.
	preamble := [16]byte{0x12, 0x93, 0x60, 0x5d, 0x27, 0x81, 0x75, 0xf5}
	if _, err = rand.Read(preamble[8:]); err != nil {
		return nil, err
	}
	if _, err = wire.Write(preamble[:]); err != nil {
		return nil, err
	}

	remote, err := net.ResolveUDPAddr("udp4", address)
	if err != nil {
		return nil, err
	}
	packet := &packetStream{wire, bufio.NewReader(wire), remote}
	reliable, err := kcp.NewConn2(remote, nil, 0, 0, packet)
	if err != nil {
		return nil, err
	}
	reliable.SetStreamMode(true)
	reliable.SetWindowSize(65535, 65535)
	reliable.SetNoDelay(0, 0, 0, 1)
	cfg := smux.DefaultConfig()
	cfg.Version = 2
	cfg.KeepAliveTimeout = 10 * time.Minute
	session, err := smux.Client(reliable, cfg)
	if err != nil {
		reliable.Close()
		return nil, err
	}
	// Cancel outstanding reads, including ones waiting for KCP retransmission.
	stop := context.AfterFunc(ctx, func() {
		ws.CloseNow()
		session.Close()
		reliable.Close()
	})
	stream, err := session.OpenStream()
	if err != nil {
		stop()
		session.Close()
		reliable.Close()
		return nil, err
	}
	return stream, nil
}

func promise(work func() (any, error)) js.Value {
	executor := js.FuncOf(func(_ js.Value, args []js.Value) any {
		resolve, reject := args[0], args[1]
		go func() {
			value, err := work()
			if err != nil {
				reject.Invoke(js.Global().Get("Error").New(err.Error()))
				return
			}
			resolve.Invoke(value)
		}()
		return nil
	})
	defer executor.Release()
	return js.Global().Get("Promise").New(executor)
}

func connect(_ js.Value, args []js.Value) any {
	address, signal := args[0].String(), args[1]
	ctx, cancel := context.WithCancel(context.Background())
	abort := js.FuncOf(func(js.Value, []js.Value) any { cancel(); return nil })
	signal.Call("addEventListener", "abort", abort)
	if signal.Get("aborted").Bool() {
		cancel()
	}
	var cleanup sync.Once
	disconnect := func() {
		cleanup.Do(func() {
			cancel()
			signal.Call("removeEventListener", "abort", abort)
			abort.Release()
		})
	}
	return promise(func() (any, error) {
		stream, err := openBridge(ctx, address)
		if err != nil {
			disconnect()
			return nil, err
		}
		read := js.FuncOf(func(js.Value, []js.Value) any {
			return promise(func() (any, error) {
				buf := make([]byte, 32768)
				n, err := stream.Read(buf)
				if n == 0 {
					if err == io.EOF {
						return nil, nil
					}
					return nil, err
				}
				out := js.Global().Get("Uint8Array").New(n)
				js.CopyBytesToJS(out, buf[:n])
				return out, nil
			})
		})
		write := js.FuncOf(func(_ js.Value, args []js.Value) any {
			input := args[0]
			buf := make([]byte, input.Get("byteLength").Int())
			js.CopyBytesToGo(buf, input)
			return promise(func() (any, error) {
				_, err := stream.Write(buf)
				return nil, err
			})
		})
		var closeFn js.Func
		closeFn = js.FuncOf(func(js.Value, []js.Value) any {
			disconnect()
			read.Release()
			write.Release()
			closeFn.Release()
			return nil
		})
		return js.Global().Call("i2phoneTorWrapStream", read, write, closeFn, signal), nil
	})
}

func main() {
	js.Global().Set("i2phoneTorOpenBridge", js.FuncOf(connect))
	select {}
}
