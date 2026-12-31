package main

import (
	"bufio"
	"bytes"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// Minimal zero-dependency RFC 6455 WebSocket wrapper over Hijacked TCP connection.
type simpleWS struct {
	conn net.Conn
	br   *bufio.Reader
	wmu  sync.Mutex
}

func upgradeWebSocket(w http.ResponseWriter, r *http.Request) (*simpleWS, error) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		return nil, errors.New("missing Upgrade: websocket")
	}
	key := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	if key == "" {
		return nil, errors.New("missing Sec-WebSocket-Key")
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		return nil, errors.New("hijack unsupported")
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return nil, err
	}
	h := sha1.Sum([]byte(key + wsGUID))
	accept := base64.StdEncoding.EncodeToString(h[:])
	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + accept + "\r\n\r\n"
	if _, err := conn.Write([]byte(resp)); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return &simpleWS{conn: conn, br: rw.Reader}, nil
}

func (ws *simpleWS) WriteFrame(opcode byte, payload []byte) error {
	ws.wmu.Lock()
	defer ws.wmu.Unlock()
	_ = ws.conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
	var hdr []byte
	hdr = append(hdr, 0x80|opcode)
	n := len(payload)
	if n < 126 {
		hdr = append(hdr, byte(n))
	} else if n <= 65535 {
		hdr = append(hdr, 126, byte(n>>8), byte(n))
	} else {
		var l [8]byte
		binary.BigEndian.PutUint64(l[:], uint64(n))
		hdr = append(hdr, 127)
		hdr = append(hdr, l[:]...)
	}
	if _, err := ws.conn.Write(hdr); err != nil {
		return err
	}
	if n > 0 {
		_, err := ws.conn.Write(payload)
		return err
	}
	return nil
}

func (ws *simpleWS) WriteText(s string) error {
	return ws.WriteFrame(0x01, []byte(s))
}

func (ws *simpleWS) ReadFrame() (byte, []byte, error) {
	var h [2]byte
	if _, err := io.ReadFull(ws.br, h[:]); err != nil {
		return 0, nil, err
	}
	opcode := h[0] & 0x0f
	masked := (h[1] & 0x80) != 0
	plen := int64(h[1] & 0x7f)
	if plen == 126 {
		var ext [2]byte
		if _, err := io.ReadFull(ws.br, ext[:]); err != nil {
			return 0, nil, err
		}
		plen = int64(binary.BigEndian.Uint16(ext[:]))
	} else if plen == 127 {
		var ext [8]byte
		if _, err := io.ReadFull(ws.br, ext[:]); err != nil {
			return 0, nil, err
		}
		plen = int64(binary.BigEndian.Uint64(ext[:]))
	}
	if plen < 0 || plen > 65536 {
		return 0, nil, errors.New("frame too large")
	}
	var maskKey [4]byte
	if masked {
		if _, err := io.ReadFull(ws.br, maskKey[:]); err != nil {
			return 0, nil, err
		}
	}
	payload := make([]byte, plen)
	if plen > 0 {
		if _, err := io.ReadFull(ws.br, payload); err != nil {
			return 0, nil, err
		}
		if masked {
			for i := range payload {
				payload[i] ^= maskKey[i%4]
			}
		}
	}
	return opcode, payload, nil
}

func (ws *simpleWS) Close() {
	_ = ws.WriteFrame(0x08, nil)
	_ = ws.conn.Close()
}

// HandleModemTerminalWS provides a zero-plugin-dependency interactive Web Terminal
// bridging browser WebSocket <-> modem Telnet (LAN only on port 19080).
func HandleModemTerminalWS(m *ModemClient, w http.ResponseWriter, r *http.Request) {
	if !isDirectAdminLandingCall(r) {
		http.Error(w, "forbidden: LAN only", http.StatusForbidden)
		return
	}
	ws, err := upgradeWebSocket(w, r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	defer ws.Close()

	if m == nil {
		_ = ws.WriteText("\r\n[错误] 光猫客户端未初始化\r\n")
		return
	}
	m.mu.Lock()
	host, port, user, pass, bindIface := m.host, m.port, m.user, m.pass, m.bindIface
	m.mu.Unlock()

	label := host + ":" + port
	if bindIface != "" {
		label += " via " + bindIface
	}
	_ = ws.WriteText("[连接中] 正在建立光猫 Telnet 终端 (" + label + ")...\r\n")

	tconn, err := dialModemTCP(host, port, bindIface, 5*time.Second)
	if err != nil {
		_ = ws.WriteText("[错误] 无法连接光猫 Telnet: " + err.Error() + "\r\n")
		return
	}
	defer tconn.Close()

	var (
		sentUser bool
		sentPass bool
		done     = make(chan struct{})
		closeOne sync.Once
	)
	stop := func() {
		closeOne.Do(func() {
			close(done)
			_ = tconn.Close()
		})
	}

	// Goroutine 1: Telnet -> WebSocket (handles IAC negotiation + auto login)
	go func() {
		defer stop()
		buf := make([]byte, 4096)
		var loginBuf bytes.Buffer
		for {
			_ = tconn.SetReadDeadline(time.Now().Add(15 * time.Minute))
			n, rerr := tconn.Read(buf)
			if n > 0 {
				var clean bytes.Buffer
				i := 0
				for i < n {
					if buf[i] == 255 && i+2 < n {
						c, opt := buf[i+1], buf[i+2]
						if c == 251 || c == 252 {
							_, _ = tconn.Write([]byte{255, 254, opt})
						} else if c == 253 || c == 254 {
							_, _ = tconn.Write([]byte{255, 252, opt})
						}
						i += 3
					} else {
						clean.WriteByte(buf[i])
						i++
					}
				}
				chunk := clean.Bytes()
				if len(chunk) > 0 {
					if !sentPass {
						loginBuf.Write(chunk)
						low := strings.ToLower(loginBuf.String())
						if !sentUser && strings.Contains(low, "login:") {
							sentUser = true
							_, _ = tconn.Write([]byte(user + "\n"))
						} else if sentUser && !sentPass && strings.Contains(low, "password:") {
							sentPass = true
							_, _ = tconn.Write([]byte(pass + "\n"))
						}
					}
					if err := ws.WriteText(string(chunk)); err != nil {
						return
					}
				}
			}
			if rerr != nil {
				return
			}
		}
	}()

	// Goroutine 2: WebSocket -> Telnet
	for {
		_ = ws.conn.SetReadDeadline(time.Now().Add(15 * time.Minute))
		op, payload, err := ws.ReadFrame()
		if err != nil {
			stop()
			return
		}
		switch op {
		case 0x01, 0x02:
			if len(payload) > 0 {
				if _, werr := tconn.Write(payload); werr != nil {
					stop()
					return
				}
			}
		case 0x08:
			stop()
			return
		case 0x09:
			_ = ws.WriteFrame(0x0a, payload)
		}
	}
}

// ExecTerminalCommand runs a single one-shot command on modem over Telnet (fallback / quick commands).
func (m *ModemClient) ExecTerminalCommand(cmd string) (map[string]interface{}, error) {
	cmd = strings.TrimSpace(cmd)
	if cmd == "" {
		return nil, errors.New("命令不能为空")
	}
	if len(cmd) > 512 {
		return nil, errors.New("单条命令长度不能超过 512 字符")
	}
	out, err := m.execTelnet(cmd, 12*time.Second)
	res := map[string]interface{}{
		"ok":     err == nil,
		"cmd":    cmd,
		"output": out,
	}
	if err != nil {
		res["error"] = err.Error()
	}
	return res, err
}

// CheckDiagtermAvailable checks if opmaintainv3's native diagterm binary exists on modem.
func (m *ModemClient) CheckDiagtermAvailable() bool {
	out, err := m.execTelnet("ls /opt/upt/framework/saf/rootfs/opt/apps/opmaintain/diagapps/diagterm /opt/upt/apps/apps/opt/preinstall/opmaintainv3/files/diagterm 2>/dev/null | sed -n 1p", 6*time.Second)
	return err == nil && strings.Contains(out, "diagterm")
}
