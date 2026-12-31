package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	sandboxLandingPort = 19080
	maxCustomImageSize = 5 * 1024 * 1024 // 5 MB
)

type LandingMeta struct {
	HasImage  bool   `json:"has_image"`
	Filename  string `json:"filename,omitempty"`
	Mime      string `json:"mime,omitempty"`
	SizeBytes int64  `json:"size_bytes"`
	UpdatedAt int64  `json:"updated_at"`
	Style     string `json:"style"` // "image_only" | "card"
}

var landingMu sync.Mutex

func detectRouterLanIP() string {
	// 优先读取 OpenWrt / iStoreOS 常规 LAN 网桥 br-lan
	if iface, err := net.InterfaceByName("br-lan"); err == nil {
		if addrs, err := iface.Addrs(); err == nil {
			for _, a := range addrs {
				if ipn, ok := a.(*net.IPNet); ok {
					if v4 := ipn.IP.To4(); v4 != nil && !v4.IsLoopback() {
						return v4.String()
					}
				}
			}
		}
	}
	// 兜底：取首个非回环私网 IPv4
	if ifaces, err := net.Interfaces(); err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
				continue
			}
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, a := range addrs {
				if ipn, ok := a.(*net.IPNet); ok {
					if v4 := ipn.IP.To4(); v4 != nil && v4.IsPrivate() {
						return v4.String()
					}
				}
			}
		}
	}
	return "192.168.1.1"
}

func defaultLandingURL() string {
	return fmt.Sprintf("http://%s:%d/", detectRouterLanIP(), sandboxLandingPort)
}

func isLocalRouterHost(host string) bool {
	h := host
	if bare, _, err := net.SplitHostPort(host); err == nil {
		h = bare
	}
	h = strings.Trim(strings.ToLower(strings.TrimSpace(h)), "[]")
	if h == "" || h == "localhost" || h == "127.0.0.1" || h == "::1" {
		return true
	}
	ip := net.ParseIP(h)
	if ip == nil {
		return false
	}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && ipn.IP.Equal(ip) {
				return true
			}
		}
	}
	return false
}

func landingStoreDir() string {
	return filepath.Dir(configFilePath())
}

func customLandingImgPath() string {
	return filepath.Join(landingStoreDir(), "custom_landing.img")
}

func customLandingMetaPath() string {
	return filepath.Join(landingStoreDir(), "custom_landing.json")
}

func LoadLandingMeta() LandingMeta {
	landingMu.Lock()
	defer landingMu.Unlock()
	return loadLandingMetaLocked()
}

func loadLandingMetaLocked() LandingMeta {
	meta := LandingMeta{Style: "image_only"}
	if b, err := os.ReadFile(customLandingMetaPath()); err == nil {
		_ = json.Unmarshal(b, &meta)
	}
	if meta.Style != "image_only" && meta.Style != "card" {
		meta.Style = "image_only"
	}
	if fi, err := os.Stat(customLandingImgPath()); err == nil && fi.Size() > 0 {
		meta.HasImage = true
		meta.SizeBytes = fi.Size()
		if meta.Mime == "" {
			meta.Mime = "image/png"
		}
	} else {
		meta.HasImage = false
		meta.SizeBytes = 0
		meta.Filename = ""
		meta.Mime = ""
	}
	return meta
}

func saveLandingMetaLocked(meta LandingMeta) error {
	_ = os.MkdirAll(filepath.Dir(customLandingMetaPath()), 0755)
	b, _ := json.MarshalIndent(meta, "", "  ")
	return os.WriteFile(customLandingMetaPath(), b, 0644)
}

func detectValidImageMime(data []byte) (string, error) {
	if len(data) < 12 {
		return "", errors.New("图片数据过短")
	}
	if bytes.HasPrefix(data, []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a}) {
		return "image/png", nil
	}
	if bytes.HasPrefix(data, []byte{0xff, 0xd8, 0xff}) {
		return "image/jpeg", nil
	}
	if bytes.HasPrefix(data, []byte("GIF87a")) || bytes.HasPrefix(data, []byte("GIF89a")) {
		return "image/gif", nil
	}
	if len(data) >= 12 && bytes.HasPrefix(data, []byte("RIFF")) && bytes.Equal(data[8:12], []byte("WEBP")) {
		return "image/webp", nil
	}
	return "", errors.New("仅支持真实 JPG / PNG / WebP / GIF 图片文件")
}

func SaveCustomLandingImage(filename string, data []byte, style string) (LandingMeta, error) {
	if len(data) == 0 {
		return LandingMeta{}, errors.New("未接收到图片内容")
	}
	if len(data) > maxCustomImageSize {
		return LandingMeta{}, errors.New("图片大小不能超过 5 MB")
	}
	mime, err := detectValidImageMime(data)
	if err != nil {
		return LandingMeta{}, err
	}
	filename = filepath.Base(strings.TrimSpace(filename))
	if filename == "" || filename == "." || filename == "/" {
		filename = "custom-image"
	}
	if len(filename) > 80 {
		filename = filename[:80]
	}

	landingMu.Lock()
	defer landingMu.Unlock()
	cur := loadLandingMetaLocked()
	if style != "image_only" && style != "card" {
		style = cur.Style
	}
	if style != "image_only" && style != "card" {
		style = "image_only"
	}
	_ = os.MkdirAll(filepath.Dir(customLandingImgPath()), 0755)
	tmp := customLandingImgPath() + ".tmp"
	if err := os.WriteFile(tmp, data, 0644); err != nil {
		return LandingMeta{}, err
	}
	if err := os.Rename(tmp, customLandingImgPath()); err != nil {
		_ = os.Remove(tmp)
		return LandingMeta{}, err
	}
	meta := LandingMeta{
		HasImage:  true,
		Filename:  filename,
		Mime:      mime,
		SizeBytes: int64(len(data)),
		UpdatedAt: time.Now().Unix(),
		Style:     style,
	}
	if err := saveLandingMetaLocked(meta); err != nil {
		return meta, err
	}
	return meta, nil
}

func SetCustomLandingStyle(style string) (LandingMeta, error) {
	if style != "image_only" && style != "card" {
		return LandingMeta{}, errors.New("style must be image_only or card")
	}
	landingMu.Lock()
	defer landingMu.Unlock()
	meta := loadLandingMetaLocked()
	meta.Style = style
	if err := saveLandingMetaLocked(meta); err != nil {
		return meta, err
	}
	return meta, nil
}

func ResetCustomLandingImage() LandingMeta {
	landingMu.Lock()
	defer landingMu.Unlock()
	_ = os.Remove(customLandingImgPath())
	meta := LandingMeta{HasImage: false, Style: "card"}
	_ = saveLandingMetaLocked(meta)
	return meta
}

// buildAntiFraudPosterSVG renders a clean, flat, authentic Chinese broadband interception banner icon/graphic
// (no Tailwind SaaS cards, no forged police/government emblems).
func buildAntiFraudPosterSVG() string {
	return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 88 88" width="84" height="84" role="img" aria-label="安全警示图标">
  <circle cx="44" cy="44" r="42" fill="#fff1f0" stroke="#f5222d" stroke-width="2.5"/>
  <path d="M44 15 L69 25 L69 44 C69 59.5 58 70 44 75 C30 70 19 59.5 19 44 L19 25 Z" fill="#d92b2b"/>
  <rect x="40.5" y="29" width="7" height="23" rx="2" fill="#ffffff"/>
  <circle cx="44" cy="60" r="4" fill="#ffffff"/>
</svg>`
}

func buildImageOnlyHTML(meta LandingMeta, reqHost, reqURI, clientIP, nowStr string) string {
	fullURL := html.EscapeString("http://" + reqHost + reqURI)
	return fmt.Sprintf(`<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1">
<meta http-equiv="Cache-Control" content="no-store, no-cache, must-revalidate">
<title>访问提示</title>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  html, body { height: 100%%; background: #f2f4f7; color: #595959; font-family: "Microsoft YaHei","PingFang SC",SimHei,sans-serif; }
  .wrap { min-height: 100%%; display: flex; flex-direction: column; align-items: center; justify-content: center; padding: 14px; gap: 10px; }
  .wrap img { max-width: 100%%; max-height: 88vh; width: auto; height: auto; display: block; border: 1px solid #d9d9d9; background: #fff; }
  .bar { font-size: 12px; color: #8c8c8c; text-align: center; word-break: break-all; max-width: 96%%; }
</style>
</head>
<body>
  <div class="wrap">
    <img src="/__mp_custom_img?v=%d" alt="提示图片">
    <div class="bar">原请求网址：%s | 时间：%s | 本地局域网 DNS 劫持测试演示</div>
  </div>
</body>
</html>`, meta.UpdatedAt, fullURL, html.EscapeString(nowStr))
}

func buildLandingHTML(meta LandingMeta, reqHost, reqURI, clientIP, nowStr string, isPreview bool) string {
	if meta.HasImage && meta.Style == "image_only" {
		return buildImageOnlyHTML(meta, reqHost, reqURI, clientIP, nowStr)
	}

	escHost := html.EscapeString(reqHost)
	escURI := html.EscapeString(reqURI)
	escIP := html.EscapeString(clientIP)
	fullURL := "http://" + escHost + escURI
	statusNote := "桥接光猫 DNS 解析拦截（192.168.1.1）"
	if isPreview {
		statusNote = "本地管理预览模式"
	}

	visualBlock := fmt.Sprintf(`<div class="icon-wrap">%s</div>`, buildAntiFraudPosterSVG())
	if meta.HasImage {
		visualBlock = fmt.Sprintf(`<div class="custom-wrap"><img src="/__mp_custom_img?v=%d" alt="提示海报"></div>`, meta.UpdatedAt)
	}

	return fmt.Sprintf(`<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1">
<meta http-equiv="Cache-Control" content="no-store, no-cache, must-revalidate">
<meta http-equiv="Pragma" content="no-cache">
<title>网络安全提示</title>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    background: #eef1f5;
    color: #262626;
    font-family: "Microsoft YaHei", "PingFang SC", "Hiragino Sans GB", SimSun, sans-serif;
    line-height: 1.75;
    min-height: 100vh;
    display: flex;
    flex-direction: column;
  }
  .header {
    background: #0f4c9c;
    color: #ffffff;
    border-bottom: 3px solid #c92027;
    padding: 15px 20px;
  }
  .header-inner {
    max-width: 780px;
    margin: 0 auto;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
  }
  .brand {
    font-size: 18px;
    font-weight: 700;
    letter-spacing: 1.5px;
    display: flex;
    align-items: center;
    gap: 10px;
  }
  .brand-mark {
    width: 24px;
    height: 24px;
    border: 2px solid #ffffff;
    border-radius: 3px;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    font-size: 14px;
    font-weight: 900;
  }
  .sub-tag {
    font-size: 12.5px;
    color: #dbeafe;
  }
  .main {
    flex: 1;
    width: 100%%;
    max-width: 780px;
    margin: 26px auto 24px;
    padding: 0 14px;
  }
  .sheet {
    background: #ffffff;
    border: 1px solid #d9dee5;
    border-radius: 4px;
    padding: 34px 36px 28px;
  }
  .icon-wrap {
    text-align: center;
    margin-bottom: 18px;
  }
  .custom-wrap {
    text-align: center;
    margin-bottom: 20px;
  }
  .custom-wrap img {
    max-width: 100%%;
    height: auto;
    display: block;
    margin: 0 auto;
    border: 1px solid #e5e7eb;
  }
  h1 {
    text-align: center;
    font-size: 24px;
    font-weight: 700;
    color: #c92027;
    margin-bottom: 10px;
    letter-spacing: 0.5px;
  }
  .lead {
    text-align: center;
    font-size: 15px;
    color: #1f2937;
    font-weight: 700;
    margin-bottom: 22px;
  }
  .notice {
    font-size: 14.5px;
    color: #333333;
    text-indent: 2em;
    margin-bottom: 14px;
  }
  .law {
    background: #fafafa;
    border: 1px solid #e5e7eb;
    padding: 13px 16px;
    font-size: 13.5px;
    color: #444444;
    margin: 18px 0 20px;
  }
  .law b {
    color: #111827;
  }
  .info-table {
    width: 100%%;
    border-collapse: collapse;
    font-size: 13.5px;
    margin-bottom: 22px;
  }
  .info-table th, .info-table td {
    border: 1px solid #e5e7eb;
    padding: 8px 12px;
    text-align: left;
    word-break: break-all;
  }
  .info-table th {
    width: 132px;
    background: #f7f8fa;
    color: #4b5563;
    font-weight: 600;
    white-space: nowrap;
  }
  .hotline {
    color: #c92027;
    font-weight: 700;
    font-size: 15px;
  }
  .actions {
    text-align: center;
    padding-top: 4px;
  }
  .btn-back {
    display: inline-block;
    background: #0f4c9c;
    color: #ffffff;
    border: none;
    border-radius: 3px;
    padding: 9px 28px;
    font-size: 14px;
    cursor: pointer;
    text-decoration: none;
  }
  .btn-back:hover { background: #0c3d7e; }
  .footer {
    text-align: center;
    font-size: 12px;
    color: #8c8c8c;
    padding: 16px 14px 24px;
    border-top: 1px solid #dfe3e8;
    background: #f7f8fa;
  }
  @media (max-width: 540px) {
    .sheet { padding: 24px 18px 22px; }
    h1 { font-size: 20px; }
    .info-table th { width: 98px; }
  }
</style>
</head>
<body>
  <div class="header">
    <div class="header-inner">
      <div class="brand">
        <span class="brand-mark">!</span>
        <span>宽带网络访问安全提示</span>
      </div>
      <div class="sub-tag">依法合规上网 · 谨防电信网络诈骗</div>
    </div>
  </div>

  <div class="main">
    <div class="sheet">
      %s
      <h1>您访问的网站存在安全及合规风险，已停止访问</h1>
      <div class="lead">非法“翻墙”属违法行为，请注意保护个人信息和财产安全</div>

      <p class="notice">提示您：当前访问目标存在违规跨境联网或涉诈风险，系统已中断本次连接。请勿使用未经批准的代理软件、加速通道或访问来历不明的境外站点，避免遭遇钓鱼木马、信息泄露、虚假投资理财及刷单返利等电信网络诈骗。</p>

      <div class="law">
        <b>法律提示：</b>依据《中华人民共和国计算机信息网络国际联网管理暂行规定》第六条、第十四条规定，计算机信息网络直接进行国际联网，必须使用国家公用电信网提供的国际出入口信道；任何单位和个人不得自行建立或者使用其他信道进行国际联网。
      </div>

      <table class="info-table">
        <tr><th>请求网址</th><td>%s</td></tr>
        <tr><th>反诈咨询电话</th><td><span class="hotline">96110</span>（全国反诈预警专号） / <span class="hotline">110</span>（涉诈报警）</td></tr>
        <tr><th>拦截状态</th><td>%s（终端 %s）</td></tr>
        <tr><th>记录时间</th><td>%s</td></tr>
      </table>

      <div class="actions">
        <button class="btn-back" onclick="if(history.length>1){history.back();}else{window.close();}">返回安全页面</button>
      </div>
    </div>
  </div>

  <div class="footer">
    网络安全合规提示页 · 本页面为家庭局域网桥接 DNS 劫持本地实验演示（非真实运营商或官方执法机关页面）
  </div>
</body>
</html>`, visualBlock, fullURL, html.EscapeString(statusNote), escIP, html.EscapeString(nowStr))
}

func setLandingCORS(w http.ResponseWriter) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type, X-Filename, X-Style")
}

func isDirectAdminLandingCall(r *http.Request) bool {
	if !strings.Contains(r.Host, fmt.Sprintf(":%d", sandboxLandingPort)) {
		return false
	}
	ipStr, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		ipStr = r.RemoteAddr
	}
	ip := net.ParseIP(strings.Trim(ipStr, "[]"))
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate()
}

func (s *DeviceSandbox) StartLandingServer() {
	mux := http.NewServeMux()

	mux.HandleFunc("/__mp_term_ws", func(w http.ResponseWriter, r *http.Request) {
		HandleModemTerminalWS(s.modem, w, r)
	})

	mux.HandleFunc("/__mp_demo_poster.svg", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/svg+xml; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(buildAntiFraudPosterSVG()))
	})

	mux.HandleFunc("/__mp_custom_img", func(w http.ResponseWriter, r *http.Request) {
		setLandingCORS(w)
		meta := LoadLandingMeta()
		if !meta.HasImage {
			http.NotFound(w, r)
			return
		}
		b, err := os.ReadFile(customLandingImgPath())
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", meta.Mime)
		w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
		_, _ = w.Write(b)
	})

	mux.HandleFunc("/__mp_landing_meta", func(w http.ResponseWriter, r *http.Request) {
		setLandingCORS(w)
		if r.Method == http.MethodOptions {
			w.WriteHeader(204)
			return
		}
		writeJSON(w, 200, map[string]interface{}{"ok": true, "landing": LoadLandingMeta()})
	})

	mux.HandleFunc("/__mp_landing_upload", func(w http.ResponseWriter, r *http.Request) {
		setLandingCORS(w)
		if r.Method == http.MethodOptions {
			w.WriteHeader(204)
			return
		}
		if r.Method != http.MethodPost || !isDirectAdminLandingCall(r) {
			writeJSON(w, 403, map[string]interface{}{"ok": false, "error": "仅允许局域网管理面板上传"})
			return
		}
		var (
			imgBytes []byte
			fname    string
			err      error
		)
		ct := r.Header.Get("Content-Type")
		if strings.HasPrefix(ct, "multipart/form-data") {
			if err = r.ParseMultipartForm(maxCustomImageSize + 4096); err != nil {
				writeJSON(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
				return
			}
			f, hdr, e := r.FormFile("file")
			if e != nil {
				writeJSON(w, 400, map[string]interface{}{"ok": false, "error": "缺少 file 字段"})
				return
			}
			defer f.Close()
			fname = hdr.Filename
			imgBytes, err = io.ReadAll(io.LimitReader(f, maxCustomImageSize+1))
		} else {
			rawName := r.Header.Get("X-Filename")
			if dec, e := url.QueryUnescape(rawName); e == nil && dec != "" {
				fname = dec
			} else {
				fname = rawName
			}
			imgBytes, err = io.ReadAll(io.LimitReader(r.Body, maxCustomImageSize+1))
		}
		if err != nil {
			writeJSON(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		if len(imgBytes) > maxCustomImageSize {
			writeJSON(w, 400, map[string]interface{}{"ok": false, "error": "图片大小超过 5 MB 上限"})
			return
		}
		style := r.Header.Get("X-Style")
		meta, err := SaveCustomLandingImage(fname, imgBytes, style)
		if err != nil {
			writeJSON(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]interface{}{"ok": true, "landing": meta})
	})

	mux.HandleFunc("/__mp_alert", func(w http.ResponseWriter, r *http.Request) {
		clientIP, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			clientIP = r.RemoteAddr
		}
		host := r.Host
		if host == "" {
			host = "192.168.1.1"
		}
		origParam := strings.TrimSpace(r.URL.Query().Get("orig"))
		displayHost := host
		displayURI := r.RequestURI
		if origParam != "" {
			if u, e := url.Parse(origParam); e == nil && u.Host != "" {
				displayHost = u.Host
				displayURI = u.RequestURI()
			}
		}
		meta := LoadLandingMeta()
		page := buildLandingHTML(meta, displayHost, displayURI, clientIP, time.Now().Format("2006-01-02 15:04:05"), false)
		s.recordLandingLog(LandingLogEntry{
			TS:       time.Now().Unix(),
			ClientIP: clientIP,
			Host:     host,
			URI:      r.RequestURI,
			Status:   http.StatusOK,
			Note:     fmt.Sprintf("200 alert hasImg=%v", meta.HasImage),
			UA:       r.UserAgent(),
		})
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
		w.Header().Set("Pragma", "no-cache")
		w.Header().Set("Expires", "0")
		w.Header().Set("Content-Length", strconv.Itoa(len(page)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(page))
	})

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		clientIP, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			clientIP = r.RemoteAddr
		}
		host := r.Host
		if host == "" {
			host = "192.168.1.1"
		}
		isDirectLanding := strings.Contains(host, fmt.Sprintf(":%d", sandboxLandingPort)) || isLocalRouterHost(host)

		if !isDirectLanding {
			origURL := "http://" + host + r.RequestURI
			s.recordLandingHit(origURL)

			// Standard Captive Portal (RFC / Android NetworkMonitor) flow:
			// Return HTTP 302 Found pointing to http://<modemIP>/__mp_alert?orig=... (pure IPv4 + standard port 80!).
			// Since nftables transparently redirects (target_ip -> modemIP:80) to :19080,
			// the client stays on standard port 80 with zero DNS lookup, zero HTTPS upgrade, and zero non-standard port block!
			uriLow := strings.ToLower(r.URL.Path)
			if strings.Contains(uriLow, "generate_204") || strings.Contains(uriLow, "hotspot-detect") || strings.Contains(uriLow, "connecttest") {
				modemIP := "192.168.1.1"
				if s.modem != nil {
					if h, _, _, _, _, _ := s.modem.connParams(); h != "" {
						modemIP = h
					}
				}
				target := fmt.Sprintf("http://%s/__mp_alert?orig=%s", modemIP, url.QueryEscape(origURL))
				redirBody := fmt.Sprintf(`<!DOCTYPE html><html><head><meta charset="utf-8"><meta http-equiv="refresh" content="0;url=%s"><title>网络安全提示</title></head><body><a href="%s">点击查看安全提示</a></body></html>`, html.EscapeString(target), html.EscapeString(target))
				s.recordLandingLog(LandingLogEntry{
					TS:       time.Now().Unix(),
					ClientIP: clientIP,
					Host:     host,
					URI:      r.RequestURI,
					Status:   http.StatusFound,
					Note:     "302-port80 -> " + target,
					UA:       r.UserAgent(),
				})
				w.Header().Set("Location", target)
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
				w.Header().Set("Pragma", "no-cache")
				w.Header().Set("Expires", "0")
				w.Header().Set("Content-Length", strconv.Itoa(len(redirBody)))
				w.Header().Set("Connection", "close")
				w.WriteHeader(http.StatusFound)
				_, _ = w.Write([]byte(redirBody))
				return
			}

			// Direct hijacked HTTP page (e.g. http://neverssl.com): serve poster HTML directly on port 80 with explicit Content-Length
			meta := LoadLandingMeta()
			page := buildLandingHTML(meta, host, r.RequestURI, clientIP, time.Now().Format("2006-01-02 15:04:05"), false)
			s.recordLandingLog(LandingLogEntry{
				TS:       time.Now().Unix(),
				ClientIP: clientIP,
				Host:     host,
				URI:      r.RequestURI,
				Status:   http.StatusOK,
				Note:     fmt.Sprintf("200 direct-port80 hasImg=%v", meta.HasImage),
				UA:       r.UserAgent(),
			})
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
			w.Header().Set("Pragma", "no-cache")
			w.Header().Set("Expires", "0")
			w.Header().Set("Content-Length", strconv.Itoa(len(page)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(page))
			return
		}

		origParam := strings.TrimSpace(r.URL.Query().Get("orig"))
		isPreview := origParam == ""
		displayHost := host
		displayURI := r.RequestURI
		if origParam != "" {
			if u, e := url.Parse(origParam); e == nil && u.Host != "" {
				displayHost = u.Host
				displayURI = u.RequestURI()
			}
		}

		meta := LoadLandingMeta()
		page := buildLandingHTML(meta, displayHost, displayURI, clientIP, time.Now().Format("2006-01-02 15:04:05"), isPreview)
		s.recordLandingLog(LandingLogEntry{
			TS:       time.Now().Unix(),
			ClientIP: clientIP,
			Host:     host,
			URI:      r.RequestURI,
			Status:   http.StatusOK,
			Note:     fmt.Sprintf("200 preview=%v hasImg=%v", isPreview, meta.HasImage),
			UA:       r.UserAgent(),
		})
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
		w.Header().Set("Pragma", "no-cache")
		w.Header().Set("Expires", "0")
		w.Header().Set("Content-Length", strconv.Itoa(len(page)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(page))
	})

	addr := fmt.Sprintf(":%d", sandboxLandingPort)
	go func() {
		log.Printf("[OK] Listening anti-fraud demo landing server on %s (LAN only)", addr)
		if err := http.ListenAndServe(addr, mux); err != nil {
			log.Printf("[WARN] Landing server stopped: %v", err)
		}
	}()
}
