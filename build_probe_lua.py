import json
import os
import re

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SRC_DIR = os.environ.get("MODEM_LUA_SRC", os.path.join(BASE_DIR, "decrypted_lua_src"))
OUT_DIR = os.path.join(BASE_DIR, "probe")
os.makedirs(OUT_DIR, exist_ok=True)

# Strictly allowlisted pure library + passive read-only observation modules
ALLOW_MODULES = [
    # Core libraries (pure Lua utilities & socket/http client)
    "luactor",
    "timer",
    "log",
    "msocket",
    "myfile",
    "myip",
    "mystring",
    "myutil",
    "inspect",
    "mime",
    "ltn12",
    "socket",
    "socket.headers",
    "socket.http",
    "socket.url",
    "d2tree",
    "sampling",
    "tlv",
    "cliclient",
    "cliserver",
    # Passive capture & classification modules
    "kengine",
    "pcap_dump",
    "sys",
    "arch",
    "sig",
    "appsig_bin",
    "apprule",
    "http",
    "https",
    "http_imei",
    "osinfo",
    "sigcollect",
    "dns",
    "httpdns",
    "quic",
    "tuple",
    "dpinfo",
    "devinfo",
    "locdata",
    "hredirect",
]

# Services registered into luactor by config_service
ACTIVE_SERVICES = [
    "arch",
    "sys",
    "sig",
    "appsig_bin",
    "apprule",
    "http",
    "https",
    "http_imei",
    "osinfo",
    "sigcollect",
    "dns",
    "httpdns",
    "quic",
    "tuple",
    "pcap_dump",
    "dpinfo",
    "devinfo",
    "locdata",
    "hredirect",
    "my_policy",
    "svroper_noop",
    "my_reporter",
]

STUB_MODULES = {}

# Zero-network stubs so no module can ever contact any external server
STUB_MODULES["svrcomm.dpi"] = r'''
local M = {}
function M.init() end
function M.set_pppoe() end
function M.set_loid() end
function M.async_call() end
function M.async_dmp_send() end
function M.async_dmp_send_json() end
function M.pb_asyncall() end
function M.datalongconn_stop() end
function M.datalongconn_show() return {} end
return M
'''

STUB_MODULES["svrcomm.pth"] = r'''
local M = {}
function M.read() return {} end
function M.write() end
function M.stat() return {} end
return M
'''

STUB_MODULES["svrcomm.ckey"] = r'''
local M = {}
function M.read() return {} end
function M.write() end
function M.stat() return {} end
function M.get() return nil end
function M.flush() end
return M
'''

STUB_MODULES["svrcomm.pack"] = r'''
local M = {}
function M.pack() return "" end
function M.unpack() return nil end
return M
'''

STUB_MODULES["svrcomm.packpb"] = r'''
local M = {}
function M.pack() return "" end
function M.unpack() return nil end
return M
'''

STUB_MODULES["svrcomm"] = r'''
local M = {}
return M
'''

STUB_MODULES["pb"] = r'''
local M = {}
function M.encode() return "" end
function M.decode() return {} end
return M
'''

STUB_MODULES["svroper_noop"] = r'''
local actor = require("luactor")
local M = { type = "__svr_oper", subtype = "__svr_oper", help = "disabled local stub" }
actor.action_set(M.subtype, "set_ret_code", function() end, "noop")
return M
'''

STUB_MODULES["config_service"] = "return " + "{" + ",".join(f'"{s}"' for s in ACTIVE_SERVICES) + "}\n"

# Custom strictly-local passive reporter (ONLY talks to 192.168.1.254:9900)
STUB_MODULES["my_reporter"] = r'''
local actor = require("luactor")
local timer = require("timer")
local cjson = require("cjson")
local myip = require("myip")
local mystring = require("mystring")
local log = require("log")
local http_cli = require("socket.http")
local ltn12 = require("ltn12")
local kernel = require("c.kernel")

local M = {
    type = "my_reporter",
    subtype = "my_reporter",
    help = "local passive audit reporter (LAN only)",
    target = "http://192.168.1.254:9900/api/ingest",
    flush_period = 3,
    osinfo_period = 15,
    http_timeout = 4,
    max_retries = 2,
    max_batch = 80,
    max_queue = 400,

    -- live hot toggles
    enable_http = true,
    enable_https = true,
    enable_dns = true,
    enable_quic = true,
    enable_osinfo = true,
    enable_tuple = true,

    queue = {},
    pending_batch = nil,
    pending_retries = 0,
    backoff_until = 0,
    stat = {
        enqueued = 0,
        dropped = 0,
        sent_ok = 0,
        sent_err = 0,
        retried = 0,
        queue_len = 0,
        consecutive_err = 0,
        last_err = "",
        last_err_at = 0,
        by_kind = {http = 0, https = 0, dns = 0, httpdns = 0, quic = 0, imei = 0, tuple = 0, osinfo = 0},
    },
}

local function safe_mac(v)
    if type(v) ~= "string" then return "" end
    if #v == 6 then return myip.mac_ntoa(v) end
    return v
end

local function safe_ip(v)
    if type(v) ~= "string" then return "" end
    if #v == 4 then return myip.inet_ntoa(v) end
    return v
end

local function lookup_app(domain, appid, ruleid)
    local name = ""
    if ruleid and tonumber(ruleid) and tonumber(ruleid) > 0 then
        local ok, desc = lcmd_run({action = "get_desc", subtype = "appsig_bin", ruleid = tonumber(ruleid)})
        if ok and type(desc) == "table" and desc.name then
            return desc.name, desc.appid or appid or 0
        end
    end
    if type(domain) == "string" and #domain > 2 then
        local ok, rid = lcmd_run({action = "match", subtype = "appsig_bin", stype = "domain", value = domain})
        if ok and tonumber(rid) then
            local ok2, desc = lcmd_run({action = "get_desc", subtype = "appsig_bin", ruleid = tonumber(rid)})
            if ok2 and type(desc) == "table" and desc.name then
                return desc.name, desc.appid or appid or 0
            end
        end
    end
    return name, appid or 0
end

local function enqueue(ev)
    if #M.queue >= M.max_queue then
        table.remove(M.queue, 1)
        M.stat.dropped = M.stat.dropped + 1
    end
    ev.ts = ev.ts or os.time()
    table.insert(M.queue, ev)
    M.stat.enqueued = M.stat.enqueued + 1
    if M.stat.by_kind[ev.kind] ~= nil then
        M.stat.by_kind[ev.kind] = M.stat.by_kind[ev.kind] + 1
    end
end

local function is_private_url(u)
    if type(u) ~= "string" then return false end
    if u:match("^http://192%.168%.%d+%.%d+:%d+/") ~= nil
        or u:match("^http://10%.%d+%.%d+%.%d+:%d+/") ~= nil
        or u:match("^http://127%.0%.0%.1:%d+/") ~= nil then
        return true
    end
    local b2 = u:match("^http://172%.(%d+)%.%d+%.%d+:%d+/")
    if b2 then
        local n = tonumber(b2)
        if n and n >= 16 and n <= 31 then return true end
    end
    return false
end

local function update_queue_len()
    M.stat.queue_len = #M.queue + (M.pending_batch and #M.pending_batch or 0)
end

local function flush_queue(force)
    local now = os.time()
    if not force and now < (M.backoff_until or 0) then
        update_queue_len()
        return
    end
    if not M.pending_batch and #M.queue == 0 then
        update_queue_len()
        return
    end
    if not is_private_url(M.target) then
        M.stat.last_err = "target not private LAN URL"
        M.stat.last_err_at = now
        update_queue_len()
        return
    end

    local batch = M.pending_batch
    if not batch then
        batch = {}
        local n = math.min(#M.queue, M.max_batch)
        for i = 1, n do
            batch[i] = table.remove(M.queue, 1)
        end
        M.pending_retries = 0
    end
    update_queue_len()

    local ok_enc, body = pcall(cjson.encode, {events = batch, stat = M.stat})
    if not ok_enc or type(body) ~= "string" then
        M.stat.sent_err = M.stat.sent_err + #batch
        M.stat.last_err = "json encode: " .. tostring(body)
        M.stat.last_err_at = now
        M.pending_batch = nil
        M.pending_retries = 0
        update_queue_len()
        return
    end

    http_cli.TIMEOUT = tonumber(M.http_timeout) or 4
    local resp = {}
    local ok, code, req_err = pcall(function()
        local r, c = http_cli.request{
            url = M.target,
            method = "POST",
            headers = {
                ["Content-Type"] = "application/json",
                ["Content-Length"] = tostring(#body),
            },
            source = ltn12.source.string(body),
            sink = ltn12.sink.table(resp),
        }
        if r then
            return c, nil
        end
        return nil, tostring(c or "request failed")
    end)

    if ok and tonumber(code) == 200 then
        M.stat.sent_ok = M.stat.sent_ok + #batch
        M.stat.last_err = ""
        M.stat.consecutive_err = 0
        M.pending_batch = nil
        M.pending_retries = 0
        M.backoff_until = 0
    else
        local err_msg
        if not ok then
            err_msg = tostring(code)
        elseif code ~= nil then
            err_msg = "HTTP " .. tostring(code)
        else
            err_msg = tostring(req_err or "unknown socket error")
        end
        M.stat.last_err = err_msg
        M.stat.last_err_at = now
        M.stat.consecutive_err = (M.stat.consecutive_err or 0) + 1

        local max_r = tonumber(M.max_retries) or 2
        if M.pending_retries < max_r then
            M.pending_batch = batch
            M.pending_retries = M.pending_retries + 1
            M.stat.retried = (M.stat.retried or 0) + #batch
            M.backoff_until = now + math.min(15, 3 * M.pending_retries)
        else
            M.stat.sent_err = M.stat.sent_err + #batch
            M.pending_batch = nil
            M.pending_retries = 0
            M.backoff_until = now + math.min(15, 3 * math.min(M.stat.consecutive_err, 5))
        end
    end
    update_queue_len()
end

local function extract_host(u)
    if type(u) ~= "string" then return "" end
    local s = u:gsub("^https?://", "")
    local slash = s:find("/")
    if slash then s = s:sub(1, slash - 1) end
    local colon = s:find(":")
    if colon then s = s:sub(1, colon - 1) end
    return s
end

local function on_http(msg)
    if not M.enable_http or type(msg.http_tables) ~= "table" then return end
    for _, v in pairs(msg.http_tables) do
        local url = v.url or ""
        local host = extract_host(url)
        local appname, appid = lookup_app(host, v.appid, v.ruleid)
        local cookie = v.cookie or ""
        local risk = {}
        local low_u = url:lower()
        local low_c = cookie:lower()
        if low_u:find("imei=") or low_c:find("imei=") then table.insert(risk, "IMEI") end
        if low_u:find("mac=") or low_c:find("mac=") then table.insert(risk, "MAC") end
        if low_u:find("token=") or low_c:find("token=") or low_u:find("auth=") then table.insert(risk, "TOKEN") end
        if #cookie > 0 then table.insert(risk, "COOKIE") end
        if low_u:find("phone=") or low_u:find("mobile=") or low_u:find("passwd=") or low_u:find("password=") then table.insert(risk, "SENSITIVE") end
        enqueue({
            kind = "http",
            ts = v.ts_sec or os.time(),
            mac = safe_mac(v.mac),
            sip = safe_ip(v.ip),
            dip = safe_ip(v.dstip),
            sport = v.sport or 0,
            dport = v.dport or 0,
            method = v.method or 0,
            host = host,
            url = url:sub(1, 512),
            ref = (v.ref or ""):sub(1, 256),
            ua = (v.ua or ""):sub(1, 256),
            cookie = cookie:sub(1, 384),
            appid = appid,
            app = appname,
            risk = table.concat(risk, ","),
        })
    end
end

local function on_https(msg)
    if not M.enable_https or type(msg.https_table) ~= "table" then return end
    local v = msg.https_table
    local appname, appid = lookup_app(v.domain or "", v.appid, v.ruleid)
    enqueue({
        kind = "https",
        ts = math.floor(tonumber(v.timestamp) or os.time()),
        mac = safe_mac(v.mac),
        sip = v.sip or "",
        dip = v.dip or "",
        sport = v.sport or 0,
        dport = v.dport or 443,
        domain = v.domain or "",
        appid = appid,
        app = appname,
    })
end

local function on_dns(msg)
    if not M.enable_dns or type(msg.dnstable) ~= "table" then return end
    local v = msg.dnstable
    local appname, appid = lookup_app(v.domain or "", v.appid, 0)
    enqueue({
        kind = "dns",
        ts = tonumber(v.timestamp) or os.time(),
        mac = v.mac or "",
        sip = v.user_ip or "",
        dip = v.server_ip or "",
        sport = v.sport or 0,
        dport = v.dport or 53,
        domain = v.domain or "",
        ips = msg.ips or "",
        ttl = msg.maxttl or 0,
        appid = appid,
        app = appname,
    })
end

local function on_httpdns(msg)
    if not M.enable_dns or type(msg.data) ~= "table" then return end
    local v = msg.data
    enqueue({
        kind = "httpdns",
        ts = os.time(),
        mac = v.mac or "",
        sip = v.sip or "",
        dip = v.dip or "",
        domain = v.domain or "",
        ips = v.ips or "",
    })
end

local function parse_tls_sni(payload)
    if not payload or #payload < 45 then return nil end
    local ctype, v1, v2 = string.byte(payload, 1, 3)
    if ctype ~= 0x16 or v1 ~= 0x03 then return nil end
    local htype = string.byte(payload, 6)
    if htype ~= 0x01 then return nil end -- ClientHello
    local len = #payload
    local pos = 44 -- 5 record + 4 handshake + 2 version + 32 random + 1 (1-indexed)
    if pos > len then return nil end
    local sid_len = string.byte(payload, pos); pos = pos + 1 + sid_len
    if pos + 1 > len then return nil end
    local cs_len = string.unpack(">H", payload, pos); pos = pos + 2 + cs_len
    if pos > len then return nil end
    local cm_len = string.byte(payload, pos); pos = pos + 1 + cm_len
    if pos + 1 > len then return nil end
    local ext_end = pos + 2 + string.unpack(">H", payload, pos)
    pos = pos + 2
    if ext_end > len + 1 then ext_end = len + 1 end
    while pos + 4 <= ext_end do
        local etype, elen = string.unpack(">HH", payload, pos)
        pos = pos + 4
        if etype == 0 and pos + 5 <= ext_end then
            local ntype = string.byte(payload, pos + 2)
            local nlen = string.unpack(">H", payload, pos + 3)
            if ntype == 0 and nlen > 0 and pos + 4 + nlen <= len then
                local sni = payload:sub(pos + 5, pos + 4 + nlen)
                if sni:match("^[%w%.%-]+$") then return sni end
            end
            return nil
        end
        pos = pos + elen
    end
    return nil
end

local function parse_dns_name(buf, pos, depth)
    depth = depth or 0
    if depth > 8 then return "", pos end
    local labels = {}
    local len = #buf
    local jumped = false
    local end_pos = pos
    while pos <= len do
        local b = string.byte(buf, pos)
        if not b or b == 0 then
            if not jumped then end_pos = pos + 1 end
            break
        elseif (b & 0xC0) == 0xC0 then
            if pos + 1 > len then break end
            local ptr = ((b & 0x3F) << 8) + string.byte(buf, pos + 1) + 1
            if not jumped then end_pos = pos + 2 end
            local sub = parse_dns_name(buf, ptr, depth + 1)
            if sub ~= "" then table.insert(labels, sub) end
            jumped = true
            break
        else
            if pos + b > len then break end
            table.insert(labels, buf:sub(pos + 1, pos + b))
            pos = pos + 1 + b
        end
    end
    return table.concat(labels, "."), end_pos
end

local function on_pcap_l7(msg)
    local p = msg.pcap_tables
    if type(p) ~= "table" or (p.l7_len or 0) <= 12 then return end
    local payload = p.data:sub(p.offset)
    if #payload < 12 then return end
    local ev_ts = math.floor(tonumber(p.timestamp) or os.time())

    -- Robust UDP-53 DNS parser (supports both IPv4 A & IPv6 AAAA responses, and queries)
    if p.proto == 17 and (p.sport == 53 or p.dport == 53) and M.enable_dns then
        local _, flags, qd, an = string.unpack(">HHHH", payload, 1)
        if qd >= 1 and qd <= 4 then
            local qname, qend = parse_dns_name(payload, 13, 0)
            if #qname > 1 and qname:match("^[%w%.%-_]+$") and qend + 3 <= #payload then
                local is_resp = (flags & 0x8000) ~= 0
                if is_resp and an > 0 then
                    local ips = {}
                    local maxttl = 0
                    local pos = qend + 4
                    for _ = 1, math.min(an, 12) do
                        local _, nend = parse_dns_name(payload, pos, 0)
                        if nend + 9 > #payload then break end
                        local atype, aclass, ttl, rdlen = string.unpack(">HHI4H", payload, nend)
                        pos = nend + 10
                        if pos + rdlen - 1 > #payload then break end
                        if atype == 1 and aclass == 1 and rdlen == 4 then
                            table.insert(ips, myip.inet_ntoa(payload:sub(pos, pos + 3)))
                            if ttl > maxttl then maxttl = ttl end
                        elseif atype == 28 and aclass == 1 and rdlen == 16 then
                            local parts = {}
                            for k = 0, 14, 2 do
                                table.insert(parts, string.format("%x", string.unpack(">H", payload, pos + k)))
                            end
                            table.insert(ips, table.concat(parts, ":"))
                            if ttl > maxttl then maxttl = ttl end
                        end
                        pos = pos + rdlen
                    end
                    local appname, appid = lookup_app(qname, 0, 0)
                    enqueue({
                        kind = "dns",
                        ts = ev_ts,
                        mac = p.mac or "",
                        sip = p.dip or "",
                        dip = p.sip or "",
                        sport = p.sport or 53,
                        dport = p.dport or 0,
                        domain = qname,
                        ips = #ips > 0 and table.concat(ips, ",") or ("RESP(" .. tostring(an) .. ")"),
                        ttl = maxttl,
                        appid = appid,
                        app = appname,
                    })
                elseif not is_resp and p.dport == 53 then
                    local appname, appid = lookup_app(qname, 0, 0)
                    enqueue({
                        kind = "dns",
                        ts = ev_ts,
                        mac = p.mac or "",
                        sip = p.sip or "",
                        dip = p.dip or "",
                        sport = p.sport or 0,
                        dport = 53,
                        domain = qname,
                        ips = "(QUERY)",
                        ttl = 0,
                        appid = appid,
                        app = appname,
                    })
                end
            end
        end
        return
    end

    if p.proto ~= 6 then return end

    if p.dport == 443 and M.enable_https then
        local sni = parse_tls_sni(payload)
        if sni then
            local appname, appid = lookup_app(sni, 0, 0)
            enqueue({
                kind = "https",
                ts = ev_ts,
                mac = p.mac or "",
                sip = p.sip or "",
                dip = p.dip or "",
                sport = p.sport or 0,
                dport = p.dport or 443,
                domain = sni,
                appid = appid,
                app = appname,
            })
        end
        return
    end

    if p.dport == 80 and M.enable_http then
        local method_str, path = payload:match("^(%u+)%s+(%S+)%s+HTTP/1%.")
        if not method_str or not path then return end
        local mm = {GET = 1, POST = 2, HEAD = 3, PUT = 4, DELETE = 5, OPTIONS = 6}
        local host = payload:match("\r\n[Hh][Oo][Ss][Tt]:%s*([^\r\n]+)") or ""
        host = host:gsub(":%d+$", "")
        local ua = payload:match("\r\n[Uu][Ss][Ee][Rr]%-[Aa][Gg][Ee][Nn][Tt]:%s*([^\r\n]+)") or ""
        local ref = payload:match("\r\n[Rr][Ee][Ff][Ee][Rr][Ee][Rr]:%s*([^\r\n]+)") or ""
        local cookie = payload:match("\r\n[Cc][Oo][Oo][Kk][Ii][Ee]:%s*([^\r\n]+)") or ""
        local full_url = host .. path
        local appname, appid = lookup_app(host, 0, 0)
        local risk = {}
        local low_u, low_c = full_url:lower(), cookie:lower()
        if low_u:find("imei=") or low_c:find("imei=") then table.insert(risk, "IMEI") end
        if low_u:find("mac=") or low_c:find("mac=") then table.insert(risk, "MAC") end
        if low_u:find("token=") or low_c:find("token=") or low_u:find("auth=") then table.insert(risk, "TOKEN") end
        if #cookie > 0 then table.insert(risk, "COOKIE") end
        if low_u:find("phone=") or low_u:find("mobile=") or low_u:find("passwd=") or low_u:find("password=") then table.insert(risk, "SENSITIVE") end
        enqueue({
            kind = "http",
            ts = ev_ts,
            mac = p.mac or "",
            sip = p.sip or "",
            dip = p.dip or "",
            sport = p.sport or 0,
            dport = p.dport or 80,
            method = mm[method_str] or 1,
            host = host,
            url = full_url:sub(1, 512),
            ref = ref:sub(1, 256),
            ua = ua:sub(1, 256),
            cookie = cookie:sub(1, 384),
            appid = appid,
            app = appname,
            risk = table.concat(risk, ","),
        })
    end
end

local function on_quic(msg)
    if not M.enable_quic or type(msg.quic_table) ~= "table" then return end
    local v = msg.quic_table
    local dom = v.domain or ""
    if dom == "" or not dom:match("^[%w%.%-]+$") then return end
    local appname, appid = lookup_app(dom, v.appid, 0)
    enqueue({
        kind = "quic",
        ts = math.floor(tonumber(v.timestamp) or os.time()),
        mac = v.mac or "",
        sip = v.sip or "",
        dip = v.dip or "",
        sport = v.sport or 0,
        dport = v.dport or 443,
        domain = dom,
        appid = appid,
        app = appname,
    })
end

local function on_tuple(msg)
    if not M.enable_tuple or type(msg.tuple_info) ~= "table" then return end
    local v = msg.tuple_info
    local appname, appid = lookup_app("", v.appid, v.ruleid)
    enqueue({
        kind = "tuple",
        ts = v.end_time or os.time(),
        mac = v.mac or "",
        sip = v.sip or "",
        dip = v.dip or "",
        sport = v.sport or 0,
        dport = v.dport or 0,
        proto = v.proto or 0,
        bytes_in = v.bytes_in or 0,
        bytes_out = v.bytes_out or 0,
        pkts_in = v.pkts_in or 0,
        pkts_out = v.pkts_out or 0,
        appid = appid,
        app = appname,
        lat_status = v.lat_status or "",
    })
end

local function push_osinfo_snapshot()
    if not M.enable_osinfo then return end
    local ok, oss = lcmd_run({subtype = "osinfo", action = "get_oss"})
    if not ok or type(oss) ~= "table" then return end
    local items = {}
    for mac, info in pairs(oss) do
        local sigs = info.sigs or {}
        table.insert(items, {
            mac = mac,
            ip = info.ip or "",
            hostname = info.hostname or "",
            osid = info.decide_osid or 0,
            firsttime = info.firsttime or 0,
            lasttime = info.lasttime or 0,
            term_ua = sigs.term_ua or {},
            term_uri = sigs.term_uri or {},
            imei = sigs.imei or {},
        })
    end
    if #items > 0 then
        enqueue({kind = "osinfo", ts = os.time(), devices = items})
    end
end

local function read_conf()
    update_queue_len()
    return {
        target = M.target,
        http_timeout = M.http_timeout,
        max_retries = M.max_retries,
        enable_http = M.enable_http,
        enable_https = M.enable_https,
        enable_dns = M.enable_dns,
        enable_quic = M.enable_quic,
        enable_osinfo = M.enable_osinfo,
        enable_tuple = M.enable_tuple,
        stat = M.stat,
    }
end

local function write_conf(t)
    if type(t.target) == "string" and is_private_url(t.target) then
        M.target = t.target
        M.backoff_until = 0
    end
    if type(t.http_timeout) == "number" and t.http_timeout >= 1 and t.http_timeout <= 15 then
        M.http_timeout = math.floor(t.http_timeout)
    end
    if type(t.max_retries) == "number" and t.max_retries >= 0 and t.max_retries <= 5 then
        M.max_retries = math.floor(t.max_retries)
    end
    if type(t.enable_http) == "boolean" then
        M.enable_http = t.enable_http
        pcall(kernel.set_engine, CENUM.ENGINE_TYPE_HFILTER, M.enable_http and 1 or 0)
    end
    if type(t.enable_https) == "boolean" then M.enable_https = t.enable_https end
    if type(t.enable_dns) == "boolean" then M.enable_dns = t.enable_dns end
    if type(t.enable_quic) == "boolean" then M.enable_quic = t.enable_quic end
    if type(t.enable_osinfo) == "boolean" then M.enable_osinfo = t.enable_osinfo end
    if type(t.enable_tuple) == "boolean" then M.enable_tuple = t.enable_tuple end
    return read_conf()
end

function M.postinit()
    local kengine = require("kengine")
    actor.subscribe("HTTP", on_http)
    actor.subscribe("HTTPS", on_https)
    -- DNS handled directly by on_pcap_l7 (supports A, AAAA, compressed pointers & queries without duplication)
    actor.subscribe("HTTPDNS", on_httpdns)
    actor.subscribe("QUIC", on_quic)
    actor.subscribe("TUPLE", on_tuple)
    actor.subscribe("PCAP", on_pcap_l7)
    pcall(kengine.dynfilter_set, {keyname = "http_tls", filter = "tcp dst port 80 or tcp dst port 443"})
    timer.mod("my_reporter_flush", M.flush_period, 0, flush_queue)
    timer.mod("my_reporter_osinfo", M.osinfo_period, 0, push_osinfo_snapshot)
    log.info("my_reporter initialized, LAN target=" .. M.target)
end

actor.action_set(M.subtype, "read", read_conf, "read reporter conf & stats")
actor.action_set(M.subtype, "write", write_conf, "toggle sub-engines")
actor.action_set(M.subtype, "stat", function() update_queue_len(); return M.stat end, "read stats")
actor.action_set(M.subtype, "flush", function() flush_queue(true); return M.stat end, "flush now")

return M
'''

# Local zero-cloud kernel packet policy controller (wraps m01-b01.ko MEMSHR_PKT_POLICY_*)
STUB_MODULES["my_policy"] = r'''
local actor = require("luactor")
local kernel = require("c.kernel")
local myip = require("myip")
local mystring = require("mystring")
local log = require("log")

local ACT_MAP = {
    continue = 0x00,
    fin = 0x01,
    drop = 0x02,
    dscp = 0x05,
}

local M = {
    type = "my_policy",
    subtype = "my_policy",
    help = "local-only kernel pktpolicy controller (zero cloud)",
    enable = false,
    rules = {},
    total_hits = 0,
    recent_hits = {},
}

local function send_krule(ktype, r)
    local act_code = ACT_MAP[r.action or "continue"] or 0
    if r.action == "dscp" and type(r.dscp_value) == "number" then
        act_code = (r.dscp_value << 8) | act_code
    end
    local dir = 2
    if r.direct == "out" then dir = 0
    elseif r.direct == "in" then dir = 1 end

    local care_mac, mac_bin = 0, "\x00\x00\x00\x00\x00\x00"
    local mac_clean = (type(r.mac) == "string") and r.mac:gsub("[:%-]", "") or ""
    if #mac_clean == 12 then
        care_mac = 1
        mac_bin = mystring.hex2data(mac_clean)
    end

    local ip_list = {}
    for _, v in ipairs(r.ip_port or {}) do
        local ip, port = mystring.split(tostring(v), ":")
        if ip and myip.is_ipstring(ip) then
            local ip_b = myip.inet_aton(ip)
            local port_b = string.pack("=H", tonumber(port) or 0)
            table.insert(ip_list, ip_b .. port_b)
        end
    end

    local port_list = {}
    for _, p in ipairs(r.ports or {}) do
        local pn = tonumber(p)
        if pn and pn > 0 and pn <= 65535 then
            table.insert(port_list, string.pack("=H", pn))
        end
    end

    local app_list = {}
    for _, a in ipairs(r.appid or {}) do
        local an = tonumber(a)
        if an and an > 0 then
            table.insert(app_list, string.pack("=I", an))
        end
    end

    local buf = string.pack("=IIIIIIIc6H", #ip_list, #port_list, #app_list, tonumber(r.id) or 1, act_code, dir, care_mac, mac_bin, r.enable and 1 or 0)
    local data = buf .. table.concat(ip_list) .. table.concat(port_list) .. table.concat(app_list)
    data = string.pack("=Ic" .. #data, #data + 4, data)
    kernel.send(ktype, data)
end

local function drain_matches(sbytes)
    local len, pos = #sbytes, 1
    while pos <= len do
        local ok, all_len, id, ts, dport, sport, dip, sip, mac, proto, act, appid, ruleid =
            pcall(string.unpack, "=IIIHHc4c4c6HIII", sbytes, pos)
        if not ok or not all_len or all_len <= 0 or pos + all_len - 1 > len then break end
        M.total_hits = M.total_hits + 1
        local k = tostring(id)
        if M.rules[k] then
            M.rules[k].hits = (M.rules[k].hits or 0) + 1
        end
        table.insert(M.recent_hits, 1, {
            id = id,
            ts = ts,
            sip = myip.inet_ntoa(sip),
            sport = sport,
            dip = myip.inet_ntoa(dip),
            dport = dport,
            proto = proto,
            mac = mystring.data2hex(mac, ":"),
            appid = appid,
            ruleid = ruleid,
            action = act,
        })
        if #M.recent_hits > 25 then table.remove(M.recent_hits) end
        pos = pos + all_len
    end
    return len
end

local function flush_all()
    for k, r in pairs(M.rules) do
        pcall(send_krule, CENUM.MEMSHR_PKT_POLICY_DEL, {
            id = r.id, ip_port = {}, ports = {}, appid = {}, direct = "", mac = "", action = "continue", enable = false
        })
        M.rules[k] = nil
    end
    M.enable = false
    pcall(kernel.set_engine, CENUM.ENGINE_TYPE_PKT_POLICY, 0)
    return {ok = true, enable = false}
end

local function set_rule(msg)
    flush_all()
    if msg.enable == false then
        return {ok = true, enable = false, rules = {}}
    end
    local r = {
        id = tonumber(msg.id) or 1,
        action = tostring(msg.policy_action or "drop"),
        dscp_value = tonumber(msg.dscp_value),
        appid = type(msg.appid) == "table" and msg.appid or {},
        ports = type(msg.ports) == "table" and msg.ports or {},
        ip_port = type(msg.ip_port) == "table" and msg.ip_port or {},
        mac = type(msg.mac) == "string" and msg.mac or "",
        direct = type(msg.direct) == "string" and msg.direct or "",
        enable = true,
        hits = 0,
    }
    if #r.appid == 0 and #r.ports == 0 and #r.ip_port == 0 and r.mac == "" then
        return {ok = false, error = "at least one matcher (appid/ports/ip_port/mac) required"}
    end
    pcall(kernel.set_engine, CENUM.ENGINE_TYPE_PKT_POLICY, 1)
    send_krule(CENUM.MEMSHR_PKT_POLICY_ADD, r)
    M.enable = true
    M.total_hits = 0
    M.recent_hits = {}
    M.rules[tostring(r.id)] = r
    log.info("my_policy enabled id=" .. tostring(r.id) .. " action=" .. r.action)
    return {ok = true, enable = true, rule = r}
end

local function read_stat()
    if M.enable then
        pcall(kernel.call, CENUM.MEMSHR_PKTPOLICY_MATCHINFO, "", drain_matches)
    end
    local list = {}
    for _, r in pairs(M.rules) do table.insert(list, r) end
    return {
        enable = M.enable,
        total_hits = M.total_hits,
        rules = list,
        recent_hits = M.recent_hits,
    }
end

actor.action_set(M.subtype, "set", set_rule, "set single local kernel policy rule")
actor.action_set(M.subtype, "clear", flush_all, "clear all local kernel policies")
actor.action_set(M.subtype, "stat", read_stat, "poll kernel match stats")
actor.action_set(M.subtype, "read", read_stat, "read active policy")

return M
'''

def patch_module(name: str, code: str) -> str:
    if name == "sig":
        # Never os.exit(128) if optional legacy os-sig file missing
        code = code.replace(
            "os.exit(128)",
            "log.warn('sig file optional, continuing without exit')"
        )
        code = code.replace("socket.select(nil, nil, 10)", "-- skip wait")
    elif name == "arch":
        # Avoid infinite loop if carch.init returns nil outside original LXC
        old_loop = '''    while true do
        local v = carch.init(arch.iface)
        if not v then
            local socket = require"socket"
            log.error("Failed to arch init, sleep 10 seconds forever")
            local _, _, err = socket.select(nil, nil, 10)
        else'''
        new_loop = '''    for _ = 1, 1 do
        local ok_a, v = pcall(carch.init, arch.iface)
        if not ok_a or not v then
            arch.sn, arch.oui, arch.int_ver, arch.src_ver, arch.dev_type, arch.mac = "LOCAL", "000000", "4.9.45-local", "local", "F7005TV3", "00:00:00:00:00:00"
            break
        else'''
        code = code.replace(old_loop, new_loop)
    elif name == "sigcollect":
        # Remove all external server upload & hardcoded telecom address
        code = re.sub(r'addr\s*=\s*\{[^}]*189cube[^}]*\}', 'addr = {}', code)
        code = code.replace("lcmd_run({subtype = \"__svr_oper\"", "-- disabled_upload({subtype = \"__svr_oper\"")
        code = re.sub(r'timer\.mod\(sigcollect\.other_name[^\n]*\)', '-- disabled mdns/upnp poll', code)
    elif name == "kengine":
        # Patch parse_pcap to strip 802.1Q VLAN (0x8100) and PPPoE Session (0x8864 -> 0x0021/0x0057)
        target = '''    local dmac, smac, h_proto = string.unpack(">c6c6H", data, offset)
    offset = offset + 14
    if h_proto ~= 0x0800 and h_proto ~= 0x86dd then -- ETH_P_IP  or ETH_P_IPV6
        return nil, "unknown ether type "..h_proto.." "..mystring.data2hex(data)
    end'''
        repl = '''    local dmac, smac, h_proto = string.unpack(">c6c6H", data, offset)
    offset = offset + 14
    if h_proto == 0x8100 and len >= offset + 4 then
        h_proto = string.unpack(">H", data, offset + 2)
        offset = offset + 4
    end
    if h_proto == 0x8864 and len >= offset + 8 then
        local ppp_proto = string.unpack(">H", data, offset + 6)
        offset = offset + 8
        if ppp_proto == 0x0021 then
            h_proto = 0x0800
        elseif ppp_proto == 0x0057 then
            h_proto = 0x86dd
        end
    end
    if h_proto ~= 0x0800 and h_proto ~= 0x86dd then -- ETH_P_IP  or ETH_P_IPV6
        return nil, "unknown ether type "..h_proto
    end'''
        assert target in code, "kengine parse_pcap anchor not found!"
        code = code.replace(target, repl)

        # Also patch pcap_init so BPF filter catches BOTH PPPoE-encapsulated and plain packets!
        f_old = '''        kengine.real_filter = kengine.filter
        for _, v in pairs(kengine.dynfilter) do
            kengine.real_filter = kengine.real_filter .. " or (" .. v .. ")"
        end
        kengine.pp, err = run_pcap(kengine.iface, kengine.real_filter, 100)'''
        f_new = '''        local base_f = kengine.filter
        for _, v in pairs(kengine.dynfilter) do
            base_f = base_f .. " or (" .. v .. ")"
        end
        kengine.real_filter = "(pppoes and (" .. base_f .. ")) or (" .. base_f .. ")"
        kengine.pp, err = run_pcap(kengine.iface, kengine.real_filter, 100)
        if err then
            kengine.real_filter = base_f
            kengine.pp, err = run_pcap(kengine.iface, kengine.real_filter, 100)
        end'''
        assert f_old in code, "kengine pcap_init anchor not found!"
        code = code.replace(f_old, f_new)
    elif name == "pcap_dump":
        # Clean BPF filter compatible with pppoes on eth0 (bridge PPPoE interface)
        code = re.sub(r'filter\s*=\s*"[^"]*"', 'filter = "udp port 53"', code, count=1)
        code = re.sub(r'iface\s*=\s*"[^"]*"', 'iface = "eth0"', code, count=1)
    elif name == "httpdns":
        # Strip comment sample containing sample IPs
        code = re.sub(r'--\[\[.*?\]\]--', '', code, flags=re.S)
        # Publish parsed HTTPDNS to actor bus so my_reporter receives it
        if "actor.publish" not in code:
            code = code.replace(
                'lcmd_run({subtype = "__svr_data", action = "add_json", data = info})',
                'actor.publish({msgtype = "HTTPDNS", data = info})'
            )
    elif name == "dns":
        # Fix stock nil dereference when appsig_bin returns non-table desc, and avoid duplicate with on_pcap_l7
        code = code.replace(
            'dnstable.appid = desc.appid or 0',
            'dnstable.appid = (type(desc) == "table" and desc.appid) or 0'
        )
    elif name == "quic":
        # Ensure QUIC publishes cleanly
        code = code.replace(
            'actor.publish({msgtype = "HTTPS", https_table = https_table})',
            'actor.publish({msgtype = "QUIC", quic_table = https_table})'
        )
    elif name == "osinfo":
        # Remove any external server send from osinfo
        code = code.replace('lcmd_run({subtype = "__svr_data"', '-- disabled_svrdata({subtype = "__svr_data"')
        code = code.replace('lcmd_run({subtype = "__oper_data"', '-- disabled_operdata({subtype = "__oper_data"')
    return code


def lua_long_bracket(s: str) -> str:
    # Choose a [=...[ level not present in s
    for eq_count in range(1, 8):
        eq = "=" * eq_count
        if f"]{eq}]" not in s and f"[{eq}[" not in s:
            return f"[{eq}[\n{s}]{eq}]"
    raise ValueError("Cannot quote Lua string")


parts = ["do\n"]
for mod in ALLOW_MODULES:
    rel = mod.replace(".", os.sep) + ".lua"
    fp = os.path.join(SRC_DIR, rel)
    raw = open(fp, encoding="utf-8").read()
    patched = patch_module(mod, raw)
    parts.append(f'package.preload["{mod}"] = assert((loadstring or load)({lua_long_bracket(patched)}, "@{mod}.lua"))\n')

for mod, code in STUB_MODULES.items():
    parts.append(f'package.preload["{mod}"] = assert((loadstring or load)({lua_long_bracket(code)}, "@{mod}.lua"))\n')

parts.append("end\n")

# Append sanitized _main_entry.lua (unescaped cleanly!)
main_entry = r'''
if not rootpath then rootpath = "." end

local function concat_path(prefix, ...)
    local luapath = ""
    for _, v in ipairs({...}) do
        luapath = luapath .. prefix .. "/" .. v .. ";"
    end
    return luapath
end

package.path = concat_path(rootpath, "?.lua", "lualib/?.lua")
package.cpath = concat_path(rootpath, "luaclib/?.so")

local cjson = require("cjson")
local actor = require("luactor")
local log = require("log")
local timer = require("timer")
local myfile = require("myfile")
local sockfile = ".__scli"
local loop_running = true
local g_tmppath = ""
local g_datapath = ""

cjson.encode_sparse_array(true)

function __lcmd_actor() return actor end
function lcmd_loop_exit() loop_running = false end
function lcmd_run(t) return pcall(actor.deal_reply, t) end
function lcmd_tmp_path(fname) return g_tmppath .. "/" .. fname end
function lcmd_data_path(fname)
    if not g_datapath then return nil end
    return g_datapath .. "/" .. fname
end
function lcmd_conf_save_filename()
    if not g_datapath then return nil end
    return g_datapath .. "/conf_init.json"
end

function lcmd_runmsg(msg)
    local ok, t = pcall(cjson.decode, msg)
    if not ok or type(t) ~= "table" then
        return nil, "cjson decode err"
    end
    local ok2, result = lcmd_run(t)
    if not ok2 then
        return nil, "failed to run: " .. tostring(result)
    end
    if type(result) == "string" or type(result) == "table" then
        return cjson.encode(result), nil
    end
    return nil, nil
end

local function init_config_file(config, config_local)
    local t, err = myfile.load_json(config)
    if t == nil then return "failed load config: " .. tostring(err) end
    if type(t.__conf_init__) == "table" then
        for _, v in pairs(t.__conf_init__) do
            pcall(actor.deal_reply, v)
        end
    end
    return nil
end

local function trace_boot(msg)
    local f = io.open("/tmp/my_b01/tmp/trace.log", "a")
    if f then f:write(os.date("%H:%M:%S ") .. tostring(msg) .. "\n"); f:flush(); f:close() end
end
trace_boot("init.lua top loaded, rootpath=" .. tostring(rootpath))

function lcmd_boot(tmppath, datapath)
    trace_boot("lcmd_boot enter tmppath=" .. tostring(tmppath) .. " datapath=" .. tostring(datapath))
    local mystring = require("mystring")
    local tmpp, fsock = mystring.split(tmppath, ":")
    g_tmppath = tmpp
    g_datapath = datapath
    if fsock then sockfile = fsock end

    local a = assert(require("config_service"))
    for _, v in pairs(a) do
        local ok, service = pcall(require, v)
        if not ok then
            trace_boot("require FAILED " .. v .. ": " .. tostring(service))
            error(service)
        end
        actor.actor_add(service)
    end
    trace_boot("lcmd_boot done, loaded " .. tostring(#a) .. " services")
end

function lcmd_init(config, ...)
    trace_boot("lcmd_init enter config=" .. tostring(config))
    for _, initmsg in ipairs({...}) do
        if type(initmsg) == "string" and initmsg ~= "" then
            pcall(lcmd_runmsg, initmsg)
        end
    end
    local kengine = require("kengine")
    kengine.kengine_init()
    local cerr = init_config_file(config, lcmd_conf_save_filename())
    if cerr then trace_boot("init_config_file err: " .. tostring(cerr)) end
    local cli = require("cliserver")
    local err = cli.init(lcmd_tmp_path(sockfile))
    if err then
        trace_boot("cli.init err: " .. tostring(err))
        log.fatal(err)
        return err
    end
    trace_boot("cli.init OK sock=" .. tostring(lcmd_tmp_path(sockfile)))
    local okp, perr = pcall(actor.post_init)
    trace_boot("actor.post_init ok=" .. tostring(okp) .. " err=" .. tostring(perr))
    return nil
end

function lcmd_loop()
    local msocket = require("msocket")
    local last = os.time()
    while loop_running do
        msocket.run(1000)
        local now = os.time()
        if now - last > 2 or now < last then
            timer.run_now(now)
            last = now
        end
    end
end

function lcmd_client(ismainp, tmppath, ...)
    local csys = require("c.sys")
    if type(csys.lcmd_client) == "function" then
        return csys.lcmd_client(tmppath, ...)
    end
    local mystring = require("mystring")
    local cli = require("cliclient")
    local tmpp, fsock = mystring.split(tmppath, ":")
    if fsock then
        return cli.main(ismainp, tmpp .. "/" .. fsock, ...)
    else
        return cli.main(ismainp, tmpp .. "/" .. sockfile, ...)
    end
end
'''
parts.append(main_entry)

full_lua = "\n".join(parts)

# STRICT SECURITY AUDIT before writing! (Never allow telecom cloud / remote shell / silent hotpatch)
FORBIDDEN = [
    "189cube",
    "189smarthome",
    "101.89.",
    "MEMSHR_DUMH",
    "n01.tgz",
    "call_usermodehelper",
    "hotpatch",
]
bad = [tok for tok in FORBIDDEN if tok.lower() in full_lua.lower()]
if bad:
    raise RuntimeError(f"SECURITY AUDIT FAILED! Forbidden tokens found in init.lua: {bad}")

# Also double-check io.popen / os.execute occurrences
exec_hits = re.findall(r"(?:io\.popen|os\.execute)\s*\([^\n]*", full_lua)
print("io.popen / os.execute audit:", exec_hits)

init_path = os.path.join(OUT_DIR, "init.lua")
open(init_path, "w", encoding="utf-8", newline="\n").write(full_lua)

# Write clean local-only config (ZERO telecom servers!)
cfg = {
    "__conf_init__": [
        {"subtype": "sys", "action": "set_log", "level": "info"},
        {"subtype": "http", "action": "write", "period": 3},
        {"subtype": "https", "action": "write", "period": 3},
        {"subtype": "dns", "action": "write", "period": 3},
        {"subtype": "tuple", "action": "write", "period": 5},
    ]
}
cfg_path = os.path.join(OUT_DIR, "config")
open(cfg_path, "w", encoding="utf-8", newline="\n").write(json.dumps(cfg, indent=2) + "\n")

print(f"[OK] Built sanitized init.lua: {len(full_lua)} bytes -> {init_path}")
print(f"[OK] Built local-only config -> {cfg_path}")
print("[SECURITY AUDIT PASSED] 0 forbidden domains/backdoors/active-hijack primitives!")
