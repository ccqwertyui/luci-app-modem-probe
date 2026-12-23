do

package.preload["luactor"] = assert((loadstring or load)([=[
local log = require"log"
local cj = require"cjson"
local pb = require"pb"
local mime = require"mime"

local actor = {
    action = {},                -- all actions store here, using subtype as key
    help = {},                  -- subtype helps
    mysubscribe = {},           -- subscribe/publish 
    sindex = 0,                 -- subscribe index for unsubscribe
    postinit = {}, 
    pbtype = {},               -- protobuf type
    pbcnt = {},                 -- publish count
    orgfunc = {},               -- record original func

    extperm = {                 -- external call permission control
    --[[
        enable = true,
        whitelist = {
            sys = {},           -- empty table {} means that all actions of this subtype are permitted
            arch = {
                read = true,
            },
        },
    ]]--
    },
}

-- upload type
-- pbtype 
function actor.pbtype_add(uploadtype, pbtype)
    if uploadtype == nil or pbtype == nil then
        return "Empty pbtype and subtype, add failed"
    end
    actor.pbtype[uploadtype] = pbtype
end

function actor.pbtype_get(uploadtype)
    return actor.pbtype[uploadtype] 
end

function actor.publish(msg)
    assert(msg.msgtype)
    if type(actor.mysubscribe[msg.msgtype]) == "table" then
        actor.pbcnt[msg.msgtype] = actor.pbcnt[msg.msgtype] + 1
        for _, v in pairs(actor.mysubscribe[msg.msgtype]) do
            v(msg)
        end
    end
end

function actor.subscribe(msgtype, func)
    assert(msgtype and func)
    if not actor.mysubscribe[msgtype] then
        actor.pbcnt[msgtype] = 0
        actor.mysubscribe[msgtype] = {}
    end
    actor.sindex = actor.sindex + 1
    actor.mysubscribe[msgtype][actor.sindex] = func
    return actor.sindex
end

function actor.unsubscribe(msgtype, index)
    assert(msgtype and index)
    if actor.mysubscribe[msgtype] and actor.mysubscribe[msgtype][index] then
        actor.mysubscribe[msgtype][index] = nil
    end
end

function actor.actor_add(service)
    if type(service.help) ~= "string" or service.help == "" then
        return "Empty help string, Must not allowed"
    end

    if service.type == nil and service.subtype == nil then
        return "Empty type and subtype, at least only one type"
    end

    if service.type == nil then service.type = "lua_cmd" end
    if service.subtype == nil then service.subtype = service.type end

    if actor.help[service.subtype] then
        return "Duplicate subtype "..service.subtype
    end

    if type(service.postinit) == "function" then
        table.insert(actor.postinit, service.postinit)
    end

    actor.help[service.subtype] = {help = service.help, type = service.type}
end

function actor.actor_del(subtype)
    if type(subtype) == "string" then
        actor.help[subtype] = nil
        actor.action[subtype] = nil
    end
end

local function actor_help_subtype(types, subtype)
    local msg = {}
    if subtype == nil and types == nil then
        log.info("will get all help")
        for k, v in pairs(actor.help) do 
            table.insert(msg, {type = v.type, subtype = k, help = v.help})
        end
        return msg
    elseif subtype == nil and types =="lua_cmd" then
        log.info("will get lua_cmd all subtype help")
        for k, v in pairs(actor.help) do 
            if v.type == types then
                table.insert(msg, {type = v.type, subtype = k, help = v.help})
            end
        end
        return msg
    elseif subtype == nil then 
        subtype = types
    end

    local v = actor.help[subtype] 
    log.info("will get "..subtype.." help")
    if v then
        msg = {type = v.type, subtype = subtype, help = v.help, actions = {}}
        if actor.action[subtype] then
            for k, _ in pairs(actor.action[subtype]) do
                table.insert(msg.actions, k)
            end
        end
    end

    return msg
end

local function actor_help_action(types, subtype, name)
    if name == nil then
        return actor_help_subtype(types, subtype)
    end

    if subtype == nil then
        subtype = types
    end

    log.info("will get action '"..name.."' help with subtype "..subtype)
    local v = actor.action[subtype]
    if v and v[name] then
        return v[name].desc
    end

    return {}
end

local function action_get(subtype, name)
    local t = actor.action[subtype]
    if t and t[name] and type(t[name].func) == "function" then
        return t[name].func, nil
    end

    return nil, "No such action for subtype '"..subtype.."' action '"..name.."', failed to deal reply"
end

local function set_all_luacmd(t)
    for _, v in pairs(t) do
        if v.subtype then
            local func, err = action_get(v.subtype, "write")
            -- log.error(string.format("will write %s with %s", v.subtype, cj.encode(v)))
            if err then
                log.warn(err)
            else
                func(v)
            end
        end
    end
end

local function traversal_service(t)
    if type(t.action) ~= "string" then
        log.error("traversal service error: action ", type(t.action), cj.encode(t))
        return
    end
    log.info("Empty type and subtype, will traversal all service with action "..t.action)
    local tt = {}
    for k, v in pairs(actor.action) do
        if v[t.action] and type(v[t.action].func) == "function" then
            local result = v[t.action].func(t)
            if type(result) == "table" then
                table.insert(tt, result)
            end
        end
    end

    return tt
end

local function extperm_permitted(t, extperm)
    if not extperm.enable then
        return true
    end
    if t.subtype == nil or t.action == nil then
        return false
    end
    local pinfo = extperm.whitelist[t.subtype]
    if pinfo == nil then
        return false
    end
    if not next(pinfo) then
        -- empty table {} means that all actions of this subtype are permitted
        return true
    end
    if pinfo[t.action] then
        return true
    end
    return false
end

function actor.extperm_set(t)
    if type(t.enable) == "boolean" then
        actor.extperm.enable = t.enable
    end
    if type(t.whitelist) == "table" then
        local whitelist = {}
        for subtype, v in pairs(t.whitelist) do
            if type(v) == "table" then
                whitelist[subtype] = {}
                for _, action in ipairs(v) do
                    whitelist[subtype][action] = true
                end
            end
        end
        actor.extperm.whitelist = whitelist
    end
end

function actor.extperm_get()
    local t = {
        enable = actor.extperm.enable and true or false,
        whitelist = {},
    }
    if actor.extperm.whitelist then
        for subtype, v in pairs(actor.extperm.whitelist) do
            t.whitelist[subtype] = {}
            for action, _ in pairs(v) do
                table.insert(t.whitelist[subtype], action)
            end
        end
    end
    return t
end

local function service_func_reload(t)
    if type(t.funcm) ~= "table" then
        log.error("reload service func error: no func")
        return
    end
    if t.type == nil and t.subtype == nil then
        log.error("reload service func error: no type and subtype")
        return
    end
    if t.subtype == nil then
        t.subtype = t.type
    end
    local ok, service = pcall(require, t.subtype)
    if not ok then
        log.error("reload service func error: non-exist type ", t.subtype)
        return
    end
    for funcname, funcb64str in pairs(t.funcm) do
        if type(service[funcname]) == "function" then
            local funcstr = mime.unb64(funcb64str)
            local ff, err = load(funcstr)
            if type(ff) ~= "function" then
                log.error("reload service func error: load failed ", funcname)
            else
                local func = ff()
                if type(func) ~= "function" then
                    log.error("reload service func error: no func for ", funcname)
                else
                    if not actor.orgfunc[t.subtype] then
                        actor.orgfunc[t.subtype] = {}
                    end
                    if not actor.orgfunc[t.subtype][funcname] then
                        -- save the original func
                        actor.orgfunc[t.subtype][funcname] = service[funcname]
                    end
                    service[funcname] = func
                end
            end
        end
    end
end

local function service_func_reloaded_reset(t)
    if t.type == nil and t.subtype == nil then
        log.error("service_func_reloaded_reset error: no type and subtype")
        return
    end
    if t.subtype == nil then
        t.subtype = t.type
    end
    if not actor.orgfunc[t.subtype] then
        return
    end
    local ok, service = pcall(require, t.subtype)
    if not ok then
        log.error("service_func_reloaded_reset error: non-exist type ", t.subtype)
        return
    end
    if type(t.funcnames) ~= "table" then
        for funcname, func in pairs(actor.orgfunc[t.subtype]) do
            if type(service[funcname]) == "function" then
                service[funcname] = func
            end
        end
        actor.orgfunc[t.subtype] = nil
    else
        for _, funcname in ipairs(t.funcnames) do
            if actor.orgfunc[t.subtype][funcname] then
                service[funcname] = actor.orgfunc[t.subtype][funcname]
                actor.orgfunc[t.subtype][funcname] = nil
            end
        end
        if not next(actor.orgfunc[t.subtype]) then
            actor.orgfunc[t.subtype] = nil
        end
    end
end

local function service_func_reloaded_list(t)
    if t.subtype == nil then
        t.subtype = t.type
    end
    local r = {}
    for subtype, v in pairs(actor.orgfunc) do
        if not t.subtype or t.subtype == subtype then
            r[subtype] = {}
            for funcname, _ in pairs(v) do
                table.insert(r[subtype], funcname)
            end
        end
    end
    return r
end

function actor.deal_reply(t)
    -- non-main_process, need check permission
    if t.nonmainp and not extperm_permitted(t, actor.extperm) then
        return
    end

    -- log.info(cj.encode(t)), MUST NOT PRINT, for t will has function
    if t.action == "help" then
        if t.name == nil then
            return actor_help_subtype(t.type, t.subtype)
        else
            return actor_help_action(t.type, t.subtype, t.name)
        end
    end

    if t.action == "func_reload" then
        return service_func_reload(t)
    elseif t.action == "func_reloaded_reset" then
        return service_func_reloaded_reset(t)
    elseif t.action == "func_reloaded_list" then
        return service_func_reloaded_list(t)
    end

    if t.type == nil and t.subtype == nil then
        return traversal_service(t)
    end

    if t.subtype == nil then
        if t.type == "lua_cmd" and type(t.all_conf) == "table" then
            set_all_luacmd(t.all_conf)
            return
        else
            t.subtype = t.type
        end
    end

    if t.action == nil then
        if t.need_return == 1 then
            t.action = 'read'
        else
            t.action = 'write'
        end
    end
    local func, err = action_get(t.subtype, t.action)
    if err then
        log.warn(err)
    else
        local ok, r = pcall(func, t)
        if not ok then
            log.error("failed to deal subtype action ", t.subtype, t.action, "error is ", r)
        end
        return r
    end
end

function actor.action_set(subtype, name, func, desc, pb_in, pb_out)
    if desc == nil or desc == "" then
        return "Empty desc, Must not allowed"
    end

    local t = actor.action[subtype] -- using subtype as key
    if t and t[name] then
        return "Duplicate action " .. name
    end

    if t == nil then
        actor.action[subtype] = {}
        t = actor.action[subtype]
    end

    t[name] = {type = "lua_cmd", func = func, desc = desc, name = name, pbin = pb_in, pbout = pb_out}
end

function actor.pb_inout(subtype, action)
    local t = actor.action[subtype]
    if t and t[action] and type(t[action].func) == "function" then
        return t[action].pbin, t[action].pbout
    end
end

function actor.pb_init()
    local ok, pbmsg = pcall(require, "pbmsg")
    if not ok then
        log.error("No pbmsg for protobuf, ", pbmsg)
        return
    end
    local mystring = require"mystring"
    for k, v in pairs(pbmsg) do
        local data = mystring.hex2data(v)
        ok, msg = pb.load(data)
        if not ok then
            log.error("Failed to pb.load, ", k, ok, msg)
        else
            log.info("OK to pb.load, ", k)
        end
    end
end

function actor.post_init()
    local err
    for _, v in pairs(actor.postinit) do 
        local ok, r = pcall(v)
        if not ok then
            err = "failed to do postinit, error is "..r
            log.error(err)
        end
    end
    actor.postinit = {}
    return err
end

return actor
]=], "@luactor.lua"))

package.preload["timer"] = assert((loadstring or load)([=[
log = require"log"

local timer = {
-- {
--     name, 
--     cycle, 
--     once, 
--     func, 
--     args, 
--     maydisable, if true and enable is false, then this timer will not be triggerred
--
--     next, nexttime for runing
-- }

    timers = {}, 
    enable = false
}

function timer.read()
    local t = {}
    t.enable = timer.enable
    t.timers = {}
    for k, v in pairs(timer.timers) do
        t.timers[k] = {cycle = v.cycle, once = v.once, maydisable = v.maydisable}
    end

    return t
end

local function tmod_all(name, cycle, once, maydisable, func, ...)
    local timers = timer.timers

    if timers[name] == nil then
        timers[name] = {}
    end
    -- configures
    timers[name].name = name
    timers[name].cycle = cycle
    if type(once) == "number" then
        timers[name].once = once
    end
    timers[name].maydisable = maydisable

    if type(func) == "function" then
        timers[name].func = func
        timers[name].args = {...}
    end

    -- runnings variables
    timers[name].next = cycle + os.time()
    -- log.info("mod timer "..timers[name].name, "cycle is "..cycle)
end

function timer.mod_notdisable(name, cycle, once, func, ...)
    tmod_all(name, cycle, once, false, func, ...)
end

function timer.mod(name, cycle, once, func, ...)
    tmod_all(name, cycle, once, true, func, ...)
end

function timer.del(name)
    if timer.timers[name] then
        timer.timers[name] = nil
    end
end

function timer.timer_enable(enable)
    if enable then
        timer.enable = true
    else
        timer.enable = false
    end
end

local function timer_ready(v, now)
    if v.cycle > 0 and (timer.enable or not v.maydisable) and (now >= v.next or now + v.cycle < v.next) then
        return true
    else
        return false
    end
end

function timer.run_now(now)
    local running = {}
    for _, v in pairs(timer.timers) do
        if timer_ready(v, now) then
            table.insert(running, v)
        end
    end

    for _, v in ipairs(running) do
        if v.once == 1 then
            timer.del(v.name)
        end
        -- log.trace("trigger timer "..v.name.." with func ", v.func)
        v.func(table.unpack(v.args))
        v.next = v.cycle + now
    end
end

return timer
]=], "@timer.lua"))

package.preload["log"] = assert((loadstring or load)([=[
--
-- log.lua
--
-- Copyright (c) 2016 rxi
--
-- This library is free software; you can redistribute it and/or modify it
-- under the terms of the MIT license. See LICENSE for details.
--
local myfile = require"myfile"

local log = { 
    _version = "0.1.0",
    usecolor = true,
    outfile = nil,
    lineinfo = false,
    level = "error",
    write_cnt = 0,
    max_log_len = 200000,
    tag = "",
}


local modes = {
  { name = "trace", color = "\27[1;34m", },
  { name = "debug", color = "\27[36m", },
  { name = "info",  color = "\27[32m", },
  { name = "warn",  color = "\27[33m", },
  { name = "error", color = "\27[31m", },
  { name = "fatal", color = "\27[35m", },
}


local levels = {}
for i, v in ipairs(modes) do
  levels[v.name] = i
end


local round = function(x, increment)
  increment = increment or 1
  x = x / increment
  return (x > 0 and math.floor(x + .5) or math.ceil(x - .5)) * increment
end



local _tostring = tostring

local tostring = function(...)
  local t = {}
  for i = 1, select('#', ...) do
    local x = select(i, ...)
    if type(x) == "number" then
      x = round(x, .01)
    end
    t[#t + 1] = _tostring(x)
  end
  return table.concat(t, " ")
end


for i, x in ipairs(modes) do
  local nameupper = x.name:upper()
  log[x.name] = function(...)
    
    -- Return early if we're below the log level
    if i < levels[log.level] then
      return
    end

    local msg = tostring(...)
    local info = debug.getinfo(2, "Sl")
    local lineinfo = ""

    if log.lineinfo then
       lineinfo = info.short_src .. ":" .. info.currentline
    end

    -- Output to console
    print(string.format("%s[%-6s%s]%s %s%s: %s",
                        log.usecolor and x.color or "",
                        nameupper,
                        os.date("%Y-%m-%d %H:%M:%S"),
                        log.usecolor and "\27[0m" or "",
                        log.tag,
                        lineinfo,
                        msg))

    -- Output to log file
    if log.outfile then
        local str = string.format("[%-6s%s] %s%s: %s\n",
                                nameupper, os.date("%Y-%m-%d %H:%M:%S"), log.tag, lineinfo, msg)

        local mode = 'a'
        if log.write_cnt > 100 then
            local log_len = myfile.length_of_file(log.outfile)
            if log_len > log.max_log_len then
                myfile.copy(log.outfile , log.outfile .. ".old")
                mode = 'w'
            end

            log.write_cnt = 0
        end

        local fp = io.open(log.outfile, mode)
        if fp then
            fp:write(str)
            fp:close()

            log.write_cnt = log.write_cnt + 1
        end
    end
  end
end

return log

]=], "@log.lua"))

package.preload["msocket"] = assert((loadstring or load)([=[
local log = require"log"
local socket = require"socket"
local timer = require"timer"

-- multi concurrent socket
local msocket = {
    maxcount = 3,                 -- check coroutine name
    mapco = {},                   -- map for socket to coroutine
    rd = {},                      -- read socket for select
    wd = {},                      -- write socket for select
    co = {},                      -- all coroutine store here
    coallcnt = 0,                 -- record coroutine create all count
}

function msocket.read()
    local cocnt, rdcnt, wdcnt, mapcocnt = 0, 0, 0, 0
    for _, _ in pairs(msocket.mapco) do
        mapcocnt = mapcocnt + 1
    end

    local costat = {}
    for k, v in pairs(msocket.co) do
        cocnt = cocnt + 1
        table.insert(costat, {status = coroutine.status(k), fdcnt = v.fdcnt, name = v.name, timeout = v.timeout})
    end
    return {mapcocnt = mapcocnt, rdcnt = #msocket.rd, wdcnt = #msocket.wd, cocnt = cocnt, costat = costat, maxcount = msocket.maxcount, coallcnt = msocket.coallcnt}
end

function msocket.write(t)
    if type(t.maxcount) == "number" and t.maxcount ~= msocket.maxcount then
        msocket.maxcount = t.maxcount
    end
end

function msocket.polite_receive(s, len)
    local buf = "" err = nil
    while true do
        local data, err, part = s:receive(len)
        log.trace("polite receive, len "..len, "#data ", (data and #data) or 0, "#part ", (part and #part) or 0, ", err is ", err)
        if not err then
            return buf..data, nil
        elseif err ~= "timeout" and err ~= "wantread" then
            return nil, err
        else                    -- timeout
            if part then
                buf = buf..part
                len = len - #part
            end
            local exit = coroutine.yield()
            if exit then
                return nil, "exit op received"
            end
        end
    end
end

function msocket.polite_send(s, buf)
    local start = 1
    local send, ret, err
    while true do
        ret, err, sent = s:send(buf, start)
        if not err then
            return nil
        elseif err ~= "timeout" and err ~= "wantwrite" then
            return err
        else                    -- timeout
            start = start + sent
            local exit = coroutine.yield()
            if exit then
                return "exit op received"
            end
        end
    end
end

function msocket.svr_receive(co, sock, addr, funcall, ...)
    msocket.add(co, sock)
    local reply, err = funcall(sock, addr, ...)
    msocket.del(sock)

    return reply, err
end

function msocket.svr_send(co, sock, data)
    msocket.add(co, nil, sock)
    local err = msocket.polite_send(sock, data)
    msocket.del(sock, true)
    return err
end

local function ssconnect(sock, addr, port)
    local err, peer
    _, err = sock:connect(addr, port)
    if err == "timeout" then
        local exit = coroutine.yield()
        if exit then 
            return "exit connect"
        end
        
        err = sock:getoption("error")
        if err then
            return err
        end

        peer = sock:getpeername()
        if not peer then
            return "no suck peer"
        end
        return nil
    end
    return err
end

function msocket.svr_connect(co, sock, addr, port)
    local err
    msocket.add(co, nil, sock)
    err = ssconnect(sock, addr, port)
    msocket.del(sock, true)
    return err
end

function msocket.add(co, rd, wd)
    if type(co) ~= "thread" then
        log.error("Wrong format, first arg must be coroutine, bug get "..type(co))
        return
    end
    if rd then
        table.insert(msocket.rd, rd)
        msocket.mapco[rd] = co
    end
    if wd then
        table.insert(msocket.wd, wd)
        msocket.mapco[wd] = co
    end
    if not msocket.co[co] then
        msocket.co[co] = {fdcnt = 1}
    else
        msocket.co[co].fdcnt = (msocket.co[co].fdcnt or 0) + 1
    end
    msocket.co[co].last = os.time()
end

function msocket.del(fd, write)
    local t = {}
    if not write then
        t = msocket.rd
    else
        t = msocket.wd
    end

    for k, v in ipairs(t) do 
        if v == fd then
            table.remove(t, k)
            break
        end
    end
    if msocket.mapco[fd] then
        local co = msocket.mapco[fd]
        if msocket.co[co] then
            msocket.co[co].fdcnt = msocket.co[co].fdcnt - 1
        end

        msocket.mapco[fd] = nil
    end
end


function msocket.coroutine_create(name, timeout, func, ...)
    --check coroutine name
    local count = 0
    for k,v in pairs(msocket.co) do
        if v.name == name then
            count = count + 1
        end
    end

    if count >= msocket.maxcount then
        return nil
    end

    local co = coroutine.create(func)
    msocket.coallcnt = msocket.coallcnt + 1
    if not timeout then timeout = 0 end
    msocket.co[co] = {name = name, timeout = timeout}
    return co
end

local function clean_fd(fds, clean_fd)
    local i = 1
    while i <= #fds do
        if clean_fd[fds[i]] then
            table.remove(fds, i)
        else
            i = i + 1
        end
    end
end

local function co_cleanup(co)
    local delfds = {}
    for k, v in pairs(msocket.mapco) do
        if v == co then
            delfds[k] = true
            log.warn("close orphan socket ", k)
            k:close()
        end
    end

    -- clean mapco
    for k, _ in pairs(delfds) do
        msocket.mapco[k] = nil
    end

    -- clean rd && wd
    clean_fd(msocket.rd, delfds)
    clean_fd(msocket.wd, delfds)

    msocket.co[co] = nil
end

function msocket.coroutine_exit(co)
    log.trace("coroutine exit with co ", co)
    if co == nil or co == coroutine.running() then
        co_cleanup(coroutine.running())
        return
    end

    -- other coroutine, must wait for dead
    if coroutine.status(co) ~= "dead" then
        while true do
            coroutine.resume(co, true)
            log.warn("wait for co dead", co)
            if coroutine.status(co) == "dead" then
                break
            end
        end
        log.warn("wait for co dead......Done")
    end
    co_cleanup(co)
end

function msocket.coroutine_resume(co, ...)
    local ok, err = coroutine.resume(co, ...)
    if not ok then
        return "coroutine resume error "..err
    end

    if coroutine.status(co) == "dead" then
        log.trace("coroutine dead, will do some cleanup")
        co_cleanup(co)
    else
        log.trace("coroutine resume, will reset ", os.time(), "from ", msocket.co[co].last)
        msocket.co[co].last = os.time()
    end

    return nil
end

function msocket.coroutine_yield()
    return coroutine.yield()
end

function msocket.run(timeout_ms)
    local rd, wd, err = socket.select(msocket.rd, msocket.wd, timeout_ms/1000)
    if err == "timeout" then
        -- log.trace("select for msocket, rd len is "..#msocket.rd..", wd len is "..#msocket.wd)
    else
        -- read fd
        local co
        for _, input in ipairs(rd) do
            co = msocket.mapco[input]
            log.trace("select one fd for read", input, ", with co status ", coroutine.status(msocket.mapco[input]))
            msocket.coroutine_resume(co)
        end
        
        -- write fd
        for _, output in ipairs(wd) do
            co = msocket.mapco[output]
            log.trace("select one fd for write", output)
            msocket.coroutine_resume(co)
        end
    end
end

local function co_timeout()
    local now = os.time()
    local time_cos = {}
    for k, v in pairs(msocket.co) do
        log.trace("delta is "..(now - v.last).." , v.timeout is "..v.timeout..", v.last is "..v.last)
        if v.timeout > 0 and now > v.last + v.timeout then
            log.warn("this co should be timeout, for it has no packet for "..(now - v.last).." seconds long")
            msocket.coroutine_exit(k)
        end
    end
end

timer.mod_notdisable("msocket_clean", 60, 0, co_timeout) -- every 60 seconds to check if co is blocked for too many seconds

return msocket
]=], "@msocket.lua"))

package.preload["myfile"] = assert((loadstring or load)([=[
local cjson = require("cjson")

local myfile = {}

function myfile.existed(src)
    local fin = io.open(src, "r")
    if fin == nil then
        return nil
    end
    fin:close()
    return "existed"
end

function myfile.copy(src, dst)
    local fin = io.open(src, "r")
    local fout = io.open(dst, "w")
    if fin == nil or fout == nil then
        if fin then fin:close() end
        if fout then fout:close() end
        return "failed to copy"
    end
    fout:write(fin:read("a"))
    fout:close()
    fin:close()
    return nil
end

function myfile.read(fname)
    local f = io.open(fname, "r")
    if f == nil then
        return "failed to read file "..fname
    end
    local data = f:read("a")
    f:close()
    return data
end

function myfile.write(body, fname)
    local f = io.open(fname, "w")
    if f == nil then
        return "failed to write file " .. fname
    end
    f:write(body)
    f:close()
    return nil
end

function myfile.store_json(t, fname)
    local io = require"io"
    local ok, msg = pcall(cjson.encode, t)
    if not ok then
        return msg
    end

    local f = io.open(fname, "w")
    if f == nil then
        return "failed to write file " .. fname
    end

    f:write(msg)
    f:close()
    return nil
end

function myfile.load_json(fname)
    local io = require"io"

    local f = io.open(fname, "r")
    if f == nil then
        return nil, "failed to read file " .. fname
    end

    local content = f:read("a")
    f:close()
    if content == nil then
        return nil, "Empty read file " .. fname
    end
    
    local ok, t = pcall(cjson.decode, content)
    if ok then
        return t
    else
        return nil, "cjson decode error" .. t
    end
end

function myfile.length_of_file(fname)
    local io = require"io"

    local f = io.open(fname, "r")
    if f == nil then
        return 0
    end

    local len = f:seek("end")
    f:close()

    if len and len > 0 then
        return len
    end
    return 0
end


return myfile
]=], "@myfile.lua"))

package.preload["myip"] = assert((loadstring or load)([=[

local myip = {}
local mystring = require"mystring"
local log = require("log")

function myip.ip_cmp(addr1_bytes, addr2_bytes)
    local ip1_h = string.unpack(">I", addr1_bytes)
    local ip2_h = string.unpack(">I", addr2_bytes)
    if ip1_h > ip2_h then
        return 1
    elseif ip1_h < ip2_h then
        return -1
    end
    return 0
end

function myip.inet_ntoa(sbytes)
    local a1, a2, a3, a4 = string.unpack("BBBB", sbytes)
    assert(a1 and a2 and a3 and a4)
    t = {a1, a2, a3, a4}
    return table.concat(t, '.')
end

function myip.is_ipstring(ipstring)
    local t = {}

    if (type(ipstring) == "string") and string.match(ipstring, "^%d?%d?%d%.%d?%d?%d%.%d?%d?%d%.%d?%d?%d$") then
        for l in string.gmatch(ipstring, "%d+") do
            local nn = tonumber(l)
            if nn < 0 or nn > 255 then
                return false
            end
            table.insert(t, tonumber(l))
        end
    end

    if #t ~= 4 then
        return false
    end

    return true, t
end

function myip.is_port(port)
    return type(port) == "number" and port >= 1 and port <= 65535 and (port % 1) == 0
end

function myip.inet_aton(ipstring, maskbit, ret_subnetip)
    local t = {} b = false mask = 0xffffffff
    b, t = myip.is_ipstring(ipstring)
    assert(b == true)
    if maskbit and maskbit < 32 then
        local ipaddr = (t[1] << 24) | (t[2] << 16) | (t[3] << 8) | t[4]
        if ret_subnetip then
            -- such as, 192.168.60.5/24, will return 192.168.60.0
            return string.pack(">I", ipaddr & (~((1 << (32-maskbit)) - 1) & 0xffffffff))
        end
        return string.pack(">I", ipaddr)
    else
        return string.pack("BBBB", t[1], t[2], t[3], t[4])
    end
end

function myip.ipmask(ipstring, ret_subnetip)
    local ss, ee = string.find(ipstring, '/')

    if ss and ee and ss == ee then
        local mask = tonumber(string.sub(ipstring, ss + 1))
        return true, myip.inet_aton(string.sub(ipstring, 1, ss - 1), mask, ret_subnetip), mask
    else
        local t = {} b = false
        b, t = myip.is_ipstring(ipstring)
        if b then
            return true, string.pack("BBBB", t[1], t[2], t[3], t[4]), 32
        else
            return false, ipstring
        end
    end
end

function myip.is_localip(ipstring)
        ok, t = myip.is_ipstring(ipstring)
        if not ok then
            return false, 0
        end

        local ipaddr = (t[1] << 24) | (t[2] << 16) | (t[3] << 8) | t[4]
        -- 192.168.0.0/16,172.16.0.0-172.31.255.255,10.0.0.0/8
        if (ipaddr >= 3232235520 and ipaddr <= 3232301055) or (ipaddr >= 2886729728 and ipaddr <= 2887778303) or (ipaddr >= 167772160 and ipaddr <= 184549375) then
            return true, ipaddr
        end
        return false, ipaddr
end

function myip.subnet_iprange(ipstring, maskbit)
    assert(maskbit and maskbit > 0 and maskbit <= 32)

    local ip_addr_ns = myip.inet_aton(ipstring)
    local mask_addr_ns = string.pack(">I", (~((1 << (32-maskbit)) - 1) & 0xffffffff))
    local mask_revert_addr_ns = string.pack(">I", (((1 << (32-maskbit)) - 1) & 0xffffffff))

    local ip_addr_ni = string.unpack("=I", ip_addr_ns)
    local mask_addr_ni = string.unpack("=I", mask_addr_ns)
    local mask_revert_addr_ni = string.unpack("=I", mask_revert_addr_ns)

    local start_addr = string.pack("=I", (ip_addr_ni & mask_addr_ni))
    local end_addr = string.pack("=I", (ip_addr_ni | mask_revert_addr_ni))
    return start_addr, end_addr
end

function myip.ip_is_in_subnet(ipstring, subnetstring)
    local ss = string.find(subnetstring, '/')
    if not ss then
        -- subnetstring is a ip
        if ipstring == subnetstring then
            return true
        end
        return false
    end
    local maskbit = tonumber(string.sub(subnetstring, ss + 1))
    local mask_ns = myip.mask_bton(maskbit)
    local mask_ni = string.unpack("=I", mask_ns)
    local subip_str = string.sub(subnetstring, 1, ss - 1)
    local subip_ns = myip.inet_aton(subip_str)
    local subip_ni = string.unpack("=I", subip_ns)
    local ip_ns = myip.inet_aton(ipstring)
    local ip_ni = string.unpack("=I", ip_ns)
    if (subip_ni & mask_ni) == (ip_ni & mask_ni) then
        return true
    end
    return false
end

function myip.mask_bton(maskbit)
    assert(maskbit and maskbit > 0 and maskbit <= 32)
    return string.pack(">I", (~((1 << (32-maskbit)) - 1) & 0xffffffff))
end

function myip.mask_atob(maskstring)
    local mask = myip.inet_aton(maskstring)
    local i = string.unpack(">I", mask)
    local c = 0
    local seen_one = false
    while i > 0 do
        if i & 1 > 0 then
            seen_one = true
            c = c + 1
        else
            if seen_one then
                return nil, "invalid netmask"
            end
        end
        i = i >> 1
    end
    return c
end

function myip.mask_atob_fast(maskstring)
    local maps = { [128] = 1, [192] = 2, [224] = 3, [240] = 4, [248] = 5, [252] = 6, [254] = 7, [255] = 8 }
    local ok , nums = myip.is_ipstring(maskstring)
    if not ok then
        return nil, "invalid netmask"
    end
    local c = 0
    for _, num in ipairs(nums) do
        if maps[num] then
            c = c + maps[num]
        end
        if num == 0 or num < 255 then
            break
        end
    end
    return c
end

function myip.split_ipdomain(ipdomain_set)
    local ips = {} domain = {} masklist = {} t = {}

    if not ipdomain_set then
        return ips, domain, masklist
    end
    for _, v in ipairs(ipdomain_set) do
        local b = false ipaddr = '' mask = 0
        b, ipaddr, mask = myip.ipmask(v)
        if b then
            local insert = true           
            table.insert(ips, {ip = ipaddr, mask = mask})
            for _, mm in ipairs(masklist) do
                if mm == mask then
                    insert = false
                end
            end
            if insert then
                table.insert(masklist, mask)
            end
        else
            table.insert(domain, v)
        end
    end

    return ips, domain, masklist
end

function myip.time_strtotime(timeString)
    if not timeString then
        return 0
    end
    if type(timeString) ~= 'string' then error('string2time: timeString is not a string') return 0 end
    local fun = string.gmatch( timeString, "%d+")
    local y = fun() or 0
    if y == 0 then  return 0 end
    local m = fun() or 0
    if m == 0 then  return 0 end
    local d = fun() or 0
    if d == 0 then  return 0 end
    local H = fun() or 0
    if H == 0 then  return 0 end
    local M = fun() or 0
    if M == 0 then  return 0 end
    local S = fun() or 0
    if S == 0 then  return 0 end
    return os.time({year=y, month=m, day=d, hour=H,min=M,sec=S})
end

function myip.mac_ntoa(mac)
    assert(mac:len() == 6)
    return mystring.data2hex(mac, ':')
end

function myip.mac_aton(mac_string)
    return mystring.hex2data(mac_string, ":")
end

function myip.mac_fmt(mac, delim)
    if mac then
        mac = string.upper(mac)
        if delim then
            local pattern = string.format("(%%x%%x)[%s]?", delim)
            return (mac:gsub(pattern, function (word) return string.format("%s%s", word, delim) end, 5))
        else
            return (mac:gsub(":",""))
        end
    end
    return ""
end


-- flm --> filter_local_mac
function myip.mac_check(mac, value, flm)
    if type(mac) ~= "string" or type(value) ~= "string" then
        return nil
    end
    value = value:gsub(":","")
    if #value ~= 12 then
        return nil
    end

    local hmac = string.upper(value)
    local cmac = myip.mac_aton(hmac)
    local fbyte = string.byte(cmac,1)
    cmac = myip.mac_ntoa(cmac)
    local is_broadcast = fbyte & 0x01

    -- filter broadcastt mac
    if is_broadcast == 1 then
        --log.debug(" mac is broadcast")
        return nil
    end

    -- filter local mac from http
    if flm == true and (fbyte & 0x02 == 2) then
        -- log.debug("myip debug flm success= ")
        return nil
    end

    -- filter same mac addr
    if string.sub(mac,1,10) == string.sub(hmac,1,10) then
        -- log.debug("myip debug same mac addr")
        return nil
    end

    if string.find(cmac, '00:00:00$') or string.find(cmac, 'FF:FF:FF$') then
        -- log.debug("error mac")
        return nil
    end

    return hmac
end

function myip.getip(iface)
    local ip = ""
    local t=io.popen('ifconfig '..iface..' 2>/dev/null| grep "inet "')
    local s=t:read("a")
    ip = string.match(s,"inet[^%d]+([%d.]+)")
    t:close()
    if ip and ip ~= "" then
        return true,ip
    end
    return false,""
end

function myip.getarp()
    local line =1
    local arps = {}
    local t=io.open('/proc/net/arp')  --读取arp缓存
    for k,v in t:lines() do 
        if line ~= 1 then 
            local ip,_,_,mac = mystring.split(k, " ") 
            if ip and mac then
                arps[ip] = string.upper(mac)
            end
        end
        line = line + 1
    end
    t:close()
    return arps
end


return myip
]=], "@myip.lua"))

package.preload["mystring"] = assert((loadstring or load)([=[
local mystring = {}

function mystring.same_table(t1, t2)
    if type(t1) ~= "table" or type(t2) ~= "table" then
        return false
    end

    for k,v in pairs(t1) do
        if not t2[k] then
            return false
        elseif v ~= t2[k] then
            return false
        end
    end

    for k,v in pairs(t2) do
        if not t1[k] then
            return false
        elseif v ~= t1[k] then
            return false
        end
    end

    return true
end

function mystring.split(str, delim)
    local sub_str_tab = {}
    string.gsub(str,'[^'..delim..']+',function ( w )
        table.insert(sub_str_tab, w)
    end)
    return table.unpack(sub_str_tab)
end

function mystring.trim(str)
    return (string.gsub(str, "^%s*(.-)%s*$", "%1"))
end

function mystring.data2hex(data, delim)
    local tt = {}
    data:gsub("(.)", function (byte) table.insert(tt, string.format("%02X", byte:byte())) end)
    return table.concat(tt, delim)
end

function mystring.hex2data(hexstr, delim)
    if delim then
        pattern = string.format("(%%x%%x)[%s]?", delim)
    else
        pattern = "(%x%x)"
    end
    return (hexstr:gsub(pattern, function (word) return string.char(tonumber(word, 16)) end))
end

return mystring
]=], "@mystring.lua"))

package.preload["myutil"] = assert((loadstring or load)([=[
local cjson = require("cjson")
local myip = require("myip")
local mystring = require("mystring")

local myutil = {}


local function value_to_printable(key, value)
    if key == "mac" and value:len() == 6 then
        return myip.mac_ntoa(value)
    elseif (key == "ip" or string.match(key, "^[ds].*ip$")) and value:len() == 4 then
        return myip.inet_ntoa(value)
    else
        return value
    end
end

local function table_to_printable(t)
    local tt = {}
    for k,v in pairs(t) do
        if type(v) == "table" then
            tt[k] = table_to_printable(v)
        elseif type(v) == "string" then
            tt[k] = value_to_printable(k, v)
        else
            tt[k] = v
        end
    end
    return tt
end

function myutil.tableprintable(t)
    return table_to_printable(t)
end

function myutil.read_csv(filname, str, delim)
    local pattern, f, lines, line, all = nil, nil, "", {}, {}
    if delim then
        pattern = string.format("([^%s\n]+)([\n]?)", delim)
    else
        pattern = "([^,\n]+)([\n]?)"
    end

    if type(str) == "string" then
        lines = str
    elseif type(filname) == "string" then
        f=io.open(filname, "r")
        if f then
            lines = f:read("a")
            f:close()
        end
        lines = string.gsub(lines, "[\r\n]", "\n")
    else
        return all
    end

    lines:gsub(pattern, function(str1, str2) if str2 == "\n" then table.insert(line, str1) table.insert(all, line) line = {} else table.insert(line, str1) end  end)

    --all[1] header
    local header, info = all[1] or {}, {}
    for k,v in pairs(all) do
        local one = {}
        if k ~= 1 then
            for index,name in pairs(header) do
                one[name] = v[index]
            end
            table.insert(info, one)
        end
    end

    return all, info
end

function myutil.is_numeric_string(str)
    if type(str) == "string" and (str:match("^[1-9]%d*$") or str == "0") and tonumber(str) then
        return true
    end
    return false
end

function myutil.cmdprintable(cmd, delim)
    if type(cmd) ~= "string" then
        return {}
    end

    local lines, f = "", nil
    f=io.popen(cmd)
    if f then
        lines = f:read("a")
        f:close()
    end

    return myutil.read_csv(nil, lines, "\t")
end

function myutil.popen(cmd)
    if type(cmd) ~= "string" then
        return ""
    end

    local res, f = "", nil
    f = io.popen(cmd)
    if f then
        res = f:read("a") or ""
        f:close()
    end

    return res
end

function myutil.urlsplit(str)
    local pos = string.find(str or "", "/")
    local host = string.sub(str or "", 1, pos - 1) or ""
    local uri = string.sub(str or "", pos or 1, -1)
    if host:sub(-5, -1) == "http:" then
        host = host:sub(1, -6)
    end
    if uri:sub(1, #host + 2) == "//" .. host then
        uri = uri:sub(#host + 3, -1)
    end
    return host, uri
end

function myutil.inarr(s, arr)
    for _, v in ipairs(arr) do
        if v == s then
            return true
        end
    end
    return false
end

function myutil.is_printable_string(str)
    if type(str) ~= "string" then
        return false
    end
    local bnum
    for i = 1, #str do
        bnum = string.byte(str, i)
        if bnum < 32 or bnum >= 127 then
            return false
        end
    end
    return true
end

function myutil.svrclient(t)
    if type(t.addr) ~= "string" or type(t.sn) ~= "string" or type(t.cmd) ~= "table" then
        return
    end

    local j = {sn = t.sn, cmd = t.cmd}
    local command = string.format("curl -s -m %d http://%s/api/v1/diagnose/do -X POST -H 'Content-type: application/json' -d '%s'", t.max_time or 20, t.addr, cjson.encode(j))
    local res = myutil.popen(command)
    if res == "" then
        return
    end

    return res
end

return myutil
]=], "@myutil.lua"))

package.preload["inspect"] = assert((loadstring or load)([=[
local inspect ={
  _VERSION = 'inspect.lua 3.1.0',
  _URL     = 'http://github.com/kikito/inspect.lua',
  _DESCRIPTION = 'human-readable representations of tables',
  _LICENSE = [[
    MIT LICENSE

    Copyright (c) 2013 Enrique García Cota

    Permission is hereby granted, free of charge, to any person obtaining a
    copy of this software and associated documentation files (the
    "Software"), to deal in the Software without restriction, including
    without limitation the rights to use, copy, modify, merge, publish,
    distribute, sublicense, and/or sell copies of the Software, and to
    permit persons to whom the Software is furnished to do so, subject to
    the following conditions:

    The above copyright notice and this permission notice shall be included
    in all copies or substantial portions of the Software.

    THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
    OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
    MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
    IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
    CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
    TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
    SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
  ]]
}

local tostring = tostring

inspect.KEY       = setmetatable({}, {__tostring = function() return 'inspect.KEY' end})
inspect.METATABLE = setmetatable({}, {__tostring = function() return 'inspect.METATABLE' end})

-- Apostrophizes the string if it has quotes, but not aphostrophes
-- Otherwise, it returns a regular quoted string
local function smartQuote(str)
  if str:match('"') and not str:match("'") then
    return "'" .. str .. "'"
  end
  return '"' .. str:gsub('"', '\\"') .. '"'
end

-- \a => '\\a', \0 => '\\0', 31 => '\31'
local shortControlCharEscapes = {
  ["\a"] = "\\a",  ["\b"] = "\\b", ["\f"] = "\\f", ["\n"] = "\\n",
  ["\r"] = "\\r",  ["\t"] = "\\t", ["\v"] = "\\v"
}
local longControlCharEscapes = {} -- \a => nil, \0 => \000, 31 => \031
for i=0, 31 do
  local ch = string.char(i)
  if not shortControlCharEscapes[ch] then
    shortControlCharEscapes[ch] = "\\"..i
    longControlCharEscapes[ch]  = string.format("\\%03d", i)
  end
end

local function escape(str)
  return (str:gsub("\\", "\\\\")
             :gsub("(%c)%f[0-9]", longControlCharEscapes)
             :gsub("%c", shortControlCharEscapes))
end

local function isIdentifier(str)
  return type(str) == 'string' and str:match( "^[_%a][_%a%d]*$" )
end

local function isSequenceKey(k, sequenceLength)
  return type(k) == 'number'
     and 1 <= k
     and k <= sequenceLength
     and math.floor(k) == k
end

local defaultTypeOrders = {
  ['number']   = 1, ['boolean']  = 2, ['string'] = 3, ['table'] = 4,
  ['function'] = 5, ['userdata'] = 6, ['thread'] = 7
}

local function sortKeys(a, b)
  local ta, tb = type(a), type(b)

  -- strings and numbers are sorted numerically/alphabetically
  if ta == tb and (ta == 'string' or ta == 'number') then return a < b end

  local dta, dtb = defaultTypeOrders[ta], defaultTypeOrders[tb]
  -- Two default types are compared according to the defaultTypeOrders table
  if dta and dtb then return defaultTypeOrders[ta] < defaultTypeOrders[tb]
  elseif dta     then return true  -- default types before custom ones
  elseif dtb     then return false -- custom types after default ones
  end

  -- custom types are sorted out alphabetically
  return ta < tb
end

-- For implementation reasons, the behavior of rawlen & # is "undefined" when
-- tables aren't pure sequences. So we implement our own # operator.
local function getSequenceLength(t)
  local len = 1
  local v = rawget(t,len)
  while v ~= nil do
    len = len + 1
    v = rawget(t,len)
  end
  return len - 1
end

local function getNonSequentialKeys(t)
  local keys = {}
  local sequenceLength = getSequenceLength(t)
  for k,_ in pairs(t) do
    if not isSequenceKey(k, sequenceLength) then table.insert(keys, k) end
  end
  table.sort(keys, sortKeys)
  return keys, sequenceLength
end

local function getToStringResultSafely(t, mt)
  local __tostring = type(mt) == 'table' and rawget(mt, '__tostring')
  local str, ok
  if type(__tostring) == 'function' then
    ok, str = pcall(__tostring, t)
    str = ok and str or 'error: ' .. tostring(str)
  end
  if type(str) == 'string' and #str > 0 then return str end
end

local function countTableAppearances(t, tableAppearances)
  tableAppearances = tableAppearances or {}

  if type(t) == 'table' then
    if not tableAppearances[t] then
      tableAppearances[t] = 1
      for k,v in pairs(t) do
        countTableAppearances(k, tableAppearances)
        countTableAppearances(v, tableAppearances)
      end
      countTableAppearances(getmetatable(t), tableAppearances)
    else
      tableAppearances[t] = tableAppearances[t] + 1
    end
  end

  return tableAppearances
end

local copySequence = function(s)
  local copy, len = {}, #s
  for i=1, len do copy[i] = s[i] end
  return copy, len
end

local function makePath(path, ...)
  local keys = {...}
  local newPath, len = copySequence(path)
  for i=1, #keys do
    newPath[len + i] = keys[i]
  end
  return newPath
end

local function processRecursive(process, item, path, visited)

    if item == nil then return nil end
    if visited[item] then return visited[item] end

    local processed = process(item, path)
    if type(processed) == 'table' then
      local processedCopy = {}
      visited[item] = processedCopy
      local processedKey

      for k,v in pairs(processed) do
        processedKey = processRecursive(process, k, makePath(path, k, inspect.KEY), visited)
        if processedKey ~= nil then
          processedCopy[processedKey] = processRecursive(process, v, makePath(path, processedKey), visited)
        end
      end

      local mt  = processRecursive(process, getmetatable(processed), makePath(path, inspect.METATABLE), visited)
      setmetatable(processedCopy, mt)
      processed = processedCopy
    end
    return processed
end



-------------------------------------------------------------------

local Inspector = {}
local Inspector_mt = {__index = Inspector}

function Inspector:puts(...)
  local args   = {...}
  local buffer = self.buffer
  local len    = #buffer
  for i=1, #args do
    len = len + 1
    buffer[len] = args[i]
  end
end

function Inspector:down(f)
  self.level = self.level + 1
  f()
  self.level = self.level - 1
end

function Inspector:tabify()
  self:puts(self.newline, string.rep(self.indent, self.level))
end

function Inspector:alreadyVisited(v)
  return self.ids[v] ~= nil
end

function Inspector:getId(v)
  local id = self.ids[v]
  if not id then
    local tv = type(v)
    id              = (self.maxIds[tv] or 0) + 1
    self.maxIds[tv] = id
    self.ids[v]     = id
  end
  return tostring(id)
end

function Inspector:putKey(k)
  if isIdentifier(k) then return self:puts(k) end
  self:puts("[")
  self:putValue(k)
  self:puts("]")
end

function Inspector:putTable(t)
  if t == inspect.KEY or t == inspect.METATABLE then
    self:puts(tostring(t))
  elseif self:alreadyVisited(t) then
    self:puts('<table ', self:getId(t), '>')
  elseif self.level >= self.depth then
    self:puts('{...}')
  else
    if self.tableAppearances[t] > 1 then self:puts('<', self:getId(t), '>') end

    local nonSequentialKeys, sequenceLength = getNonSequentialKeys(t)
    local mt                = getmetatable(t)
    local toStringResult    = getToStringResultSafely(t, mt)

    self:puts('{')
    self:down(function()
      if toStringResult then
        self:puts(' -- ', escape(toStringResult))
        if sequenceLength >= 1 then self:tabify() end
      end

      local count = 0
      for i=1, sequenceLength do
        if count > 0 then self:puts(',') end
        self:puts(' ')
        self:putValue(t[i])
        count = count + 1
      end

      for _,k in ipairs(nonSequentialKeys) do
        if count > 0 then self:puts(',') end
        self:tabify()
        self:putKey(k)
        self:puts(' = ')
        self:putValue(t[k])
        count = count + 1
      end

      if mt then
        if count > 0 then self:puts(',') end
        self:tabify()
        self:puts('<metatable> = ')
        self:putValue(mt)
      end
    end)

    if #nonSequentialKeys > 0 or mt then -- result is multi-lined. Justify closing }
      self:tabify()
    elseif sequenceLength > 0 then -- array tables have one extra space before closing }
      self:puts(' ')
    end

    self:puts('}')
  end
end

function Inspector:putValue(v)
  local tv = type(v)

  if tv == 'string' then
    self:puts(smartQuote(escape(v)))
  elseif tv == 'number' or tv == 'boolean' or tv == 'nil' or
         tv == 'cdata' or tv == 'ctype' then
    self:puts(tostring(v))
  elseif tv == 'table' then
    self:putTable(v)
  else
    self:puts('<',tv,' ',self:getId(v),'>')
  end
end

-------------------------------------------------------------------

function inspect.inspect(root, options)
  options       = options or {}

  local depth   = options.depth   or math.huge
  local newline = options.newline or '\n'
  local indent  = options.indent  or '  '
  local process = options.process

  if process then
    root = processRecursive(process, root, {}, {})
  end

  local inspector = setmetatable({
    depth            = depth,
    level            = 0,
    buffer           = {},
    ids              = {},
    maxIds           = {},
    newline          = newline,
    indent           = indent,
    tableAppearances = countTableAppearances(root)
  }, Inspector_mt)

  inspector:putValue(root)

  return table.concat(inspector.buffer)
end

setmetatable(inspect, { __call = function(_, ...) return inspect.inspect(...) end })

return inspect

]=], "@inspect.lua"))

package.preload["mime"] = assert((loadstring or load)([=[
-----------------------------------------------------------------------------
-- MIME support for the Lua language.
-- Author: Diego Nehab
-- Conforming to RFCs 2045-2049
-----------------------------------------------------------------------------

-----------------------------------------------------------------------------
-- Declare module and import dependencies
-----------------------------------------------------------------------------
local base = _G
local ltn12 = require("ltn12")
local mime = require("mime.core")
local io = require("io")
local string = require("string")
local _M = mime

-- encode, decode and wrap algorithm tables
local encodet, decodet, wrapt = {},{},{}

_M.encodet = encodet
_M.decodet = decodet
_M.wrapt   = wrapt  

-- creates a function that chooses a filter by name from a given table
local function choose(table)
    return function(name, opt1, opt2)
        if base.type(name) ~= "string" then
            name, opt1, opt2 = "default", name, opt1
        end
        local f = table[name or "nil"]
        if not f then 
            base.error("unknown key (" .. base.tostring(name) .. ")", 3)
        else return f(opt1, opt2) end
    end
end

-- define the encoding filters
encodet['base64'] = function()
    return ltn12.filter.cycle(_M.b64, "")
end

encodet['quoted-printable'] = function(mode)
    return ltn12.filter.cycle(_M.qp, "",
        (mode == "binary") and "=0D=0A" or "\r\n")
end

-- define the decoding filters
decodet['base64'] = function()
    return ltn12.filter.cycle(_M.unb64, "")
end

decodet['quoted-printable'] = function()
    return ltn12.filter.cycle(_M.unqp, "")
end

local function format(chunk)
    if chunk then
        if chunk == "" then return "''"
        else return string.len(chunk) end
    else return "nil" end
end

-- define the line-wrap filters
wrapt['text'] = function(length)
    length = length or 76
    return ltn12.filter.cycle(_M.wrp, length, length)
end
wrapt['base64'] = wrapt['text']
wrapt['default'] = wrapt['text']

wrapt['quoted-printable'] = function()
    return ltn12.filter.cycle(_M.qpwrp, 76, 76)
end

-- function that choose the encoding, decoding or wrap algorithm
_M.encode = choose(encodet)
_M.decode = choose(decodet)
_M.wrap = choose(wrapt)

-- define the end-of-line normalization filter
function _M.normalize(marker)
    return ltn12.filter.cycle(_M.eol, 0, marker)
end

-- high level stuffing filter
function _M.stuff()
    return ltn12.filter.cycle(_M.dot, 2)
end

return _M]=], "@mime.lua"))

package.preload["ltn12"] = assert((loadstring or load)([=[
-----------------------------------------------------------------------------
-- LTN12 - Filters, sources, sinks and pumps.
-- LuaSocket toolkit.
-- Author: Diego Nehab
-----------------------------------------------------------------------------

-----------------------------------------------------------------------------
-- Declare module
-----------------------------------------------------------------------------
local string = require("string")
local table = require("table")
local unpack = unpack or table.unpack
local base = _G
local _M = {}
if module then -- heuristic for exporting a global package table
    ltn12 = _M
end
local filter,source,sink,pump = {},{},{},{}

_M.filter = filter
_M.source = source
_M.sink = sink
_M.pump = pump

local unpack = unpack or table.unpack
local select = base.select

-- 2048 seems to be better in windows...
_M.BLOCKSIZE = 2048
_M._VERSION = "LTN12 1.0.3"

-----------------------------------------------------------------------------
-- Filter stuff
-----------------------------------------------------------------------------
-- returns a high level filter that cycles a low-level filter
function filter.cycle(low, ctx, extra)
    base.assert(low)
    return function(chunk)
        local ret
        ret, ctx = low(ctx, chunk, extra)
        return ret
    end
end

-- chains a bunch of filters together
-- (thanks to Wim Couwenberg)
function filter.chain(...)
    local arg = {...}
    local n = base.select('#',...)
    local top, index = 1, 1
    local retry = ""
    return function(chunk)
        retry = chunk and retry
        while true do
            if index == top then
                chunk = arg[index](chunk)
                if chunk == "" or top == n then return chunk
                elseif chunk then index = index + 1
                else
                    top = top+1
                    index = top
                end
            else
                chunk = arg[index](chunk or "")
                if chunk == "" then
                    index = index - 1
                    chunk = retry
                elseif chunk then
                    if index == n then return chunk
                    else index = index + 1 end
                else base.error("filter returned inappropriate nil") end
            end
        end
    end
end

-----------------------------------------------------------------------------
-- Source stuff
-----------------------------------------------------------------------------
-- create an empty source
local function empty()
    return nil
end

function source.empty()
    return empty
end

-- returns a source that just outputs an error
function source.error(err)
    return function()
        return nil, err
    end
end

-- creates a file source
function source.file(handle, io_err)
    if handle then
        return function()
            local chunk = handle:read(_M.BLOCKSIZE)
            if not chunk then handle:close() end
            return chunk
        end
    else return source.error(io_err or "unable to open file") end
end

-- turns a fancy source into a simple source
function source.simplify(src)
    base.assert(src)
    return function()
        local chunk, err_or_new = src()
        src = err_or_new or src
        if not chunk then return nil, err_or_new
        else return chunk end
    end
end

-- creates string source
function source.string(s)
    if s then
        local i = 1
        return function()
            local chunk = string.sub(s, i, i+_M.BLOCKSIZE-1)
            i = i + _M.BLOCKSIZE
            if chunk ~= "" then return chunk
            else return nil end
        end
    else return source.empty() end
end

-- creates rewindable source
function source.rewind(src)
    base.assert(src)
    local t = {}
    return function(chunk)
        if not chunk then
            chunk = table.remove(t)
            if not chunk then return src()
            else return chunk end
        else
            table.insert(t, chunk)
        end
    end
end

-- chains a source with one or several filter(s)
function source.chain(src, f, ...)
    if ... then f=filter.chain(f, ...) end
    base.assert(src and f)
    local last_in, last_out = "", ""
    local state = "feeding"
    local err
    return function()
        if not last_out then
            base.error('source is empty!', 2)
        end
        while true do
            if state == "feeding" then
                last_in, err = src()
                if err then return nil, err end
                last_out = f(last_in)
                if not last_out then
                    if last_in then
                        base.error('filter returned inappropriate nil')
                    else
                        return nil
                    end
                elseif last_out ~= "" then
                    state = "eating"
                    if last_in then last_in = "" end
                    return last_out
                end
            else
                last_out = f(last_in)
                if last_out == "" then
                    if last_in == "" then
                        state = "feeding"
                    else
                        base.error('filter returned ""')
                    end
                elseif not last_out then
                    if last_in then
                        base.error('filter returned inappropriate nil')
                    else
                        return nil
                    end
                else
                    return last_out
                end
            end
        end
    end
end

-- creates a source that produces contents of several sources, one after the
-- other, as if they were concatenated
-- (thanks to Wim Couwenberg)
function source.cat(...)
    local arg = {...}
    local src = table.remove(arg, 1)
    return function()
        while src do
            local chunk, err = src()
            if chunk then return chunk end
            if err then return nil, err end
            src = table.remove(arg, 1)
        end
    end
end

-----------------------------------------------------------------------------
-- Sink stuff
-----------------------------------------------------------------------------
-- creates a sink that stores into a table
function sink.table(t)
    t = t or {}
    local f = function(chunk, err)
        if chunk then table.insert(t, chunk) end
        return 1
    end
    return f, t
end

-- turns a fancy sink into a simple sink
function sink.simplify(snk)
    base.assert(snk)
    return function(chunk, err)
        local ret, err_or_new = snk(chunk, err)
        if not ret then return nil, err_or_new end
        snk = err_or_new or snk
        return 1
    end
end

-- creates a file sink
function sink.file(handle, io_err)
    if handle then
        return function(chunk, err)
            if not chunk then
                handle:close()
                return 1
            else return handle:write(chunk) end
        end
    else return sink.error(io_err or "unable to open file") end
end

-- creates a sink that discards data
local function null()
    return 1
end

function sink.null()
    return null
end

-- creates a sink that just returns an error
function sink.error(err)
    return function()
        return nil, err
    end
end

-- chains a sink with one or several filter(s)
function sink.chain(f, snk, ...)
    if ... then
        local args = { f, snk, ... }
        snk = table.remove(args, #args)
        f = filter.chain(unpack(args))
    end
    base.assert(f and snk)
    return function(chunk, err)
        if chunk ~= "" then
            local filtered = f(chunk)
            local done = chunk and ""
            while true do
                local ret, snkerr = snk(filtered, err)
                if not ret then return nil, snkerr end
                if filtered == done then return 1 end
                filtered = f(done)
            end
        else return 1 end
    end
end

-----------------------------------------------------------------------------
-- Pump stuff
-----------------------------------------------------------------------------
-- pumps one chunk from the source to the sink
function pump.step(src, snk)
    local chunk, src_err = src()
    local ret, snk_err = snk(chunk, src_err)
    if chunk and ret then return 1
    else return nil, src_err or snk_err end
end

-- pumps all data from a source to a sink, using a step function
function pump.all(src, snk, step)
    base.assert(src and snk)
    step = step or pump.step
    while true do
        local ret, err = step(src, snk)
        if not ret then
            if err then return nil, err
            else return 1 end
        end
    end
end

return _M
]=], "@ltn12.lua"))

package.preload["socket"] = assert((loadstring or load)([=[
-----------------------------------------------------------------------------
-- LuaSocket helper module
-- Author: Diego Nehab
-----------------------------------------------------------------------------

-----------------------------------------------------------------------------
-- Declare module and import dependencies
-----------------------------------------------------------------------------
local base = _G
local string = require("string")
local math = require("math")
local socket = require("socket.core")

local _M = socket

-----------------------------------------------------------------------------
-- Exported auxiliar functions
-----------------------------------------------------------------------------
function _M.connect4(address, port, laddress, lport)
    return socket.connect(address, port, laddress, lport, "inet")
end

function _M.connect6(address, port, laddress, lport)
    return socket.connect(address, port, laddress, lport, "inet6")
end

function _M.bind(host, port, backlog)
    if host == "*" then host = "0.0.0.0" end
    local addrinfo, err = socket.dns.getaddrinfo(host);
    if not addrinfo then return nil, err end
    local sock, res
    err = "no info on address"
    for i, alt in base.ipairs(addrinfo) do
        if alt.family == "inet" then
            sock, err = socket.tcp4()
        else
            sock, err = socket.tcp6()
        end
        if not sock then return nil, err end
        sock:setoption("reuseaddr", true)
        res, err = sock:bind(alt.addr, port)
        if not res then
            sock:close()
        else
            res, err = sock:listen(backlog)
            if not res then
                sock:close()
            else
                return sock
            end
        end
    end
    return nil, err
end

_M.try = _M.newtry()

function _M.choose(table)
    return function(name, opt1, opt2)
        if base.type(name) ~= "string" then
            name, opt1, opt2 = "default", name, opt1
        end
        local f = table[name or "nil"]
        if not f then base.error("unknown key (".. base.tostring(name) ..")", 3)
        else return f(opt1, opt2) end
    end
end

-----------------------------------------------------------------------------
-- Socket sources and sinks, conforming to LTN12
-----------------------------------------------------------------------------
-- create namespaces inside LuaSocket namespace
local sourcet, sinkt = {}, {}
_M.sourcet = sourcet
_M.sinkt = sinkt

_M.BLOCKSIZE = 2048

sinkt["close-when-done"] = function(sock)
    return base.setmetatable({
        getfd = function() return sock:getfd() end,
        dirty = function() return sock:dirty() end
    }, {
        __call = function(self, chunk, err)
            if not chunk then
                sock:close()
                return 1
            else return sock:send(chunk) end
        end
    })
end

sinkt["keep-open"] = function(sock)
    return base.setmetatable({
        getfd = function() return sock:getfd() end,
        dirty = function() return sock:dirty() end
    }, {
        __call = function(self, chunk, err)
            if chunk then return sock:send(chunk)
            else return 1 end
        end
    })
end

sinkt["default"] = sinkt["keep-open"]

_M.sink = _M.choose(sinkt)

sourcet["by-length"] = function(sock, length)
    return base.setmetatable({
        getfd = function() return sock:getfd() end,
        dirty = function() return sock:dirty() end
    }, {
        __call = function()
            if length <= 0 then return nil end
            local size = math.min(socket.BLOCKSIZE, length)
            local chunk, err = sock:receive(size)
            if err then return nil, err end
            length = length - string.len(chunk)
            return chunk
        end
    })
end

sourcet["until-closed"] = function(sock)
    local done
    return base.setmetatable({
        getfd = function() return sock:getfd() end,
        dirty = function() return sock:dirty() end
    }, {
        __call = function()
            if done then return nil end
            local chunk, err, partial = sock:receive(socket.BLOCKSIZE)
            if not err then return chunk
            elseif err == "closed" then
                sock:close()
                done = 1
                return partial
            else return nil, err end
        end
    })
end


sourcet["default"] = sourcet["until-closed"]

_M.source = _M.choose(sourcet)

return _M
]=], "@socket.lua"))

package.preload["socket.headers"] = assert((loadstring or load)([=[
-----------------------------------------------------------------------------
-- Canonic header field capitalization
-- LuaSocket toolkit.
-- Author: Diego Nehab
-----------------------------------------------------------------------------
local socket = require("socket")
socket.headers = {}
local _M = socket.headers

_M.canonic = {
    ["accept"] = "Accept",
    ["accept-charset"] = "Accept-Charset",
    ["accept-encoding"] = "Accept-Encoding",
    ["accept-language"] = "Accept-Language",
    ["accept-ranges"] = "Accept-Ranges",
    ["action"] = "Action",
    ["alternate-recipient"] = "Alternate-Recipient",
    ["age"] = "Age",
    ["allow"] = "Allow",
    ["arrival-date"] = "Arrival-Date",
    ["authorization"] = "Authorization",
    ["bcc"] = "Bcc",
    ["cache-control"] = "Cache-Control",
    ["cc"] = "Cc",
    ["comments"] = "Comments",
    ["connection"] = "Connection",
    ["content-description"] = "Content-Description",
    ["content-disposition"] = "Content-Disposition",
    ["content-encoding"] = "Content-Encoding",
    ["content-id"] = "Content-ID",
    ["content-language"] = "Content-Language",
    ["content-length"] = "Content-Length",
    ["content-location"] = "Content-Location",
    ["content-md5"] = "Content-MD5",
    ["content-range"] = "Content-Range",
    ["content-transfer-encoding"] = "Content-Transfer-Encoding",
    ["content-type"] = "Content-Type",
    ["cookie"] = "Cookie",
    ["date"] = "Date",
    ["diagnostic-code"] = "Diagnostic-Code",
    ["dsn-gateway"] = "DSN-Gateway",
    ["etag"] = "ETag",
    ["expect"] = "Expect",
    ["expires"] = "Expires",
    ["final-log-id"] = "Final-Log-ID",
    ["final-recipient"] = "Final-Recipient",
    ["from"] = "From",
    ["host"] = "Host",
    ["if-match"] = "If-Match",
    ["if-modified-since"] = "If-Modified-Since",
    ["if-none-match"] = "If-None-Match",
    ["if-range"] = "If-Range",
    ["if-unmodified-since"] = "If-Unmodified-Since",
    ["in-reply-to"] = "In-Reply-To",
    ["keywords"] = "Keywords",
    ["last-attempt-date"] = "Last-Attempt-Date",
    ["last-modified"] = "Last-Modified",
    ["location"] = "Location",
    ["max-forwards"] = "Max-Forwards",
    ["message-id"] = "Message-ID",
    ["mime-version"] = "MIME-Version",
    ["original-envelope-id"] = "Original-Envelope-ID",
    ["original-recipient"] = "Original-Recipient",
    ["pragma"] = "Pragma",
    ["proxy-authenticate"] = "Proxy-Authenticate",
    ["proxy-authorization"] = "Proxy-Authorization",
    ["range"] = "Range",
    ["received"] = "Received",
    ["received-from-mta"] = "Received-From-MTA",
    ["references"] = "References",
    ["referer"] = "Referer",
    ["remote-mta"] = "Remote-MTA",
    ["reply-to"] = "Reply-To",
    ["reporting-mta"] = "Reporting-MTA",
    ["resent-bcc"] = "Resent-Bcc",
    ["resent-cc"] = "Resent-Cc",
    ["resent-date"] = "Resent-Date",
    ["resent-from"] = "Resent-From",
    ["resent-message-id"] = "Resent-Message-ID",
    ["resent-reply-to"] = "Resent-Reply-To",
    ["resent-sender"] = "Resent-Sender",
    ["resent-to"] = "Resent-To",
    ["retry-after"] = "Retry-After",
    ["return-path"] = "Return-Path",
    ["sender"] = "Sender",
    ["server"] = "Server",
    ["smtp-remote-recipient"] = "SMTP-Remote-Recipient",
    ["status"] = "Status",
    ["subject"] = "Subject",
    ["te"] = "TE",
    ["to"] = "To",
    ["trailer"] = "Trailer",
    ["transfer-encoding"] = "Transfer-Encoding",
    ["upgrade"] = "Upgrade",
    ["user-agent"] = "User-Agent",
    ["vary"] = "Vary",
    ["via"] = "Via",
    ["warning"] = "Warning",
    ["will-retry-until"] = "Will-Retry-Until",
    ["www-authenticate"] = "WWW-Authenticate",
    ["x-mailer"] = "X-Mailer",
}

return _M]=], "@socket.headers.lua"))

package.preload["socket.http"] = assert((loadstring or load)([=[
-----------------------------------------------------------------------------
-- HTTP/1.1 client support for the Lua language.
-- LuaSocket toolkit.
-- Author: Diego Nehab
-----------------------------------------------------------------------------

-----------------------------------------------------------------------------
-- Declare module and import dependencies
-------------------------------------------------------------------------------
local socket = require("socket")
local url = require("socket.url")
local ltn12 = require("ltn12")
local mime = require("mime")
local string = require("string")
local headers = require("socket.headers")
local base = _G
local table = require("table")
socket.http = {}
local _M = socket.http

-----------------------------------------------------------------------------
-- Program constants
-----------------------------------------------------------------------------
-- connection timeout in seconds
_M.TIMEOUT = 60
-- user agent field sent in request
_M.USERAGENT = socket._VERSION

-- supported schemes
local SCHEMES = { ["http"] = true }
-- default port for document retrieval
local PORT = 80

-----------------------------------------------------------------------------
-- Reads MIME headers from a connection, unfolding where needed
-----------------------------------------------------------------------------
local function receiveheaders(sock, headers)
    local line, name, value, err
    headers = headers or {}
    -- get first line
    line, err = sock:receive()
    if err then return nil, err end
    -- headers go until a blank line is found
    while line ~= "" do
        -- get field-name and value
        name, value = socket.skip(2, string.find(line, "^(.-):%s*(.*)"))
        if not (name and value) then return nil, "malformed reponse headers" end
        name = string.lower(name)
        -- get next line (value might be folded)
        line, err  = sock:receive()
        if err then return nil, err end
        -- unfold any folded values
        while string.find(line, "^%s") do
            value = value .. line
            line = sock:receive()
            if err then return nil, err end
        end
        -- save pair in table
        if headers[name] then headers[name] = headers[name] .. ", " .. value
        else headers[name] = value end
    end
    return headers
end

-----------------------------------------------------------------------------
-- Extra sources and sinks
-----------------------------------------------------------------------------
socket.sourcet["http-chunked"] = function(sock, headers)
    return base.setmetatable({
        getfd = function() return sock:getfd() end,
        dirty = function() return sock:dirty() end
    }, {
        __call = function()
            -- get chunk size, skip extention
            local line, err = sock:receive()
            if err then return nil, err end
            local size = base.tonumber(string.gsub(line, ";.*", ""), 16)
            if not size then return nil, "invalid chunk size" end
            -- was it the last chunk?
            if size > 0 then
                -- if not, get chunk and skip terminating CRLF
                local chunk, err, part = sock:receive(size)
                if chunk then sock:receive() end
                return chunk, err
            else
                -- if it was, read trailers into headers table
                headers, err = receiveheaders(sock, headers)
                if not headers then return nil, err end
            end
        end
    })
end

socket.sinkt["http-chunked"] = function(sock)
    return base.setmetatable({
        getfd = function() return sock:getfd() end,
        dirty = function() return sock:dirty() end
    }, {
        __call = function(self, chunk, err)
            if not chunk then return sock:send("0\r\n\r\n") end
            local size = string.format("%X\r\n", string.len(chunk))
            return sock:send(size ..  chunk .. "\r\n")
        end
    })
end

-----------------------------------------------------------------------------
-- Low level HTTP API
-----------------------------------------------------------------------------
local metat = { __index = {} }

function _M.open(host, port, create)
    -- create socket with user connect function, or with default
    local c = socket.try((create or socket.tcp)())
    local h = base.setmetatable({ c = c }, metat)
    -- create finalized try
    h.try = socket.newtry(function() h:close() end)
    -- set timeout before connecting
    h.try(c:settimeout(_M.TIMEOUT))
    h.try(c:connect(host, port or PORT))
    -- here everything worked
    return h
end

function metat.__index:sendrequestline(method, uri)
    local reqline = string.format("%s %s HTTP/1.1\r\n", method or "GET", uri)
    return self.try(self.c:send(reqline))
end

function metat.__index:sendheaders(tosend)
    local canonic = headers.canonic
    local h = "\r\n"
    for f, v in base.pairs(tosend) do
        h = (canonic[f] or f) .. ": " .. v .. "\r\n" .. h
    end
    self.try(self.c:send(h))
    return 1
end

function metat.__index:sendbody(headers, source, step)
    source = source or ltn12.source.empty()
    step = step or ltn12.pump.step
    -- if we don't know the size in advance, send chunked and hope for the best
    local mode = "http-chunked"
    if headers["content-length"] then mode = "keep-open" end
    return self.try(ltn12.pump.all(source, socket.sink(mode, self.c), step))
end

function metat.__index:receivestatusline()
    local status = self.try(self.c:receive(5))
    -- identify HTTP/0.9 responses, which do not contain a status line
    -- this is just a heuristic, but is what the RFC recommends
    if status ~= "HTTP/" then return nil, status end
    -- otherwise proceed reading a status line
    status = self.try(self.c:receive("*l", status))
    local code = socket.skip(2, string.find(status, "HTTP/%d*%.%d* (%d%d%d)"))
    return self.try(base.tonumber(code), status)
end

function metat.__index:receiveheaders()
    return self.try(receiveheaders(self.c))
end

function metat.__index:receivebody(headers, sink, step)
    sink = sink or ltn12.sink.null()
    step = step or ltn12.pump.step
    local length = base.tonumber(headers["content-length"])
    local t = headers["transfer-encoding"] -- shortcut
    local mode = "default" -- connection close
    if t and t ~= "identity" then mode = "http-chunked"
    elseif base.tonumber(headers["content-length"]) then mode = "by-length" end
    return self.try(ltn12.pump.all(socket.source(mode, self.c, length),
        sink, step))
end

function metat.__index:receive09body(status, sink, step)
    local source = ltn12.source.rewind(socket.source("until-closed", self.c))
    source(status)
    return self.try(ltn12.pump.all(source, sink, step))
end

function metat.__index:close()
    return self.c:close()
end

-----------------------------------------------------------------------------
-- High level HTTP API
-----------------------------------------------------------------------------
local function adjusturi(reqt)
    local u = reqt
    -- if there is a proxy, we need the full url. otherwise, just a part.
    if not reqt.proxy and not _M.PROXY then
        u = {
           path = socket.try(reqt.path, "invalid path 'nil'"),
           params = reqt.params,
           query = reqt.query,
           fragment = reqt.fragment
        }
    end
    return url.build(u)
end

local function adjustproxy(reqt)
    local proxy = reqt.proxy or _M.PROXY
    if proxy then
        proxy = url.parse(proxy)
        return proxy.host, proxy.port or 3128
    else
        return reqt.host, reqt.port
    end
end

local function adjustheaders(reqt)
    -- default headers
    local host = string.gsub(reqt.authority, "^.-@", "")
    local lower = {
        ["user-agent"] = _M.USERAGENT,
        ["host"] = host,
        ["connection"] = "close, TE",
        ["te"] = "trailers"
    }
    -- if we have authentication information, pass it along
    if reqt.user and reqt.password then
        lower["authorization"] =
            "Basic " ..  (mime.b64(reqt.user .. ":" ..
		url.unescape(reqt.password)))
    end
    -- if we have proxy authentication information, pass it along
    local proxy = reqt.proxy or _M.PROXY
    if proxy then
        proxy = url.parse(proxy)
        if proxy.user and proxy.password then
            lower["proxy-authorization"] =
                "Basic " ..  (mime.b64(proxy.user .. ":" .. proxy.password))
        end
    end
    -- override with user headers
    for i,v in base.pairs(reqt.headers or lower) do
        lower[string.lower(i)] = v
    end
    return lower
end

-- default url parts
local default = {
    host = "",
    port = PORT,
    path ="/",
    scheme = "http"
}

local function adjustrequest(reqt)
    -- parse url if provided
    local nreqt = reqt.url and url.parse(reqt.url, default) or {}
    -- explicit components override url
    for i,v in base.pairs(reqt) do nreqt[i] = v end
    if nreqt.port == "" then nreqt.port = PORT end
    if not (nreqt.host and nreqt.host ~= "") then
        socket.try(nil, "invalid host '" .. base.tostring(nreqt.host) .. "'")
    end
    -- compute uri if user hasn't overriden
    nreqt.uri = reqt.uri or adjusturi(nreqt)
    -- adjust headers in request
    nreqt.headers = adjustheaders(nreqt)
    -- ajust host and port if there is a proxy
    nreqt.host, nreqt.port = adjustproxy(nreqt)
    return nreqt
end

local function shouldredirect(reqt, code, headers)
    local location = headers.location
    if not location then return false end
    location = string.gsub(location, "%s", "")
    if location == "" then return false end
    local scheme = string.match(location, "^([%w][%w%+%-%.]*)%:")
    if scheme and not SCHEMES[scheme] then return false end
    return (reqt.redirect ~= false) and
           (code == 301 or code == 302 or code == 303 or code == 307) and
           (not reqt.method or reqt.method == "GET" or reqt.method == "HEAD")
           and (not reqt.nredirects or reqt.nredirects < 5)
end

local function shouldreceivebody(reqt, code)
    if reqt.method == "HEAD" then return nil end
    if code == 204 or code == 304 then return nil end
    if code >= 100 and code < 200 then return nil end
    return 1
end

-- forward declarations
local trequest, tredirect

--[[local]] function tredirect(reqt, location)
    local result, code, headers, status = trequest {
        -- the RFC says the redirect URL has to be absolute, but some
        -- servers do not respect that
        url = url.absolute(reqt.url, location),
        source = reqt.source,
        sink = reqt.sink,
        headers = reqt.headers,
        proxy = reqt.proxy,
        nredirects = (reqt.nredirects or 0) + 1,
        create = reqt.create
    }
    -- pass location header back as a hint we redirected
    headers = headers or {}
    headers.location = headers.location or location
    return result, code, headers, status
end

--[[local]] function trequest(reqt)
    -- we loop until we get what we want, or
    -- until we are sure there is no way to get it
    local nreqt = adjustrequest(reqt)
    local h = _M.open(nreqt.host, nreqt.port, nreqt.create)
    -- send request line and headers
    h:sendrequestline(nreqt.method, nreqt.uri)
    h:sendheaders(nreqt.headers)
    -- if there is a body, send it
    if nreqt.source then
        h:sendbody(nreqt.headers, nreqt.source, nreqt.step)
    end
    local code, status = h:receivestatusline()
    -- if it is an HTTP/0.9 server, simply get the body and we are done
    if not code then
        h:receive09body(status, nreqt.sink, nreqt.step)
        return 1, 200
    end
    local headers
    -- ignore any 100-continue messages
    while code == 100 do
        headers = h:receiveheaders()
        code, status = h:receivestatusline()
    end
    headers = h:receiveheaders()
    -- at this point we should have a honest reply from the server
    -- we can't redirect if we already used the source, so we report the error
    if shouldredirect(nreqt, code, headers) and not nreqt.source then
        h:close()
        return tredirect(reqt, headers.location)
    end
    -- here we are finally done
    if shouldreceivebody(nreqt, code) then
        h:receivebody(headers, nreqt.sink, nreqt.step)
    end
    h:close()
    return 1, code, headers, status
end

-- turns an url and a body into a generic request
local function genericform(u, b)
    local t = {}
    local reqt = {
        url = u,
        sink = ltn12.sink.table(t),
        target = t
    }
    if b then
        reqt.source = ltn12.source.string(b)
        reqt.headers = {
            ["content-length"] = string.len(b),
            ["content-type"] = "application/x-www-form-urlencoded"
        }
        reqt.method = "POST"
    end
    return reqt
end

_M.genericform = genericform

local function srequest(u, b)
    local reqt = genericform(u, b)
    local _, code, headers, status = trequest(reqt)
    return table.concat(reqt.target), code, headers, status
end

_M.request = socket.protect(function(reqt, body)
    if base.type(reqt) == "string" then return srequest(reqt, body)
    else return trequest(reqt) end
end)

return _M
]=], "@socket.http.lua"))

package.preload["socket.url"] = assert((loadstring or load)([=[
-----------------------------------------------------------------------------
-- URI parsing, composition and relative URL resolution
-- LuaSocket toolkit.
-- Author: Diego Nehab
-----------------------------------------------------------------------------

-----------------------------------------------------------------------------
-- Declare module
-----------------------------------------------------------------------------
local string = require("string")
local base = _G
local table = require("table")
local socket = require("socket")

socket.url = {}
local _M = socket.url

-----------------------------------------------------------------------------
-- Module version
-----------------------------------------------------------------------------
_M._VERSION = "URL 1.0.3"

-----------------------------------------------------------------------------
-- Encodes a string into its escaped hexadecimal representation
-- Input
--   s: binary string to be encoded
-- Returns
--   escaped representation of string binary
-----------------------------------------------------------------------------
function _M.escape(s)
    return (string.gsub(s, "([^A-Za-z0-9_])", function(c)
        return string.format("%%%02x", string.byte(c))
    end))
end

-----------------------------------------------------------------------------
-- Protects a path segment, to prevent it from interfering with the
-- url parsing.
-- Input
--   s: binary string to be encoded
-- Returns
--   escaped representation of string binary
-----------------------------------------------------------------------------
local function make_set(t)
    local s = {}
    for i,v in base.ipairs(t) do
        s[t[i]] = 1
    end
    return s
end

-- these are allowed within a path segment, along with alphanum
-- other characters must be escaped
local segment_set = make_set {
    "-", "_", ".", "!", "~", "*", "'", "(",
    ")", ":", "@", "&", "=", "+", "$", ",",
}

local function protect_segment(s)
    return string.gsub(s, "([^A-Za-z0-9_])", function (c)
        if segment_set[c] then return c
        else return string.format("%%%02X", string.byte(c)) end
    end)
end

-----------------------------------------------------------------------------
-- Unencodes a escaped hexadecimal string into its binary representation
-- Input
--   s: escaped hexadecimal string to be unencoded
-- Returns
--   unescaped binary representation of escaped hexadecimal  binary
-----------------------------------------------------------------------------
function _M.unescape(s)
    return (string.gsub(s, "%%(%x%x)", function(hex)
        return string.char(base.tonumber(hex, 16))
    end))
end

-----------------------------------------------------------------------------
-- Builds a path from a base path and a relative path
-- Input
--   base_path
--   relative_path
-- Returns
--   corresponding absolute path
-----------------------------------------------------------------------------
local function absolute_path(base_path, relative_path)
    if string.sub(relative_path, 1, 1) == "/" then return relative_path end
    local path = string.gsub(base_path, "[^/]*$", "")
    path = path .. relative_path
    path = string.gsub(path, "([^/]*%./)", function (s)
        if s ~= "./" then return s else return "" end
    end)
    path = string.gsub(path, "/%.$", "/")
    local reduced
    while reduced ~= path do
        reduced = path
        path = string.gsub(reduced, "([^/]*/%.%./)", function (s)
            if s ~= "../../" then return "" else return s end
        end)
    end
    path = string.gsub(reduced, "([^/]*/%.%.)$", function (s)
        if s ~= "../.." then return "" else return s end
    end)
    return path
end

-----------------------------------------------------------------------------
-- Parses a url and returns a table with all its parts according to RFC 2396
-- The following grammar describes the names given to the URL parts
-- <url> ::= <scheme>://<authority>/<path>;<params>?<query>#<fragment>
-- <authority> ::= <userinfo>@<host>:<port>
-- <userinfo> ::= <user>[:<password>]
-- <path> :: = {<segment>/}<segment>
-- Input
--   url: uniform resource locator of request
--   default: table with default values for each field
-- Returns
--   table with the following fields, where RFC naming conventions have
--   been preserved:
--     scheme, authority, userinfo, user, password, host, port,
--     path, params, query, fragment
-- Obs:
--   the leading '/' in {/<path>} is considered part of <path>
-----------------------------------------------------------------------------
function _M.parse(url, default)
    -- initialize default parameters
    local parsed = {}
    for i,v in base.pairs(default or parsed) do parsed[i] = v end
    -- empty url is parsed to nil
    if not url or url == "" then return nil, "invalid url" end
    -- remove whitespace
    -- url = string.gsub(url, "%s", "")
    -- get scheme
    url = string.gsub(url, "^([%w][%w%+%-%.]*)%:",
        function(s) parsed.scheme = s; return "" end)
    -- get authority
    url = string.gsub(url, "^//([^/]*)", function(n)
        parsed.authority = n
        return ""
    end)
    -- get fragment
    url = string.gsub(url, "#(.*)$", function(f)
        parsed.fragment = f
        return ""
    end)
    -- get query string
    url = string.gsub(url, "%?(.*)", function(q)
        parsed.query = q
        return ""
    end)
    -- get params
    url = string.gsub(url, "%;(.*)", function(p)
        parsed.params = p
        return ""
    end)
    -- path is whatever was left
    if url ~= "" then parsed.path = url end
    local authority = parsed.authority
    if not authority then return parsed end
    authority = string.gsub(authority,"^([^@]*)@",
        function(u) parsed.userinfo = u; return "" end)
    authority = string.gsub(authority, ":([^:%]]*)$",
        function(p) parsed.port = p; return "" end)
    if authority ~= "" then 
        -- IPv6?
        parsed.host = string.match(authority, "^%[(.+)%]$") or authority 
    end
    local userinfo = parsed.userinfo
    if not userinfo then return parsed end
    userinfo = string.gsub(userinfo, ":([^:]*)$",
        function(p) parsed.password = p; return "" end)
    parsed.user = userinfo
    return parsed
end

-----------------------------------------------------------------------------
-- Rebuilds a parsed URL from its components.
-- Components are protected if any reserved or unallowed characters are found
-- Input
--   parsed: parsed URL, as returned by parse
-- Returns
--   a stringing with the corresponding URL
-----------------------------------------------------------------------------
function _M.build(parsed)
    --local ppath = _M.parse_path(parsed.path or "")
    --local url = _M.build_path(ppath)
    local url = parsed.path or ""
    if parsed.params then url = url .. ";" .. parsed.params end
    if parsed.query then url = url .. "?" .. parsed.query end
    local authority = parsed.authority
    if parsed.host then
        authority = parsed.host
        if string.find(authority, ":") then -- IPv6?
            authority = "[" .. authority .. "]"
        end
        if parsed.port then authority = authority .. ":" .. base.tostring(parsed.port) end
        local userinfo = parsed.userinfo
        if parsed.user then
            userinfo = parsed.user
            if parsed.password then
                userinfo = userinfo .. ":" .. parsed.password
            end
        end
        if userinfo then authority = userinfo .. "@" .. authority end
    end
    if authority then url = "//" .. authority .. url end
    if parsed.scheme then url = parsed.scheme .. ":" .. url end
    if parsed.fragment then url = url .. "#" .. parsed.fragment end
    -- url = string.gsub(url, "%s", "")
    return url
end

-----------------------------------------------------------------------------
-- Builds a absolute URL from a base and a relative URL according to RFC 2396
-- Input
--   base_url
--   relative_url
-- Returns
--   corresponding absolute url
-----------------------------------------------------------------------------
function _M.absolute(base_url, relative_url)
    local base_parsed
    if base.type(base_url) == "table" then
        base_parsed = base_url
        base_url = _M.build(base_parsed)
    else
        base_parsed = _M.parse(base_url)
    end
    local relative_parsed = _M.parse(relative_url)
    if not base_parsed then return relative_url
    elseif not relative_parsed then return base_url
    elseif relative_parsed.scheme then return relative_url
    else
        relative_parsed.scheme = base_parsed.scheme
        if not relative_parsed.authority then
            relative_parsed.authority = base_parsed.authority
            if not relative_parsed.path then
                relative_parsed.path = base_parsed.path
                if not relative_parsed.params then
                    relative_parsed.params = base_parsed.params
                    if not relative_parsed.query then
                        relative_parsed.query = base_parsed.query
                    end
                end
            else    
                relative_parsed.path = absolute_path(base_parsed.path or "",
                    relative_parsed.path)
            end
        end
        return _M.build(relative_parsed)
    end
end

-----------------------------------------------------------------------------
-- Breaks a path into its segments, unescaping the segments
-- Input
--   path
-- Returns
--   segment: a table with one entry per segment
-----------------------------------------------------------------------------
function _M.parse_path(path)
    local parsed = {}
    path = path or ""
    --path = string.gsub(path, "%s", "")
    string.gsub(path, "([^/]+)", function (s) table.insert(parsed, s) end)
    for i = 1, #parsed do
        parsed[i] = _M.unescape(parsed[i])
    end
    if string.sub(path, 1, 1) == "/" then parsed.is_absolute = 1 end
    if string.sub(path, -1, -1) == "/" then parsed.is_directory = 1 end
    return parsed
end

-----------------------------------------------------------------------------
-- Builds a path component from its segments, escaping protected characters.
-- Input
--   parsed: path segments
--   unsafe: if true, segments are not protected before path is built
-- Returns
--   path: corresponding path stringing
-----------------------------------------------------------------------------
function _M.build_path(parsed, unsafe)
    local path = ""
    local n = #parsed
    if unsafe then
        for i = 1, n-1 do
            path = path .. parsed[i]
            path = path .. "/"
        end
        if n > 0 then
            path = path .. parsed[n]
            if parsed.is_directory then path = path .. "/" end
        end
    else
        for i = 1, n-1 do
            path = path .. protect_segment(parsed[i])
            path = path .. "/"
        end
        if n > 0 then
            path = path .. protect_segment(parsed[n])
            if parsed.is_directory then path = path .. "/" end
        end
    end
    if parsed.is_absolute then path = "/" .. path end
    return path
end

return _M
]=], "@socket.url.lua"))

package.preload["d2tree"] = assert((loadstring or load)([=[
local d2tree = {
    dd = false
}

local function PRINT_DBG(ss)
    if d2tree.dd then
        print(ss)
    end
end

local function inarr(s, arr)
    for _, v in ipairs(arr) do
        if v == s then
            return true
        end
    end
    return false
end

local function inedges(e, edges)
    if edges == nil then
        return false
    end
    for _, v in ipairs(edges) do
        if e[1] == v[1] and e[2] == v[2] then
            return true
        end
    end
    return false
end

local function del_indegree(node, edges, indegree) 
    if edges == nil then
        return
    end
    for _, v in pairs(edges) do
        assert(#v == 2)
        if v[1] == node then
            indegree[v[2]] = indegree[v[2]] - 1
            PRINT_DBG(string.format("indegree[%s] = %d", v[2], indegree[v[2]]))
        end
    end
end

local function tsort_one(edges, indegree, sorted, hprio_node)
    local node, rnode, min_degree = "", "", ""
    local min = 65535
    local nodebk = {}
    for k, v in pairs(indegree) do
        if not sorted[k] then
            if v == 0 then
                if type(hprio_node) == "table" and hprio_node[k] then
                    node = k
                    break
                else
                    table.insert(nodebk, k)
                end
            else
                if min > v or (min == v and type(hprio_node) == "table" and hprio_node[k] ~= nil) then
                    min = v
                    min_degree = k
                end
            end
        end
    end
    if node ~= "" then
        del_indegree(node, edges, indegree)
        rnode = node
    else
        if #nodebk > 0 then
            del_indegree(nodebk[1], edges, indegree)
            rnode = nodebk[1]
        else
            PRINT_DBG("Faled to find zero indegree node, MUST cyclic graph")
            del_indegree(min_degree, edges, indegree)
            rnode = min_degree
        end
    end
    PRINT_DBG(string.format("tsort one: rnode = %s, node = %s, nodebk = %s, min_degree = %s, sorted[%s] = %s",
                            rnode, node, (#nodebk > 0 and nodebk[1] or "") , min_degree, node, tostring(sorted[rnode])))
    sorted[rnode] = true
    return rnode
end


local function merge_tree(level, root, index, edges, tsort, dfsorted, new_edges)
    for i = index+1, #tsort do
        if not dfsorted[i] then
            if inedges({tsort[index], tsort[i]}, edges) then
                table.insert(new_edges, {tsort[index], tsort[i], root, level+1})
                PRINT_DBG(string.format("add one edge when merge tree: %s, %s, %s",tsort[index], tsort[i], root))
                dfsorted[i] = true
                merge_tree(level+1, root, i, edges, tsort, dfsorted, new_edges)
            end
        end
    end
end

local function find_root(tsort, dfsorted)
    for k, v in ipairs(tsort) do
        if not dfsorted[k] then
            return k
        end
    end
    return 0
end


local function topo_sort(count, edges, indegree, hprio_node)
    local tsort, sorted, root = {}, {}, {}
    local new_edges = {}
    repeat
        node = tsort_one(edges, indegree, sorted, hprio_node)
        PRINT_DBG(string.format("topo sort: add one node %s", node))
        table.insert(tsort, node)
    until(#tsort >= count)

    -- DFS traverse
    local dfsorted = {}
    while(true) do
        index = find_root(tsort, dfsorted)
        if index <= 0 then
            break
        end
        PRINT_DBG(string.format("Find root: tsort[%d] = %s", index, tsort[index]))
        dfsorted[index] = true
        table.insert(root, tsort[index])
        merge_tree(1, tsort[index], index, edges, tsort, dfsorted, new_edges)
    end

    return root, new_edges
end

local function fill_all_nodes(t, roots, new_edges)
    local emap = {}

    for _, v in ipairs(roots) do
        emap[v] = {["parent"] = v, ["root"] = v, ["ntype"] = "root", ["level"] = 1}
    end

    for _, v in ipairs(new_edges) do -- [parent, node, root]
        emap[v[2]] = {["parent"] = v[1], ["root"] = v[3], ["ntype"] = "branch", ["level"] = v[4]}
        PRINT_DBG(string.format("Fill branch, emap[%s] = parent(%s), root(%s), level(%s)", v[2], v[1], v[3], v[4]))
    end

    -- generate node=>[parent1, parent2, ...]
    local nparent = {}
    for k, v in pairs(t) do
        for _, vv in ipairs(v) do
            if not inarr(vv, roots) and not emap[vv] then
                if not nparent[vv] then
                    nparent[vv] = {k}
                else
                    table.insert(nparent[vv], k)
                end
            end
        end
    end

    -- find max level branch as parent for other node
    for k, v in pairs(nparent) do
        local maxlevel = 0
        local pp = nil
        for _, vv in ipairs(v) do
            if maxlevel < emap[vv]["level"] then
                maxlevel = emap[vv]["level"]
                pp = vv
            end
        end
        if pp ~= nil then
            emap[k] = {["parent"] = pp, ["root"] = emap[pp]["root"], ["ntype"] = "term", ["level"] = maxlevel + 1}
            PRINT_DBG(string.format("Fill leaf, emap[%s] = parent(%s), root(%s), level(%d)",
                                    vv, pp, emap[k]["root"], emap[k]["level"]))
        end
    end

    return emap
end

-- input fmt:
--  t
--   {["p1"]={"c11","c12","c13","p2","p3","p4"},["p2"]={"c21","c22","c23","p3","p4"},["p3"]={"c31","c32","c33","p4"},["p4"]={"c41", "c11", "c21"}}
--   {["p1"]={"c11","c12","c13","p2","p3","p4"},["p2"]={"c21","c22","c23","p3","p4"},["p3"]={"c31","c32","c33"},["p4"]={"c41", "c11", "c21"}}
--   
--   {["p1"]={"c11","c12","c13","p2","p3"},["p2"]={"c21","c22","c23","p3"},["p3"]={"c31","c32","c33"},["p4"]={"c41", "c11", "c21"}}
--   {["p1"]={},["p2"]={},["p3"]={},["p4"]={}}
--
--   {["p1"] = {"p2"}, ["p2"] = {"p3"}, ["p3"] = {"p1"}}
--
--  hprio_node
--   {["p1"] = 1, ["p2"] = 1}
--
-- output:
--   roots, vertexs {"p2", "p3"}
--   emap, all edges(node->{parent,level...})
--   new_edges, branch edges
function d2tree.calc_trees(t, hprio_node)
    local vertexs, indegree = {}, {}
    local edges = {}

    -- collect all branch nodes and reset indgree
    for k, v in pairs(t) do
        table.insert(vertexs, k)
        indegree[k] = 0
        PRINT_DBG(string.format("add vertex, %s", k))
    end
    if #vertexs == 0 then
        return {}, {}, {}
    end
    -- collect all branch node's edges and calc indegree
    for k, v in pairs(t) do
        for _, vv in ipairs(v) do
            if inarr(vv, vertexs) then
                table.insert(edges, {k, vv})
                indegree[vv] = indegree[vv] + 1
                PRINT_DBG(string.format("add edges, indegree[%s]=%d, indegree[%s] = %d", 
                                        k, indegree[k], vv, indegree[vv]))
            end
        end
    end

    local roots, new_edges = topo_sort(#vertexs, edges, indegree, hprio_node)
    local emap = fill_all_nodes(t, roots, new_edges)
    return roots, emap, new_edges
end

local function show_node(node, emap, attrs)
    local prefix, content = "", ""
    prefix = string.rep("-", (emap[node]["level"] - 1)*4)
    content = string.format("node:%s,parent:%s,level:%d",
                            node, emap[node]["parent"], emap[node]["level"])
    if type(attrs) == "table" then
        for k, _ in pairs(attrs) do
            content = content..string.format(",%s:%s", k, emap[node][k] or "")
        end
    end
    return prefix..content.."\n"
end

local function show_root_loop(node, emap, attrs)
    local tstring = show_node(node, emap, attrs)
    for k, v in pairs(emap) do
        if v["parent"] == node and k ~= node then
            tstring = tstring..show_root_loop(k, emap, attrs)
        end
    end
    return tstring
end

function d2tree.show_trees(roots, emap, attrs)
    local tstring = ""
    for _, rr in pairs(roots) do
        tstring = tstring..show_root_loop(rr, emap, attrs)
        tstring = tstring.."\n"
    end
    return tstring
end

return d2tree
]=], "@d2tree.lua"))

package.preload["sampling"] = assert((loadstring or load)([=[


local sampling = {}


local function accept(sar)
    sar.token = sar.token + sar.ratio

    local tolerance_value = 1e-6
    -- double(float) can not just use < to judge
    if sar.token < 1 and math.abs(1 - sar.token) > tolerance_value then
        sar.droppedCount = sar.droppedCount + 1
        return false
    end

    sar.acceptedCount = sar.acceptedCount + 1
    sar.token = sar.token - 1
    return true
end

local function show(sar)
    return {
        ratio = sar.ratio,
        acceptedCount = sar.acceptedCount,
        droppedCount = sar.droppedCount,
    }
end

local function getRatio(sar)
    return sar.ratio
end


function sampling.newAverager(ratio, stail)
    -- if you want data sampling of 1:100, please set "ratio" to 0.01 .
    -- if you want sampling the tail per segment, please set "stail" to true.

    if ratio >= 1 then
        return nil
    end

    local sar = {
        ratio = ratio,
        token = stail and 0 or (1 - ratio),

        acceptedCount = 0,
        droppedCount = 0,
    }

    return setmetatable(
        sar,
        {
            __index = {
                accept = accept,
                show = show,
                getRatio = getRatio,
            }
        }
    )
end


return sampling

]=], "@sampling.lua"))

package.preload["tlv"] = assert((loadstring or load)([=[
local log = require"log"

local tlv = {}

function tlv.write(ttype, value)
    local buf = string.pack(">HI", ttype, #value)
    return buf..value
end

function tlv.read(data, pos) 
    local ttype, len, nn = string.unpack(">HI", data, pos)
    return ttype, data:sub(nn, nn + len - 1), string.packsize(">HI") + len
end

function tlv.write_uint32(ttype, number)
    return string.pack(">HII", ttype, 4, number)
end

return tlv
]=], "@tlv.lua"))

package.preload["cliclient"] = assert((loadstring or load)([=[
local socket = require"socket"
local unix = require"socket.unix"
local cjson = require"cjson"
local log = require"log"
local mystring = require"mystring"

local cliclient = {}

local function usage()
    return [[
usage is following:

1. ./CLI_client '{}'
    all is in one json
2. ./CLI_client help [subtype action]
    help usage
       only help, means all brief help
       help and subtype, means subtype help
       help and subtype and action, means action help for such subtype
3. ./CLI_client subtype[:type] action ['{}']
   args will be expanded to '{type = type, subtype = subtype, action = action, ...}'
   last parameter can be empty if action need not any parameter
]]
end

local function help(subtype, action)
    if subtype == nil then
        return '{"action":"help"}'
    elseif action == nil then
        return '{"action":"help", "subtype":"'..subtype..'"}'
    else
        return '{"action":"help", "subtype":"'..subtype..'", "name":"'..action..'"}'
    end
end

local function cli_cmd(path, msg)
    local t = unix.tcp()
    _, err = t:connect(path)
    if err then
        return nil, "Failed to connect path "..path..", err is "..err
    end

    t:settimeout(180)
    local len = string.pack("I", #msg)
    t:send(len)
    -- t:send(msg:sub(1, 3))
    -- os.execute("sleep 8")
    -- t:send(msg:sub(4, -1))
    t:send(msg)
    -- log.trace("send msg "..msg, "len is "..#msg)
    buf, err = t:receive(4)
    if err then
        t:close()
        return nil, err
    end
    len = string.unpack("I", buf)
    if len > 0 then
        resp, err = t:receive(len)
    else
        resp, err = "", nil
    end
    t:close()
    return resp, err
end

local function cmd_prepair(stype, action, other)
    local t = {}
    if other then
        local ok
        ok, t = pcall(cjson.decode, other)
        if not ok then
            error("Failed to json decode for "..other)
        end
    end

    t.subtype, t.type = mystring.split(stype, ":")
    if not t.type then
        t.type = t.subtype
    end
    t.action = action
    return cjson.encode(t)
end

local function add_nonmainp_flag(msg)
    local ok, t = pcall(cjson.decode, msg)
    if not ok then
        error("Failed to json decode for "..msg)
    end
    if type(t.nonmainp) ~= "nil" then
        error(msg.." should not have the key nonmainp")
    end
    t.nonmainp = true
    return cjson.encode(t)
end

function cliclient.main(ismainp, path, ...)
    local t = {...}
    local argc = #t
    local err = nil msg = nil

    if t[1] == "help" then
        msg = help(t[2], t[3])
    elseif argc == 1 then
        local firstch = t[1]:sub(1, 1)
        if firstch == "{" then -- json obj
            msg = t[1]
        elseif firstch == "[" then
            return nil, usage()
        else
            msg = string.format([[{"action":"%s"}]], t[1])
        end
    elseif argc == 3 or argc == 2 then
        msg = cmd_prepair(t[1], t[2], t[3])
    else
        return nil, usage()
    end

    if not ismainp then
        msg = add_nonmainp_flag(msg)
    end

    resp, err = cli_cmd(path, msg)
    if err then
        return nil, err.."\n"..usage()
    else
        return resp, nil
    end
end

return cliclient
]=], "@cliclient.lua"))

package.preload["cliserver"] = assert((loadstring or load)([=[
local socket = require("socket")
local unix = require("socket.unix")
local msocket = require("msocket")
local log = require("log")
local cjson = require("cjson")

local cliserver = {
}

local function cli_send(s, msg)
    local buf = string.pack("I", #msg)..msg
    coroutine.yield()
    local ret, err = msocket.polite_send(s, buf)
    if err then
        log.warn("Failed to send, err is", err)
    end
end

local function cli_recv(s)
    -- recv head
    local buf, err = msocket.polite_receive(s, 4)
    if err then
        return nil, "error for receive, err is "..err
    end

    local len = string.unpack("I", buf)
    if len <= 0 or len > 10000000 then
        -- actually not need check larger then 10000000 (about 9.5MB),
        -- here just avoid some tricks or carelessness to cause fault.
        return nil, "error unpack len, len is "..len
    end


    -- recv body
    buf, err = msocket.polite_receive(s, len)
    if err then
        return nil, "error receive body, len is "..len.. ", err is "..err
    end

    return buf
end

local function cli_resp(s)
    local msg, err = cli_recv(s)
    if err then
        return false, err
    end

    local ok, t = pcall(cjson.decode, msg)
    if not ok then
        return false, "wrong input json msg "..msg..", err is "..t
    else
        local ok, m = lcmd_run(t)
        if not ok then
            return false, string.format("failed run lcmd_run err(%s) for msg(%s) ", m, msg)
        end
        if m == nil then
            return true, ""
        end
        local ok, reply = pcall(cjson.encode, m)
        if not ok then
            return false, string.format("failed run cjson encode err(%s)", reply)
        end
        return true, reply
    end
end

local function server_run(cc, s)
    s:settimeout(0)

    msocket.add(cc, s)
    local ok, msg = cli_resp(s)
    msocket.del(s)
    if not ok then
        -- do nothing
    end

    msocket.add(cc, nil, s)
    cli_send(s, msg)
    msocket.del(s, true)

    s:close()
end

function cliserver.init(sockname) 
    local t = unix.tcp() err = nil

    os.remove(sockname)
    _, err = t:bind(sockname)
    if err then
        return "Failed to bind "..sockname, ", err is "..err
    end

    _, err = t:listen()
    if err then
        return "Failed to listen "..sockname, ", err is "..err
    end

    -- coroutine init
    co = msocket.coroutine_create("cliserver", 0, 
        function ()
            local cc = coroutine.running()
            while true do
                local s = t:accept()
                msocket.del(t)
                server_run(cc, s)
                msocket.add(cc, t)
                coroutine.yield()
            end
        end
    )
    if not co then
        return "Failed to create coroutine cliserver, check coroutinename err"
    end
   
    msocket.add(co, t)
    return nil
end

return cliserver
]=], "@cliserver.lua"))

package.preload["kengine"] = assert((loadstring or load)([=[
local pcap = require"pcap"
local csys = require"c.sys"
local ctime = require"c.time"
local timer = require("timer")
local log = require("log")
local actor = require("luactor")
local mystring = require("mystring")
local myip = require("myip")
local msocket = require("msocket")


local kengine = {
    iface = "",
    filter = "",
    real_filter = "",
    enable = false,
    timeout = 300,              -- 5 minutes for session clean

    dynfilter = {               -- dynamic filter for hot module which need capture additional packets
        -- [KEYNAME] = STRING,  -- KEYNAME can be hot module type
    },

    co = nil,                   -- coroutine for read pcap

    -- stat
    failed_cnt = 0, 
    pub_cnt = 0, 
    msg = "", 
    iface_mac = "", 
    pp = nil,                   -- pcap object
    status = "",                -- disable/initial/ok/failed
    pkts = 0,
    sess_all = 0,
    sess_cnt = 0, 
    -- key: {sip, dip, sport, dport, proto, smac}
    sess = {}
}
------------------------------------------------------------------
-- session parse
------------------------------------------------------------------
local function session_key(one, out)
    if out then
        return one.sip .. "_" .. one.sport .. "_" .. one.proto .. "_" .. one.dip .. "_" .. one.dport
    else
        return one.dip .. "_" .. one.dport .. "_" .. one.proto .. "_" .. one.sip .. "_" .. one.sport
    end
end

local function find_session(one, sess)
    local key = session_key(one, true)
    if sess[key] then
        return sess[key], true
    else
        key = session_key(one, false) 
        if sess[key] then
            return sess[key], false
        end
    end
    return nil
end

local function timeout_session(sess, timenow)
    local cnt = 0
    for k, v in pairs(sess) do
        if v.lasttime + kengine.timeout <= timenow then
            sess[k] = nil
            cnt = cnt + 1
        end
    end
    return cnt
end

local function parse_session(one, sess)
    local s, output = find_session(one, sess)
    if s then
        if dir then
            s.outpkts = s.outpkts + 1
            s.outbytes = s.outbytes + one.data:len()
        else
            s.inpkts = s.inpkts + 1
            s.inbytes = s.inbytes + one.data:len()
        end
        return s, 0
    else
        if one.out then
            local key = session_key(one, true)
            sess[key] = {
                tuple = {one.sip, one.sport, one.proto, one.dip, one.dport}, 
                inpkts = 0, outpkts = 0, inbytes = 0, outbytes = 0, 
            }
            s = sess[key]
        else
            local key = session_key(one, false)
            sess[key] = {
                tuple = {one.dip, one.dport, one.proto, one.sip, one.sport}, 
                inpkts = 0, outpkts = 0, inbytes = 0, outbytes = 0, 
            }
            s = sess[key]
        end
        return s, 1
    end
end


------------------------------------------------------------------
-- pkt parse
------------------------------------------------------------------
local function parse_pcap(data, timestamp)
    -- ethhdr = "c6c6H", iphdr = "BBHHHBBHc4c4", ipv6hdr = "BB3HBBc16c16", tcphdr = "HHc4c4HHHH", udphdr = "HHHH", icmphdr = "BBHc4"
    local offset = 1
    local one = {dip = "", dport = 0, offset = 0, data = ""} -- smac/dmac, sip/dip, sport/dport, proto

    local len = #data
    if len < 34 then
        return nil, "too small len "..len
    end
    local dmac, smac, h_proto = string.unpack(">c6c6H", data, offset)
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
    end
    one.smac = myip.mac_ntoa(smac)
    one.dmac = myip.mac_ntoa(dmac)

    -- ipv4
    if h_proto == 0x0800 then          -- ETH_P_IP
        one.l3_proto = "IPV4"
        one.iphdr_ihl = string.unpack(">B", data, offset)
        one.ip_header_length = (one.iphdr_ihl & 0x0f) * 4
        one.ip_total_length = string.unpack(">H", data, offset + 2)
        one.proto, _, one.sip, one.dip = string.unpack(">BHc4c4", data, offset + 9)
        one.sip = myip.inet_ntoa(one.sip)
        one.dip = myip.inet_ntoa(one.dip)
        offset = offset + one.ip_header_length
    -- ipv6
    elseif h_proto == 0x86dd then      -- ETH_P_IPV6
        one.l3_proto = "IPV6"
        one.ip_header_length = 40
        payload_len = string.unpack(">H", data, offset + 4)
        one.ip_total_length  = one.ip_header_length +  payload_len
        one.proto = string.unpack("B", data, offset + 6)
        local sip, dip = string.unpack("c16c16", data, offset + 8)
        one.sip = csys.hexaddr2str(mystring.data2hex(sip))
        one.dip = csys.hexaddr2str(mystring.data2hex(dip))
        offset = offset + one.ip_header_length
    end


    if one.proto == 1 and len >= offset + 8 then -- IPPROTO_ICMP
        one.offset = offset + 8
    elseif one.proto == 6 and len >= offset + 20 - 1 then -- IPPROTO_TCP  --the init value of offset is 1
        one.sport, one.dport, _, _, one.tcphdr_doff = string.unpack(">HHc4c4H", data, offset)
        one.l4_len = (one.tcphdr_doff >> 12) * 4
        one.offset = offset + one.l4_len
    elseif one.proto == 17 and len >= offset + 8 then -- IPPROTO_UDP
        one.sport, one.dport, one.len = string.unpack(">HHH", data, offset)
        one.l4_len = 8
        one.offset = offset + one.l4_len
    else
        return nil, "unknow proto "..one.proto
    end

    if dmac == kengine.iface_mac then
        one.out = true
    elseif smac == kengine.iface_mac then
        one.out = false
    elseif dmac == "\xff\xff\xff\xff\xff\xff" then
        one.out = true
    else
        --return nil, "unknown smac, dmac"
        one.out = true
    end
    if type(one.l4_len) == "number" then
        -- ethernet packet may have padding when packet length is small ( < 60 bytes), such as TCP ACK packet.
        one.l7_len = one.ip_total_length - one.ip_header_length - one.l4_len
    else
        one.l7_len = -1
    end
    one.timestamp = timestamp
    return one, nil
end

------------------------------------------------------------------
-- main part
------------------------------------------------------------------
local function run_pcap(iface, filter, timeout_ms)
    -- local ok, cap, open_err = pcall(pcap.open_live_immediate, iface, 0, true, timeout_ms)
    local ok, cap, open_err = pcall(pcap.open_live_immediate, iface, 0, true, timeout_ms)
    if not ok then
        return nil, "[ERROR] pcall open_live, ".. cap
    end
    if type(open_err) == "string" then
        return nil, "[ERROR] open_live:" .. open_err
    end

    local ok, ret, set_err = pcall(cap.set_filter, cap, filter)
    if not ok then
        pcall(cap.close, cap)
        return nil, "[ERROR] pcall set_filter, ".. (ret or "")
    end
    if type(set_err) == "string" then
        pcall(cap.close, cap)
        return nil, "[ERROR] set_filter, ".. set_err
    end
    return cap, nil
end

local function pcap_init()
    -- delete old pp
    if kengine.pp then
        msocket.del(kengine.pp)
        pcall(kengine.pp.close, kengine.pp)
        kengine.pp = nil
    end

    kengine.status = "initial"
    if kengine.enable and kengine.iface:len() > 0 then
        local base_f = kengine.filter
        for _, v in pairs(kengine.dynfilter) do
            base_f = base_f .. " or (" .. v .. ")"
        end
        kengine.real_filter = "(pppoes and (" .. base_f .. ")) or (" .. base_f .. ")"
        kengine.pp, err = run_pcap(kengine.iface, kengine.real_filter, 100)
        if err then
            kengine.real_filter = base_f
            kengine.pp, err = run_pcap(kengine.iface, kengine.real_filter, 100)
        end
        if err then
            kengine.status = "failed"
            kengine.failed_cnt = kengine.failed_cnt + 1
            kengine.msg = err
            return
        else
            kengine.status = "ok"
            kengine.msg = ""
            msocket.add(kengine.co, kengine.pp)
        end
    else
        kengine.status = "disable"
        kengine.msg = ""
    end
end

local function guess_iface()
    return "eth0"               -- TODO, guess lan iface
end

function kengine.write(t)
    local reload = false

    if type(t.iface) == "string" and t.iface ~= kengine.iface then
        if t.iface == "*" then
            kengine.iface = guess_iface()
        else
            kengine.iface = t.iface
        end
        local mac = csys.get_mac(kengine.iface)
        if mac then
            kengine.iface_mac = mac
        end
        reload = true
    end

    if type(t.enable) == "boolean" and t.enable ~= kengine.enable then
        reload = true
        kengine.enable = t.enable
    end

    if type(t.filter) == "string" and t.filter ~= kengine.filter then
        reload = true
        kengine.filter = t.filter
    end

    if reload then
        pcap_init()
    end
end

function kengine.kengine_onepcap(capdata, time, wirelen)
    kengine.pkts = kengine.pkts + 1
    local one, err = parse_pcap(capdata, time)
    if one then
        -- local sess, cnt = parse_session(one, kengine.sess, time)
        -- sess_cnt = sess_cnt + cnt
        -- sess_all = sess_all + cnt
        --actor.publish({msgtype = "PCAP", pcap_tables = {tuple = sess.tuple, out = one.out, pkt = one.data, offset = one.offset}})
        actor.publish({msgtype = "PCAP",
                       pcap_tables = {
                           mac = one.out and one.smac or one.dmac,
                           sip = one.sip,
                           dip = one.dip, 
                           sport = one.sport or 0, 
                           dport = one.dport or 0, 
                           proto = one.proto, 
                           out = one.out,
                           l7_len = one.l7_len,
                           offset = one.offset, 
                           data = capdata, 
                           timestamp = one.timestamp, 
                       }
        })
        kengine.pub_cnt = kengine.pub_cnt + 1
    else
        --log.error("failed, ", err)
    end
end

function kengine.stat()
    return {enable = kengine.enable, iface = kengine.iface, filter = kengine.filter,
            real_filter = kengine.real_filter, dynfilter = kengine.dynfilter,
            status = kengine.status, pkts = kengine.pkts, sess_all = kengine.sess_all, sess_cnt = kengine.sess_cnt, 
            iface_mac = mystring.data2hex(kengine.iface_mac), msg = kengine.msg,
            failed_cnt = kengine.failed_cnt, pub_cnt = kengine.pub_cnt, pp = (kengine.pp and "ud") or "nil", 
    }
end

function kengine.read()
    return {enable = kengine.enable, iface = kengine.iface, filter = kengine.filter}
end

local function pcap_coroutine()
    while true do
        if kengine.status == "ok" and kengine.pp ~= nil then
            while true do
                local ok, capdata, timestamp, wirelen = pcall(kengine.pp.next, kengine.pp)
                if ok and capdata then
                    pcall(kengine.kengine_onepcap, capdata, timestamp, wirelen)
                    break
                elseif timestamp == "timeout" then
                    break
                else
                    log.warn("failed to read pcap, ", ok, capdata, timestamp)
                    kengine.status = "failed"
                    kengine.failed_cnt = kengine.failed_cnt + 1
                    kengine.msg = timestamp  -- timestamp is errmsg
                    pcap_init()
                    break
                end
            end
        end
        coroutine.yield()
    end
end

function kengine.setdefault_ifneeded(t)
    if not kengine.enable or kengine.iface == "" then
        -- means no config
        kengine.write(t)
    end
end

function kengine.dynfilter_set(t)
    -- return boolean has two reasons:
    --    1. check whether it is the old version and do not support this action.
    --    2. check whether set ok

    if type(t.keyname) ~= "string" or type(t.filter) ~= "string" then
        return false
    end

    kengine.dynfilter[t.keyname] = t.filter
    pcap_init()
    return true
end

function kengine.dynfilter_unset(t)
    if type(t.keyname) ~= "string" or not kengine.dynfilter[t.keyname] then
        return false
    end

    kengine.dynfilter[t.keyname] = nil
    pcap_init()
    return true
end

function kengine.kengine_init()
    -- 2 minutes for clean timeout session
    timer.mod("kengine_clean", 120, 0, function () timeout_session(kengine.sess, ctime.get_uptime()) end)
    timer.mod("kengine_restart", 120, 0,
              function () 
                  if kengine.status == "failed" then
                      pcap_init()
                  end
              end
    )
    kengine.co = msocket.coroutine_create("kengine_co", 0, pcap_coroutine)
    msocket.coroutine_resume(kengine.co)
end

return kengine
]=], "@kengine.lua"))

package.preload["pcap_dump"] = assert((loadstring or load)([=[
local actor = require"luactor"
local kengine = require"kengine"
local log = require"log"
local lfs = require("lfs")

local pcap_dump = {
    type = "pcap_dump",
    subtype = "pcap_dump",
    help = "read/write/stat/replay pcap",
}

local function pcap_replay_file(file)
    local f = file
    local big_endian = false
    local magicstr = string.char(0xa1, 0xb2, 0xc3, 0xd4)
    local pcap_hdr = f:read(24)
    local magic, _ = string.unpack("c4c20", pcap_hdr)
    if magic == magicstr then
        big_endian = true
    end
    local ts_sec, ts_usec, caplen, rlen = nil, nil, nil, nil
    local pkt_hdr = f:read(16)
    while pkt_hdr do
        if big_endian then
            ts_sec, ts_usec, caplen, rlen = string.unpack(">IIII",pkt_hdr)
        else
            ts_sec, ts_usec, caplen, rlen = string.unpack("<IIII",pkt_hdr)
        end
        ts_sec = ts_sec + ts_usec/1000000
        local pkt_data = f:read(caplen)
        kengine.kengine_onepcap(pkt_data, ts_sec, caplen)
        pkt_hdr = f:read(16)
    end
end

local function pcap_run_file(path)
    if path:match(".+%.(%w+)$") ~= "pcap" then
        return
    end
    local f = io.open(path, "r")
    if not f then
        return {err = "Failed to read pcap file"..path}
    end
    log.info("start to replay pcap file"..path)
    pcap_replay_file(f)
    f:close()
end

local function pcap_run_dir(rootpath)
    for file in lfs.dir(rootpath) do
        if file ~= "." and file ~= ".." then
            local path = rootpath .. "/" .. file
            local attr = lfs.attributes(path)
            if attr.mode == "directory" then
                pcap_run_dir(path)
            elseif attr.mode == "file" then
                pcap_run_file(path)
            end
        end
    end
end

local function replay(t)
    if type(t) ~= "table" then
        return
    end
    local path = t.file
    local attr = lfs.attributes(path)
    if type(attr) ~= "table" then
        return
    end
    if attr.mode == "file" then
        pcall(pcap_run_file, path)
    elseif attr.mode == "directory" then
        pcall(pcap_run_dir, path)
    end
end

function pcap_dump.postinit()
    kengine.setdefault_ifneeded({filter = "udp port 53", iface = "eth0", enable = true})
end

actor.action_set(pcap_dump.subtype, "stat", kengine.stat, "read pcap stat")
actor.action_set(pcap_dump.subtype, "read", kengine.read, "read pcap parameter")
actor.action_set(pcap_dump.subtype, "write", function(t) kengine.write(t) end, "{filter=string, iface=string, enable=bool}, write pcap")
actor.action_set(pcap_dump.subtype, "dynfilter_set", kengine.dynfilter_set, " { keyname = STRING, filter = STRING } ")
actor.action_set(pcap_dump.subtype, "dynfilter_unset", kengine.dynfilter_unset, " { keyname = STRING } ")
actor.action_set(pcap_dump.subtype, "replay", replay, " { file = STRING } ")

return pcap_dump
]=], "@pcap_dump.lua"))

package.preload["sys"] = assert((loadstring or load)([=[
local timer = require"timer"
local actor = require"luactor"
local log = require"log"
local msocket = require"msocket"
local myfile = require"myfile"
local mystring = require"mystring"
local ctime = require"c.time"
local csys = require"c.sys"
local pth = require"svrcomm.pth"

local sys = {
    type = "sys", 
    subtype = "sys", 
    help = "sys module, configure/save, also including bypass/engine/timer etc.", 

    -- local save conf file
    now_seed = 0, 
    save_seed = 0, 

    -- sw_def_enabled
    --   false: means default "bypass", and "unbypass" will be triggered when svroper init is ok.
    sw_def_enabled = true,

    -- sys
    boottime = os.time(), 
    init_uptime = 0,
}

local function get_uptime()
    local uptime = ctime.get_uptime()
    return uptime
end

local function uptime_to_date(uptime)
    local now_uptime = get_uptime()
    local difftime = math.modf(now_uptime) - math.modf(uptime)
    local ttime = os.time() - difftime
    if ttime <= 0 then
        return nil
    end
    return os.date("%Y/%m/%d %H:%M:%S", ttime)
end

local function sysswitch(enable)
    local ok, kernel = pcall(require, "c.kernel")
    if ok then
        if enable then
            log.info("will enable timer/kernel")
            timer.timer_enable(true)
            kernel.set_engine(CENUM.ENGINE_TYPE_ALL, 1)
        else
            log.info("will disable timer/kernel")
            timer.timer_enable(false)        
            kernel.set_engine(CENUM.ENGINE_TYPE_ALL, 0)
        end
    end
end

local function read(t)
    local resp = {}
    local ok, kernel = pcall(require, "c.kernel")
    if ok then
        resp.kernel = kernel.get_engine()
    end
    resp.timer = timer.read()
    resp.msocket = msocket.read()
    resp.log = {file = log.outfile or "", level = log.level}
    resp.conf = {now_seed = sys.now_seed, save_seed = sys.save_seed, sw_def_enabled = sys.sw_def_enabled}
    resp.stat = {uptime = sys.init_uptime}
    if not t or not t.module or not resp[t.module] then
        return resp
    else
        return resp[t.module]
    end
end

local function show(funcname)
    return actor.deal_reply({action = funcname})
end

local function save()
    local save_file = lcmd_conf_save_filename()
    local ok, t = lcmd_run({action = "show_conf_save"})
    if not ok then
        log.error("failed to show conf save, ", t)
    else
        err = myfile.store_json(t, save_file)
        if err then
            log.error(err)
        else
            log.warn("save conf to local file "..save_file)
        end
    end
end

local function set_log(t)
    if type(t.level) == "string" then
        local lev = {
            trace = true, 
            debug = true, 
            info = true, 
            warn = true, 
            error = true, 
            fatal = true, 
        }
        if lev[t.level] then
            log.level = t.level
        end
    end

    if type(t.file) == "string" or not t.file then
        log.outfile = t.file
    end

    if t.lineinfo and t.lineinfo == true then
        log.lineinfo = true
    end

    if type(t.tag) == "string" then
        log.tag = t.tag
    end

    if not t.isthread then
        csys.set_log(log.level, log.outfile)
    end
end

local function save_conf_change()
    sys.save_seed = sys.save_seed + 1
end

local function show_memory()
    return { used = collectgarbage("count").." K" }
end

local function collect_memory()
    collectgarbage("collect")
    return { used = collectgarbage("count").." K" }
end

local function leak_memory(t)
    local leak_enable, cleak = pcall(require, "c.memleak")
    if not leak_enable then 
        return
    end

    cleak.dump(t.file)
end

-- local function dump_memory(t)
--     local mri = require"MemoryReferenceInfo"
--     collectgarbage("collect")
--     collectgarbage("collect")
--     mri.m_cMethods.DumpMemorySnapshot("./", "All", -1)
-- end

local function load_string_file(t)
    if type(t.string) == "string" then
        local value = load(t.string)()
        if not value then
            return
        end
        return {value = value}
    elseif type(t.file) == "string" then
        local value = loadfile(t.file)()
        if not value then
            return
        end
        return {value = value}
    end
end

function sys.show_module(modname)
    if type(modname) == "string" then
        local t = {}
        if package.loaded[modname] then
            if type(package.loaded[modname]) == "table" then
                for k, v in pairs(package.loaded[modname]) do
                    if type(v) == "boolean" or (type(v) == "number" and v ~= math.huge) then
                        -- math.huge will cause cjson.encode failed
                        t[k] = v
                    else
                        t[k] = tostring(v)
                    end
                end
            else
                table.insert(t, tostring(package.loaded[modname]))
            end
        else
            if package.preload[modname] then
                t["error"] = "in preload, but not in loaded"
            else
                t["error"] = "N/A"
            end
        end
        return t
    end

    -- show all
    local all = {}
    all["package.loaded"] = {}
    for name, mod in pairs(package.loaded) do
        if type(mod) == "table" then
            all["package.loaded"][name] = {}
            for k, v in pairs(mod) do
                if type(v) == "boolean" or (type(v) == "number" and v ~= math.huge) then
                    -- math.huge will cause cjson.encode failed
                    all["package.loaded"][name][k] = v
                else
                    all["package.loaded"][name][k] = tostring(v)
                end
            end
        else
            all["package.loaded"][name] = tostring(mod)
        end
    end
    all["package.preload"] = {}
    all["package.preload_not_used"] = {}
    for k, v in pairs(package.preload) do
        all["package.preload"][k] = tostring(v)
        if not package.loaded[k] then
            table.insert(all["package.preload_not_used"], k)
        end
    end
    return all
end

local function write(t)
    local need_save = false

    if type(t.sw_def_enabled) == "boolean" and t.sw_def_enabled ~= sys.sw_def_enabled then
        sys.sw_def_enabled = t.sw_def_enabled
        need_save = true
    end

    if need_save then
        lcmd_run{type = "sys", action = "save_conf_change"}
    end
end

local function sys_conf_save()
    return { type = sys.subtype, action = "write", sw_def_enabled = sys.sw_def_enabled}
end

function sys.postinit()
    sys.now_seed = sys.save_seed -- MUST NOT trigger save conf when init

    sys.init_uptime = get_uptime()

    if sys.sw_def_enabled then
        sysswitch(sys.sw_def_enabled)
    end
end

actor.action_set(sys.subtype, "boottime", function() return sys.boottime end, "return boottime of process")

actor.action_set(sys.subtype, "dpi_uptime", function() return get_uptime() - sys.init_uptime end, "get dpi uptime")
actor.action_set(sys.subtype, "sys_uptime", function() return get_uptime() end, "get sys uptime")
actor.action_set(sys.subtype, "dpi_stime", function() return os.date("%F %T", os.time() - get_uptime() + sys.init_uptime) end, "get dpi start time")
actor.action_set(sys.subtype, "sys_stime", function() return os.date("%F %T", os.time() - get_uptime()) end, "get sys start time")
actor.action_set(sys.subtype, "uptime_to_date", 
        function(msg)
            if type(msg.uptime) ~= "number" then
                return { err = "uptime missed" }
            end
            local date = uptime_to_date(msg.uptime)
            if not date then
                return { err = "invalid uptime" }
            end
            return { date = date }
        end,
        "convert uptime to date, { uptime = number }")
actor.action_set(sys.subtype, "show_endian", function() return { endian = csys.show_endian() } end, "show endian")
actor.action_set(sys.subtype, "unbypass", function () sysswitch(true) end, "close bypass stat, enable engine")
actor.action_set(sys.subtype, "bypass", function () sysswitch(false) end, "bypass engine")
actor.action_set(sys.subtype, "set_log", set_log,
                 "set log parameters, {level = [fatal | error | warn | info | debug | trace], file = filename}")
actor.action_set(sys.subtype, "set_msocket", msocket.write, "{maxcount = number}, limit the number of identical name, default 3")
actor.action_set(sys.subtype, "read", read, "read all var")
actor.action_set(sys.subtype, "write", write, "write conf")
actor.action_set(sys.subtype, "show_conf_save", sys_conf_save, "save sys conf to local file")

actor.action_set(sys.subtype, "save", save, "save msg to local file")
actor.action_set(sys.subtype, "save_conf_change", save_conf_change, "trigger conf save to local file, no args")

actor.action_set(sys.subtype, "show_memory", show_memory, "show memory usage")
actor.action_set(sys.subtype, "collect_memory", collect_memory, "collect garbage")
actor.action_set(sys.subtype, "malloc_trim", function () csys.malloc_trim() end, "malloc_trim")
actor.action_set(sys.subtype, "exit", lcmd_loop_exit, "exit lua engine, only for memory test")
actor.action_set(sys.subtype, "leak", leak_memory, "{file = xxx}, show mem leak info into file")
actor.action_set(sys.subtype, "load", load_string_file, "{string = xxx, file = xxx}, load string or file")
actor.action_set(sys.subtype, "show_pbcnt", function () return actor.pbcnt end, "show all actor publish count")
actor.action_set(sys.subtype, "extperm_set", actor.extperm_set, "perm conf set")
actor.action_set(sys.subtype, "extperm_get", actor.extperm_get, "perm conf get")

timer.mod("sys_save_conf", 60, 0, 
          function() 
              if sys.now_seed ~= sys.save_seed then
                  save()
                  sys.now_seed = sys.save_seed
              end
          end
)

local dpi = require"svrcomm.dpi"
actor.action_set(sys.subtype, "dcache_stat", dpi.dcache_stat, "show dcache stat")
actor.action_set(sys.subtype, "dcache_restart", dpi.dcache_restart, "restart dcache, {max = maxdns, cycle = secs}")
actor.action_set(sys.subtype, "dpiwrite", dpi.write, "dpi write, { use_seconn = boolean, pthlimit = number }")
actor.action_set(sys.subtype, "dpiread", dpi.read, "dpi read")
actor.action_set(sys.subtype, "pthcall", pth.call, "pthcall")
actor.action_set(sys.subtype, "pth_recvcall", pth.recvcall, "pth_recvcall")
actor.action_set(sys.subtype, "pth_finicall", pth.finicall, "pth_finicall")
actor.action_set(sys.subtype, "pthcallcache_stat", pth.cache_stat, "pthcallcache_stat")

local ckey = require"svrcomm.ckey"
actor.action_set("ckey", "write", ckey.write, "ckey write, { addr = string, key = string, lease = number}, { max = number }")
actor.action_set("ckey", "read", ckey.read, "ckey read")
actor.action_set("ckey", "del", ckey.del, "ckey del, { addr = string }")
actor.action_set("ckey", "flush", ckey.flush, "ckey flush")
actor.action_set("ckey", "request", ckey.request, "ckey request, { addr = string }")

return sys
]=], "@sys.lua"))

package.preload["arch"] = assert((loadstring or load)([=[
local carch = require"c.arch"
local actor = require"luactor"
local timer = require"timer"
local dpi = require"svrcomm.dpi"

local arch = {
    type = "arch", 
    subtype = "arch", 

    timer_name = "arch_timer", 
    help = "arch var, SN, mac, oui, version, sigversion, etc...", 

    iface = "", 
}

local function pppoe_timer(funcall)
    local pppoe = funcall()
    if pppoe and pppoe ~= "" then
        arch.pppoe = pppoe
        dpi.set_pppoe(pppoe)
        timer.del("arch_pppoe")
    end
end

local function get_loid()
    local loid
    local ok, poninfo = lcmd_run({subtype = "capi", action = "get_poninfo"})
    if ok and type(poninfo) == "table" then
        loid = poninfo.loid
    end
    return loid
end

local function loid_timer()
    local loid = get_loid()
    if loid and loid ~= "" then
        arch.loid = loid
        dpi.set_loid(loid)
        timer.del("arch_loid")
    end
end

local function read()
    local log = require"log"
    local csys = require"c.sys"
    local myip = require"myip"
    local luav = myip.inet_ntoa(csys.show_luav())
    local _,sys_stime = lcmd_run{type = "sys", action = "sys_stime"}
    local _,dpi_stime = lcmd_run{type = "sys", action = "dpi_stime"}
    local ok, tt = lcmd_run{type = "sig", action = "show"}
    local sigv

    if ok and type(tt) == "table" then
        sigv = tt.version 
    end

    local ok, ttt = lcmd_run{type = "capi", action = "get_devinfo"}
    local devinfo

    if ok and type(ttt) == "table" then
        devinfo = ttt
    end

    --[[ There is no hardware version, software version, model, manufacturer, device identification and 
         other information in the capi interface of Telecom 1.0 gateway. Set the return value to "". --]]
    return {sn = arch.sn, oui = arch.oui, int_ver = arch.int_ver, pppoe = arch.pppoe, dev_type = arch.dev_type, loid = arch.loid or "", lua_ver = luav, sig_ver = sigv, 
            src_ver = arch.src_ver, datadir = lcmd_data_path(""), tmpdir = lcmd_tmp_path(""),dhwver = devinfo.HDVersion or "",
            dswver = devinfo.SWVersion or "", dmod = devinfo.ProductClass or "", dmfr = devinfo.Manufacturer or "",
            gw_sn = devinfo.DevType or "", sys_stime = sys_stime or "", dpi_stime = dpi_stime or ""
    }
end

local function set_iface(t)
    if type(t.iface) == "string" then
        arch.iface = t.iface
    end
end

function arch.postinit()
    local get_pppoe
    -- init arch such as sn/pppoe..., must be OK, or will wait forever
    for _ = 1, 1 do
        local ok_a, v = pcall(carch.init, arch.iface)
        if not ok_a or not v then
            arch.sn, arch.oui, arch.int_ver, arch.src_ver, arch.dev_type, arch.mac = "LOCAL", "000000", "4.9.45-local", "local", "F7005TV3", "00:00:00:00:00:00"
            break
        else
            arch.sn = v.sn
            arch.oui = v.oui
            arch.int_ver = v.int_ver
            arch.src_ver = v.src_ver
            arch.dev_type = v.dev_type

            arch.mac = v.mac
            get_pppoe = v.get_pppoe
            break
        end
    end

    dpi.init(arch.sn, arch.oui, arch.int_ver, arch.mac)

    -- init OK, 
    if type(get_pppoe) == "function" then
        arch.pppoe = get_pppoe()
        if not arch.pppoe or arch.pppoe == "" then
            log.warn("failed to get pppoe, will retry every 60s")
            timer.mod("arch_pppoe", 60, 0, pppoe_timer, get_pppoe)
        else
            dpi.set_pppoe(arch.pppoe)
        end
    end

    local ct_enable, ct = pcall(require, "ct")
    if ct_enable then
        arch.loid = get_loid()
        if not arch.loid or arch.loid == "" then
            log.warn("failed to get loid, will retry every 60s")
            timer.mod("arch_loid", 60, 0, loid_timer)
        else
            dpi.set_loid(arch.loid)
        end
    end
end


actor.action_set(arch.subtype, "set_iface", set_iface, "set sn interface name, default is eth0")
actor.action_set(arch.subtype, "set_sigver", set_sigver, "set sig version, {version = xxxx}")
actor.action_set(arch.subtype, "read", read, "read arch var")
actor.action_set(arch.subtype, "auth", function () lcmd_run({subtype = "__svr_oper", action = "oper_heart"}) end, "send heartbeat to svroper platform for authentication")
actor.action_set(arch.subtype, "stat", function () local _, t = lcmd_run({subtype = "sys", action = "extperm_get"}) return {cli_limit = t.enable} end, "read CLI permission status")

return arch
]=], "@arch.lua"))

package.preload["sig"] = assert((loadstring or load)([=[
local actor = require"luactor"
local csig = require"c.sig"
local log = require"log"

local sig = {
	type = "sig",
	subtype = "sig",
    ud = nil,                   -- userdata for sig
	help = "sigature operations"
}

local function sig_load(t)
	local x = csig.load()
    if not x then
        log.error("failed to load sig, will exit after 10 secs")
        local socket = require"socket"
        -- skip wait
        log.warn('sig file optional, continuing without exit')
    else
        log.info("OK load sig")
        sig.ud = x
    end
end

local os_string = {
    [0] = "other", 
    [1] = "android", 
    [2] = "ios", 
    [3] = "windows", 
    [4] = "linux", 
}

local dev_type_string = {
    [0] = "OTHER", 
    [1] = "phone", 
    [2] = "Pad", 
    [4] = "STB", 
    [5] = "ROUTER", 
    [7] = "PC", 
    [8] = "SMTDEV", 
}

-- /* LAN device type */
-- typedef enum {
--     CT_LAN_DEV_UNKNOWN,
--     CT_LAN_DEV_PHONE,
--     CT_LAN_DEV_PAD,
--     CT_LAN_DEV_PC,
--     CT_LAN_DEV_STB,
--     CT_LAN_DEV_ROUTER,
--     CT_LAN_DEV_SMTDEV,
--     CT_LAN_DEV_AP,
--     CT_LAN_DEV_PLC,
--     CT_LAN_DEV_OTHER
-- } CtLanDevType;
local dev_type_osgi = {
    [0] = 0, 
    [1] = 1, 
    [2] = 2, 
    [4] = 4, 
    [5] = 5, 
    [7] = 3, 
    [8] = 6, 
}

local function read(t)
    if not t.osid then
        return nil
    end
	local x = csig.dump_dev(sig.ud, t.osid)
    if not x then
        return nil
    end

	local y = csig.dump_devgrp(sig.ud, x.group_id)
    if not y then
        return nil
    end

    local dtype_osgi = dev_type_osgi[x.dev_type] or dev_type_osgi[0]
    local dtype_string = dev_type_string[x.dev_type] or dev_type_string[0]
    local osname_string = os_string[x.os_type] or os_string[0]
    return {id = t.osid, os_type = x.os_type, dev_type = x.dev_type, brand_name = y.name_cn, model_name = x.name_cn, 
            dev_type_string = dtype_string, os_string = osname_string, dev_type_osgi = dtype_osgi}
end

local function write(t)
    csig.write_devgrp(sig.ud, t.groupid, t.brand)
    csig.write_dev(sig.ud, t.osid, t.model, t.ostype, t.devtype, t.groupid)
end

local function sig_show()
    return csig.dump(sig.ud)
end

actor.action_set(sig.subtype, "load",sig_load,"sig init")
actor.action_set(sig.subtype, "show",sig_show,"show version and count")
actor.action_set(sig.subtype, "show_dev",
                 function(t) 
                     return csig.dump_dev(sig.ud, t.id, t.name, t.exact) 
                 end,
                 "{id = xx, name = xx, exact = true/false}, id first then name, exact only for name")
actor.action_set(sig.subtype, "show_devgrp",
                 function(t) 
                     return csig.dump_devgrp(sig.ud, t.id, t.name, t.exact) 
                 end,
                 "{id = xx, name = xx, exact = true/false}, id first then name, exact only for name")
actor.action_set(sig.subtype, "read",read,"input osid as int")
actor.action_set(sig.subtype, "write",write,"input osid,ostype,devtype,groupid as int and model,brand as string")
actor.action_set(sig.subtype, "read_string", function(t) if t.ostype and t.devtype  then return {dev_type=dev_type_string[t.devtype] or dev_type_string[0], os = os_string[t.ostype] or os_string[0], devtypeint = dev_type_osgi[t.devtype] or dev_type_osgi[0]} end end,"{ostype=number,devtype=number},type number to string")

return sig
]=], "@sig.lua"))

package.preload["appsig_bin"] = assert((loadstring or load)([=[
local actor = require("luactor")
local myip = require("myip")
local cjson = require("cjson")
local timer = require("timer")
local log = require("log")
local ccrypto = require("c.crypto")
local kernel = require("c.kernel")
local mystring = require("mystring")

local appsig_bin = {
    type = "appsig_bin",
    subtype = "appsig_bin",
    help = "load appsig",
    period = 86400,
    valid_period = 31557600,  -- one year
    timer_name = "appsig_bin_save",
    filename = "m01_sig.bin",
    sig_file = nil,
    key = '\x02\x00\x02\x01\x00\x06\x00\x06\x00\x00\x00\x00',
    magic = 0x20221220,
    max_sig_cnt = 10000,
    ver = "",
    src_ver = "",
    coresig_ver = "",

    -- stat
    sigs = {
        domain = {
            simple = {
              -- value
                -- ruleid
                -- hitcnt
            }
        },
        diport = {
            simple = {
              -- value
                -- ruleid
                -- hitcnt
            }
        },
        ua = {
            simple = {
              vlen = {
                -- ["#value"] = number
              }
              -- value      -- 仅支持 "^weixin" 格式
                -- ruleid
                -- hitcnt
            }
        },
        fuzzy_domain = {
            simple = {
              -- suffix     -- "quark.cn"
                -- value    -- "ab & dl & pds:quark.cn"
                  -- ruleid
                  -- hitcnt
                  -- parsed -- {"ab", "dl", "pds"}
            }
        },
        port = {
            base = {
              -- value
                -- ruleid
                -- appid
                -- name
            }
        },
        payload = {
            base = {
              -- value
                -- ruleid
                -- appid
                -- name
            }
        }
    },
    appdesc = {
        -- ruleid
            -- appid
            -- prio
            -- stype
            -- name
            -- value
    },
    ruleids = {
        -- id
        -- ts
    },
    tag = nil,
    max_tag_sigcnt = 1000,
    update_sig_cnt = 0,
    add_cnt = 0,
    del_cnt = 0,
}

appsig_bin.tag = {
    sigs = {
        domain = {
            simple = {
                -- value
                    -- ruleid
                    -- hitcnt
            }
        }
    },
    appdesc = {
        -- ruleid
            -- appid
            -- prio
            -- stype
            -- name
            -- value
    },
    ruleids = {
        -- id
        -- ts
    },
}

local function appsig_upstat(action, stype)
    local key, sigtype = nil, stype or ""
    if action == "add" then
        appsig_bin.add_cnt = appsig_bin.add_cnt + 1
        key = stype.."_addcnt"
    elseif action == "del" then
        appsig_bin.del_cnt = appsig_bin.del_cnt + 1
        key = stype.."_delcnt"
    end

    if key then
        appsig_bin[key] = (appsig_bin[key] or 0) + 1
    end
end

local function kernel_send_port(ktype, table)
    for port,t in pairs(table) do
        local buf = string.pack("=IIIHH", 16, t.ruleid or 0, t.appid or 0, tonumber(port) or 0, 0)
        -- log.error("port add", tonumber(port), port, mystring.data2hex(buf,":"))
        kernel.send(ktype, buf)
    end
end

local function kernel_send_payload(ktype, table)
    for value,t in pairs(table) do
        local len, offset, payload, nexpost = 0, 0, "", 0
        if value and #value > 5 then
            local hexstr,_ = string.gsub(value, "_", "")
            local data = mystring.hex2data(hexstr)
            offset, nexpost = string.unpack(">H", data)
            payload = string.sub(data, nexpost)
            len = #payload
        end
        local buf = string.pack("=IIIHHc"..len, 16 + len, t.ruleid or 0, t.appid or 0, offset, len, payload)
        kernel.send(ktype, buf)
    end
end

local function deal_file(filename, byte)
    local f = io.open(filename, "w")
    if f then
        f:write(byte)
        f:close()
    end
end

local function load_sigfile(filename, show_ver)
    local f = io.open(filename, "r")
    if not f then
        return "failed to read "..filename
    end
    local byte = f:read("a")
    f:close()
    local magic, alllen, zlen, len, nextpos = string.unpack(">IIII", byte)
    if not magic or not alllen or not zlen or not len or not nextpos then
        return "failed to load "..filename
    end
    if #byte ~= alllen or magic ~= appsig_bin.magic then
        return "wrong sigfile "..filename..": magic "..string.format("%X", magic)..", alllen "..tostring(alllen)..", ziplen "..tostring(zlen)
    end
    local ver = myip.inet_ntoa(string.sub(byte, nextpos, nextpos + 3))
    if show_ver then
        return ver
    end
    appsig_bin.ver = ver
    local key = string.pack(">I", len)
    local cipherdata = ccrypto.decrypt(string.sub(byte, nextpos + 4, -1), appsig_bin.key .. key, "ecb")
    cipherdata = string.sub(cipherdata, 1, zlen)
    local sigstr = ccrypto.unzip(cipherdata, len)
    if not sigstr or #sigstr ~= len then
        return "unzip fail, len "..tostring(len).. ", unziplen "..tostring(#(sigstr or ""))
    end

    local tbl = cjson.decode(sigstr)
    local now = os.time()
    if type(tbl) == "table" and type(tbl.sigs) == "table" and type(tbl.appdesc) == "table" then
        for k,v in pairs(tbl.sigs) do
            appsig_bin.sigs[k] = v
        end
        appsig_bin.ruleids, appsig_bin.appdesc = {}, {}
        for k,v in pairs(tbl.appdesc) do
            local id = tonumber(k) or 0
            appsig_bin.appdesc[id] = v
            table.insert(appsig_bin.ruleids, 1, {id = id, ts = now})
        end
        appsig_bin.coresig_ver = tbl.coresig_ver or ""
    end
    if appsig_bin.sigs and appsig_bin.sigs.diport and  appsig_bin.sigs.diport.simple then
        local simple = appsig_bin.sigs.diport.simple
        for k,v in pairs(simple) do
            local desc = appsig_bin.appdesc[v.ruleid] or {}
            local ip, port = mystring.split(k, ":")
            lcmd_run({subtype = "apprule", action = "add", ip = ip, port = port, ruleid = v.ruleid, appid = desc.appid or 0})
        end
    end

    for k,v in pairs(appsig_bin.sigs) do
        if k == "port" and v.base then
            -- log.error("port add", cjson.encode(v.base))
            kernel_send_port(CENUM.MEMSHR_APP_BASEPORT_ADD, v.base)
        elseif k == "payload" and v.base then
            kernel_send_payload(CENUM.MEMSHR_APP_BASEPAYLOAD_ADD, v.base)
        end
    end
end

local function appsig_load(t)
    local err = nil
    if t.file then
        if t.show_ver then
            return load_sigfile(t.file, t.show_ver)
        end
        err = load_sigfile(t.file)
    end
    if not t.file or err then
        err = load_sigfile(appsig_bin.sig_file)
    end
    if err then
        err = load_sigfile(appsig_bin.filename)
    end
    if err then
        log.error("read m01_sig.bin fail, err is "..err)
    end
end

local function appsig_save(t)
    if t.timer and appsig_bin.update_sig_cnt <= 0 then
        return
    end
    local sigs = {sigs = appsig_bin.sigs, appdesc = {}, coresig_ver = appsig_bin.coresig_ver}
    for k,v in pairs(appsig_bin.appdesc) do
        local ruleid = tostring(k) or ""
        sigs.appdesc[ruleid] = v
    end
    local str = cjson.encode(sigs)
    local len = #str

    local zstr = ccrypto.zip(str, len > 1024 and len or 1024)
    local key = string.pack(">I", len)
    local ver = os.date("%y.%m.%d.%H")

    local cipherdata = ccrypto.encrypt(zstr, appsig_bin.key .. key, "ecb")
    local byte = string.pack(">IIIIc4", appsig_bin.magic, #cipherdata + 5 * 4, #zstr, len, myip.inet_aton(ver))
    byte = byte .. cipherdata
    appsig_bin.update_sig_cnt = 0
    deal_file(t.file or appsig_bin.sig_file, byte)
end

local function match_ua(value)
    if not value then
        return
    end
    local simple = appsig_bin.sigs.ua.simple
    for len, _ in pairs(simple.vlen) do
        local kk = "^" .. value:sub(1, tonumber(len) - 1)
        if simple[kk] then
            simple[kk].hitcnt = simple[kk].hitcnt + 1
            return simple[kk].ruleid
        end
    end
end

local function match_fuzzy_domain(suffix, value)
    if not suffix or not value then
        return
    end
    local prefix = string.gsub(value, suffix.."$", "")
    local simple = appsig_bin.sigs.fuzzy_domain.simple or {}
    for _, tt in pairs(simple[suffix] or {}) do
        local get = true
        for _, ss in ipairs(tt.parsed) do
            if not string.find(prefix, ss, 1, true) then
                get = false
                break
            end
        end
        if get then
            tt.hitcnt = tt.hitcnt + 1
            return tt.ruleid
        end
    end
end

local function match_tagsig(value)
    if not value then
        return
    end
    local simple = appsig_bin.tag.sigs.domain.simple
    if simple[value] then
        simple[value].hitcnt = simple[value].hitcnt + 1
        return simple[value].ruleid
    end
end

local function simple_sig_match(t)
    local stype, value = t.stype, t.value
    if not stype or not value then
        return
    end
    value = string.lower(value)
    if not appsig_bin.sigs[stype] then
        return
    end
    local info = appsig_bin.sigs[stype]
    local simple = info.simple or {}
    if stype == "domain" then
        local val = {mystring.split(value, ".")}
        for i = 1, #val do
            local v = table.concat(val, ".", i, #val)
            if simple[v] then
                simple[v].hitcnt = simple[v].hitcnt + 1
                return simple[v].ruleid
            end
            local ruleid = match_fuzzy_domain(v, value)
            if ruleid then
                return ruleid
            end
            ruleid = match_tagsig(v)
            if ruleid then
                return ruleid
            end
        end
    elseif stype == "diport" then
        if simple[value] then
            simple[value].hitcnt = simple[value].hitcnt + 1
            return simple[value].ruleid
        end
    elseif stype == "ua" then
        return match_ua(t.value)
    end
end

local function simple_sig_del(t)
    local ruleid = t.ruleid or 0
    local stype, desc = nil, appsig_bin.appdesc[ruleid]
    if desc then
        stype = desc["stype"]
        if t.index and t.index > 0 then
            table.remove(appsig_bin.ruleids, t.index)
        else
            for index,rule in pairs(appsig_bin.ruleids) do
                if ruleid == rule.id then
                    table.remove(appsig_bin.ruleids, index)
                    break
                end
            end
        end

        appsig_bin.appdesc[ruleid] = nil
    else
        return
    end
    if stype and appsig_bin.sigs[stype] then
        local sigs = appsig_bin.sigs[stype]
        local val = sigs.simple or {}
        for k,v in pairs(val) do
            if stype == "fuzzy_domain" then
                for kk, tt in pairs(v) do
                    if tt.ruleid == ruleid then
                        v[kk] = nil
                    end
                end
                if not next(v) then
                    val[k] = nil
                end
            elseif v.ruleid == ruleid then
                val[k] = nil
                if stype == "ua" then
                    local len = tostring(#k)
                    val.vlen[len] = val.vlen[len] - 1
                    if val.vlen[len] == 0 then
                        val.vlen[len] = nil
                    end
                end
                break
            end
        end
    end
    if not t.all then
        appsig_bin.update_sig_cnt = appsig_bin.update_sig_cnt + 1
    end

    lcmd_run({subtype = "apprule", action = "del", ruleid = ruleid})
    appsig_upstat("del", stype)
end

local function simple_sig_flush(t)
    for k,v in pairs(appsig_bin.sigs) do
        for _,info in pairs(v.simple or {}) do
            simple_sig_del({all = true, ruleid = info.ruleid})
            for _, subinfo in pairs((k == "fuzzy_domain") and info or {}) do
                simple_sig_del({all = true, ruleid = subinfo.ruleid})
            end
        end
    end
    lcmd_run({subtype = "apprule", action = "flush"})
end


local function refresh_ruleids()
    local now = os.time()
    for i = #appsig_bin.ruleids, 1, -1 do
        -- print(appsig_bin.ruleids[i].ts, i, now - appsig_bin.ruleids[i].ts)
        if now - appsig_bin.ruleids[i].ts > appsig_bin.valid_period then
            simple_sig_del({ruleid = appsig_bin.ruleids[i].id, index = i})
        else
            break
        end
    end
    if #appsig_bin.ruleids == 0 then
        appsig_bin.coresig_ver = ""
    end
end

local function tag_sig_del(t)
    local ruleid = t.ruleid or 0
    local stype, desc = nil, appsig_bin.tag.appdesc[ruleid]
    if desc then
        stype = desc["stype"]
        if t.index and t.index > 0 then
            table.remove(appsig_bin.tag.ruleids, t.index)
        else
            for index,rule in pairs(appsig_bin.tag.ruleids) do
                if ruleid == rule.id then
                    table.remove(appsig_bin.tag.ruleids, index)
                    break
                end
            end
        end

        appsig_bin.tag.appdesc[ruleid] = nil
    else
        return
    end
    if stype and appsig_bin.tag.sigs[stype] then
        local sigs = appsig_bin.tag.sigs[stype]
        local val = sigs.simple or {}
        for k,v in pairs(val) do
            if v.ruleid == ruleid then
                val[k] = nil
                break
            end
        end
    end

    lcmd_run({subtype = "apprule", action = "del", ruleid = ruleid})
    appsig_upstat("del", "tagsig")
end

local function tag_sig_flush(t)
    for k,v in pairs(appsig_bin.tag.sigs) do
        for _,info in pairs(v.simple or {}) do
            tag_sig_del({ruleid = info.ruleid})
        end
    end
end

local function tag_sig_add(t)
    local ruleid, appid, name, stype, value, prio, all = t.ruleid, t.appid, t.name, t.stype, t.value, t.prio, t.all
    if not ruleid or not appid or not name or not stype or not value or not prio then
        return
    end

    if value == "" then
        tag_sig_del({ruleid = ruleid})
        return
    end

    if appsig_bin.tag.appdesc[ruleid] then
        tag_sig_del({ruleid = ruleid})
    elseif #appsig_bin.tag.ruleids >= appsig_bin.max_tag_sigcnt then
        local rule = appsig_bin.tag.ruleids[#appsig_bin.tag.ruleids]
        tag_sig_del({ruleid = rule.id, index = #appsig_bin.tag.ruleids})
    end

    local now = os.time()
    table.insert(appsig_bin.tag.ruleids, 1, {id = ruleid, ts = now})
    appsig_bin.tag.appdesc[ruleid] = {appid = appid, prio = prio, stype = stype, name = name, value = value}
    local allsigs = appsig_bin.tag.sigs
    if not allsigs[stype] then
        allsigs[stype] = {simple = {}}
    elseif not allsigs[stype].simple then
        allsigs[stype].simple = {}
    end
    local val = appsig_bin.tag.sigs[stype]
    val.simple[value] = { ruleid = ruleid, hitcnt = 0 }
    appsig_upstat("add", "tagsig")
end

local function simple_sig_add(t)
    local update = false
    local ruleid, appid, name, stype, value, prio, all = t.ruleid, t.appid, t.name, t.stype, t.value, t.prio, t.all
    if not ruleid or not appid or not name or not stype or not value or not prio then
        return
    end

    if value == "" then
        simple_sig_del({ruleid = ruleid})
        return
    end

    if appsig_bin.appdesc[ruleid] then
        update = true
        simple_sig_del({ruleid = ruleid})
    elseif #appsig_bin.ruleids >= appsig_bin.max_sig_cnt then
        update = true
        local rule = appsig_bin.ruleids[#appsig_bin.ruleids]
        simple_sig_del({ruleid = rule.id, index = #appsig_bin.ruleids})
    end

    local now = os.time()
    table.insert(appsig_bin.ruleids, 1, {id = ruleid, ts = now})
    appsig_bin.appdesc[ruleid] = {appid = appid, prio = prio, stype = stype, name = name, value = value}
    local allsigs = appsig_bin.sigs
    if not allsigs[stype] then
        allsigs[stype] = {simple = {}}
    elseif not allsigs[stype].simple then
        allsigs[stype].simple = {}
    end
    local val = appsig_bin.sigs[stype]
    if stype == "fuzzy_domain" then
        local pos = string.find(value, ":")
        if not pos then
            return
        end
        local suffix = string.sub(value, pos+1, -1)
        local tt = {mystring.split(value:sub(1, pos-1), "%s&")}
        val.simple[suffix] = val.simple[suffix] or {}
        val.simple[suffix][value] = {ruleid = ruleid, hitcnt = 0, parsed = tt}
    else
        val.simple[value] = { ruleid = ruleid, hitcnt = 0 }
    end
    if stype == "ua" then
        val.simple.vlen = val.simple.vlen or {}
        local len = tostring(#value)
        val.simple.vlen[len] = (val.simple.vlen[len] or 0) + 1
    end

    if not update then
        appsig_bin.update_sig_cnt = appsig_bin.update_sig_cnt + 1
    end
    if not all and appsig_bin.update_sig_cnt >= 100 then
        appsig_save({})        
    end
    if stype == "diport" then
        local ip, port = mystring.split(value, ":")
        lcmd_run({subtype = "apprule", action = "add", ip = ip, port = port, ruleid = ruleid, appid = appid}) 
    end
    appsig_upstat("add", stype)
end

local function base_sig_del(t)
    local ruleid, delid, sigtype = t.ruleid or 0, nil, nil
    for stype,info in pairs(appsig_bin.sigs) do
        local sig = appsig_bin.sigs[stype]
        for k,v in pairs(sig.base or {}) do
            if v.ruleid == ruleid and (t.value == nil or t.value == k) then
                sig.base[k], delid, sigtype = nil, ruleid, stype
                break
            end
        end
    end

    if delid then
        if sigtype == "port" then
            kernel_send_port(CENUM.MEMSHR_APP_BASEPORT_DEL, {del = {ruleid = delid}})
        elseif sigtype == "payload" then
            kernel_send_payload(CENUM.MEMSHR_APP_BASEPAYLOAD_DEL, {del = {ruleid = delid}})
        end
    end
end

local function base_sig_flush(t)
    for k,v in pairs(appsig_bin.sigs) do
        local bsig = appsig_bin.sigs[k]
        for val,info in pairs(v.base or {}) do
            bsig.base[val] = nil
        end
    end
    kernel.send(CENUM.MEMSHR_APP_BASE_FLUSH, "")
end

local function base_sig_add(t)
    local ruleid, appid, name, stype, value, offset, prio, all = t.ruleid, t.appid, t.name, t.stype, t.value, t.offset or 0, t.prio, t.all
    if not ruleid or not appid or not name or not stype or not value or not prio then
        return
    end

    if value == "" then
        base_sig_del({ruleid = ruleid})
        return
    end

    local allsigs = appsig_bin.sigs
    if not allsigs[stype] then
        allsigs[stype] = {base = {}}
    elseif not allsigs[stype].base then
        allsigs[stype].base = {}
    end

    local val = appsig_bin.sigs[stype]
    if stype == "port" then
        val.base[value] = {ruleid = ruleid, appid = appid, name = name}
        local psig = {}
        psig[value] = {ruleid = ruleid, appid = appid, name = name}
        kernel_send_port(CENUM.MEMSHR_APP_BASEPORT_ADD, psig)
    elseif stype == "payload" then
        local pkey = string.format("%04x", offset).."_"..value
        local psig = {}
        val.base[pkey] = {ruleid = ruleid, appid = appid, name = name}
        psig[pkey] = {ruleid = ruleid, appid = appid, name = name}
        kernel_send_payload(CENUM.MEMSHR_APP_BASEPAYLOAD_ADD, psig)
    end
end

local function get_desc(t)
    if t.ruleid then
        return appsig_bin.appdesc[t.ruleid] or appsig_bin.tag.appdesc[t.ruleid]
    end
    return {}
end

local function sig_stat(t)
    if not t.stype or not t.value then
        return
    end
    local sigs = appsig_bin.sigs[t.stype] or {}
    local simple = sigs.simple or {}
    return simple[t.value]
end

local function write(t)
    if type(t.period) == "number" and t.period ~= appsig_bin.period then
        appsig_bin.period = t.period
        timer.mod(appsig_bin.timer_name, appsig_bin.period, 0, appsig_save, {timer = true})
    end

    if type(t.valid_period) == "number" and t.valid_period ~= appsig_bin.valid_period then
        appsig_bin.valid_period = t.valid_period
    end

    if type(t.max_sig_cnt) == "number" and t.max_sig_cnt ~= appsig_bin.max_sig_cnt then
        appsig_bin.max_sig_cnt = t.max_sig_cnt
    end

    if type(t.max_tag_sigcnt) == "number" and t.max_tag_sigcnt ~= appsig_bin.max_tag_sigcnt then
        appsig_bin.max_tag_sigcnt = t.max_tag_sigcnt
    end
end

local function get_siginfo(t)
    if type(t.appid) ~= "number" then
        return "appid invalid."
    end
    local res = {
        appid = t.appid,
        appname = "",
        sig_ruleid = {domain = {}, diport = {}, port = {}, payload = {}},
        latest = "",
        all_count = 0,
    }
    local ruleids = {}
    for ruleid, info in pairs(appsig_bin.appdesc) do
        if info.appid == t.appid then
            res.sig_ruleid[info.stype] = res.sig_ruleid[info.stype] or {}
            table.insert(res.sig_ruleid[info.stype], ruleid)
            ruleids[ruleid] = true
        end
    end
    for stype, val in pairs(appsig_bin.sigs) do
        for _, info in pairs(val.base or {}) do
            if info.appid == t.appid then
                res.sig_ruleid[stype] = res.sig_ruleid[stype] or {}
                table.insert(res.sig_ruleid[stype], info.ruleid)
                res.appname = info.name
            end
        end
    end
    for ruleid, info in pairs(appsig_bin.tag.appdesc) do
        if info.appid == t.appid then
            res.sig_ruleid[info.stype] = res.sig_ruleid[info.stype] or {}
            table.insert(res.sig_ruleid[info.stype], ruleid)
            ruleids[ruleid] = true
        end
    end
    for _, arr in pairs(res.sig_ruleid) do
        res.all_count = res.all_count + #arr
    end

    local id, ts = 0, 0
    for _, info in ipairs(appsig_bin.ruleids) do
        if ruleids[info.id] and info.ts > ts then
            id = info.id
            ts = info.ts
        end
    end
    for _, info in ipairs(appsig_bin.tag.ruleids) do
        if ruleids[info.id] and info.ts > ts then
            id = info.id
            ts = info.ts
        end
    end
    local desc = get_desc({ruleid = id})
    if desc and desc.name then
        res.appname = desc.name
        res.latest = os.date("%F %T", ts)
    end

    return res
end

function appsig_bin.postinit()
    appsig_bin.sig_file = lcmd_data_path(appsig_bin.filename)
    appsig_load({})
    appsig_bin.src_ver = appsig_load({file = appsig_bin.filename, show_ver = true}) or ""
    timer.mod(appsig_bin.timer_name, appsig_bin.period, 0, appsig_save, {timer = true})
    timer.mod("appsig_refresh", 3600, 0, refresh_ruleids)
end

actor.action_set(appsig_bin.subtype, "read", function () return { valid_period = appsig_bin.valid_period, max_sig_cnt = appsig_bin.max_sig_cnt,  period = appsig_bin.period, src_ver = appsig_bin.src_ver, ver = appsig_bin.ver, coresig_ver = appsig_bin.coresig_ver, sigcnt = #appsig_bin.ruleids, max_tag_sigcnt = appsig_bin.max_tag_sigcnt, tag_sigcnt = #appsig_bin.tag.ruleids } end, "read appsig_bin conf")
-- actor.action_set(appsig_bin.subtype, "show", function () return {sigs = appsig_bin.sigs, ruleids = appsig_bin.ruleids} end, "show appsig_bin sigs")
-- actor.action_set(appsig_bin.subtype, "show_desc", function () return {desc = appsig_bin.appdesc} end, "show appsig_bin sigs")
actor.action_set(appsig_bin.subtype, "stat", function () return { add_cnt = appsig_bin.add_cnt, del_cnt = appsig_bin.del_cnt, domain_addcnt = appsig_bin.domain_addcnt or 0, domain_delcnt = appsig_bin.domain_delcnt or 0, diport_addcnt = appsig_bin.diport_addcnt or 0, diport_delcnt = appsig_bin.diport_delcnt or 0, ua_addcnt = appsig_bin.ua_addcnt or 0, ua_delcnt = appsig_bin.ua_delcnt or 0, fuzzy_domain_addcnt = appsig_bin.fuzzy_domain_addcnt or 0, fuzzy_domain_delcnt = appsig_bin.fuzzy_domain_delcnt or 0, tagsig_addcnt = appsig_bin.tagsig_addcnt or 0, tagsig_delcnt = appsig_bin.tagsig_delcnt or 0 } end, "read appsig_bin conf")
actor.action_set(appsig_bin.subtype, "write", write, [[set appsig_bin conf, {period = number, valid_period = number, max_sig_cnt = number}]])
actor.action_set(appsig_bin.subtype, "save", appsig_save, [[save app sig, {file = string}, default datapath + m01_sig.bin]])
actor.action_set(appsig_bin.subtype, "load", appsig_load, [[load app sig, {file = string}, default m01_sig.bin]])
actor.action_set(appsig_bin.subtype, "match", simple_sig_match, [[search rule_id, {stype = string, value = string}]])
actor.action_set(appsig_bin.subtype, "get_desc", get_desc, [[show appsig, {ruleid = number}]])
actor.action_set(appsig_bin.subtype, "add", simple_sig_add, [[add sig, {all = boolean, ruleid = number, appid = number, name = string, stype = string, value = string, prio = number}]])
actor.action_set(appsig_bin.subtype, "del", function (t)
    if type(t.ruleid) == "number" then
        simple_sig_del(t)
        return string.format("delete ruleid: %s", t.ruleid)
    elseif type(t.appid) == "number" then
        local del_ruleids = {}
        for ruleid, info in pairs(appsig_bin.appdesc) do
            if info.appid == t.appid then
                simple_sig_del({ruleid = ruleid})
                table.insert(del_ruleids, ruleid)
            end
        end
        return string.format("delete ruleids: %s", cjson.encode(del_ruleids))
    end
end, [[del ruleid, {ruleid/appid = number}]])
actor.action_set(appsig_bin.subtype, "flush", simple_sig_flush, [[flush ruleid]])
actor.action_set(appsig_bin.subtype, "sig_stat", sig_stat, [[read sig_stat, {stype = string, value = string}]])
actor.action_set(appsig_bin.subtype, "base_add", base_sig_add, [[add sig, {all = boolean, ruleid = number, appid = number, name = string, stype = string, value = string<require hex format>, offset = number<default 0>, prio = number}]])
actor.action_set(appsig_bin.subtype, "base_del", function (t)
    if type(t.ruleid) == "number" then
        base_sig_del(t)
        return string.format("delete ruleid: %s", t.ruleid)
    elseif type(t.appid) == "number" then
        local del_ruleids = {}
        for _, val in pairs(appsig_bin.sigs) do
            for _, info in pairs(val.base or {}) do
                if info.appid == t.appid then
                    base_sig_del({ruleid = info.ruleid})
                    table.insert(del_ruleids, info.ruleid)
                end
            end
        end
        return string.format("delete ruleids: %s", cjson.encode(del_ruleids))
    end
end, [[del ruleid, {ruleid/appid = number}]])
actor.action_set(appsig_bin.subtype, "base_flush", base_sig_flush, [[flush ruleid]])
actor.action_set(appsig_bin.subtype, "tag_del",function (t)
    if type(t.ruleid) == "number" then
        tag_sig_del(t)
        return string.format("delete ruleid: %s", t.ruleid)
    elseif type(t.appid) == "number" then
        local del_ruleids = {}
        for ruleid, info in pairs(appsig_bin.tag.appdesc) do
            if info.appid == t.appid then
                tag_sig_del({ruleid = ruleid})
                table.insert(del_ruleids, ruleid)
            end
        end
        return string.format("delete ruleids: %s", cjson.encode(del_ruleids))
    end
end, [[del ruleid, {ruleid/appid = number}]])
actor.action_set(appsig_bin.subtype, "tag_add", tag_sig_add, [[add sig, {all = boolean, ruleid = number, appid = number, name = string, stype = string, value = string, prio = number}]])
actor.action_set(appsig_bin.subtype, "tag_flush", tag_sig_flush, [[flush ruleid]])
actor.action_set(appsig_bin.subtype, "set_coresig_ver", function (t) if type(t.sig_ver) == "string" and t.sig_ver ~= appsig_bin.coresig_ver then appsig_bin.coresig_ver = t.sig_ver appsig_save({}) end end, [[set coresig_ver, {sig_ver = string}]])
actor.action_set(appsig_bin.subtype, "get_coresig_ver", function (t) local ver = appsig_bin.coresig_ver; return t.postmsg and {coresig_ver = ver} or ver end, [[get coresig_ver]])
actor.action_set(appsig_bin.subtype, "get_siginfo", get_siginfo, "get sig info by appid, {appid=number}")

return appsig_bin
]=], "@appsig_bin.lua"))

package.preload["apprule"] = assert((loadstring or load)([=[
local actor = require "luactor"
local cjson = require "cjson"
local log = require"log"
local myip = require"myip"
local mystring = require"mystring"
local kernel = require"c.kernel"
local timer = require"timer"
local mime = require"mime"

local apprule = {
    type = "apprule",
    subtype = "apprule",
    help = "app rule configure",
    period = 5,
    timer_name = "apprule_get",
    max_rule_cnt = 10000,
    rule_clean_cnt = 1000,
    rules = {
        -- dip:dport
            -- appid
            -- ruleid
            -- hit_cnt
    },
    rule_cnt = 0,
    index = 0,
}

local function kernel_send(ktype, rule)
    local ip, port, appid, ruleid = rule.ip, rule.port or 0, rule.appid, rule.ruleid
    local port_mask = 0

    if port ~= 0 then
        port_mask = 0xffff
    end
    local buf = string.pack("=IIIc4HH", 20, ruleid, appid, ip, port, port_mask)
    kernel.send(ktype, buf)
end

local function del(t)
    local key, ruleid = t.key, t.ruleid
    local keys = {}
    if key and apprule.rules[key] then
        keys = {key}
        apprule.rules[key] = nil
    elseif ruleid then
        for k,v in pairs(apprule.rules) do
            if v.ruleid == ruleid then
                apprule.rules[k] = nil
                table.insert(keys, k)
            end
        end
    end
    for _,v in pairs(keys) do
        apprule.rule_cnt = apprule.rule_cnt - 1 
        local ip, port = mystring.split(v, ":")
        kernel_send(CENUM.MEMSHR_APP_RULE_DEL, {ip = myip.inet_aton(ip), port = tonumber(port or 0), appid = 0, ruleid = 0})
    end
    return
end

local function clean_rules()
    local info = {}
    for k,v in pairs(apprule.rules) do
        table.insert(info, {hit_cnt = v.hit_cnt, key = k})
    end
    table.sort(info, function (t1,t2) return t1.hit_cnt < t2.hit_cnt end)
    for i=1,apprule.rule_clean_cnt do
        if info[i] then
            local key = info[i].key
            del({key = key})
        end
    end
end

local function add(t)
    local ip, port, ruleid, appid = t.ip or "0.0.0.0", t.port or 0, t.ruleid or 0, t.appid or 0
    local key = string.format("%s:%d", ip, port)
    local rule = apprule.rules[key]
    if rule then
        if rule.ruleid ~= ruleid or rule.appid ~= appid then
            del({key = key})
        else
            return
        end
    else
        if apprule.rule_cnt >= apprule.max_rule_cnt then
            clean_rules()
        end
    end
    apprule.rules[key] = {ruleid = ruleid, appid = appid, hit_cnt = 0}
    apprule.rule_cnt = apprule.rule_cnt + 1 
    kernel_send(CENUM.MEMSHR_APP_RULE_ADD, {ip = myip.inet_aton(ip), port = tonumber(port), appid = appid, ruleid = ruleid})
end

local function flush(t)
    apprule.rules, apprule.index, apprule.rule_cnt = {}, 0, 0
    kernel.send(CENUM.MEMSHR_APP_RULE_FLUSH, "")
end

local function apprule_get_one(sbytes, pos, len)
    local all_len, ruleid, appid, rip, ip, rport, port, mac, proto, _, next_post = string.unpack('=IIIc4c4HHc6Bx', sbytes, pos)
    local data
    if all_len > 32 then
        data = string.unpack('=c'.. (all_len - 32), sbytes, next_post)
    end
    mac = myip.mac_ntoa(mac)
    ip = myip.inet_ntoa(ip)
    if appid > CENUM.MAX_BASE_APPID then
        rip = myip.inet_ntoa(rip)
        local key = string.format("%s:%d", rip, rport)
        local rule = apprule.rules[key]
        if rule then
            rule.hit_cnt = rule.hit_cnt + 1
        end
    else
        rip = ""
        data = mime.b64(data)
    end

    local appinfo_table = {
        mac = mac,
        ip = ip,
        port = port,
        proto = proto,
        appid = appid,
        ruleid = ruleid,
        data = data
    }

    actor.publish({msgtype = "APPRULE", apprule_table = appinfo_table})

    return all_len
end

local function apprule_get(sbytes)
    local len = sbytes:len() used_len = 0
    while used_len < len do
        local one_size = apprule_get_one(sbytes, used_len + 1, len)
        used_len = used_len + one_size
    end
    assert(used_len == len)
    return len
end

local function write(t)
    if t.period and tonumber(t.period) ~= apprule.period then
        apprule.period = tonumber(t.period)
        timer.mod(apprule.timer_name, apprule.period, 0, function () kernel.call(CENUM.MEMSHR_APPINFO, "", apprule_get) end)
    end
    if type(t.max_rule_cnt) == "number" then
        apprule.max_rule_cnt = t.max_rule_cnt
    end
    if type(t.rule_clean_cnt) == "number" then
        apprule.rule_clean_cnt = t.rule_clean_cnt
    end
end

function apprule.postinit()
    timer.mod(apprule.timer_name, apprule.period, 0, function () kernel.call(CENUM.MEMSHR_APPINFO, "", apprule_get) end)
end

actor.action_set(apprule.subtype, "stat", function () return {rule_cnt = apprule.rule_cnt} end, "show apprule stat")
actor.action_set(apprule.subtype, "show", function () return {rules = apprule.rules} end, "show apprules")
actor.action_set(apprule.subtype, "read", function () return {period = apprule.period, max_rule_cnt = apprule.max_rule_cnt, rule_clean_cnt = apprule.rule_clean_cnt} end, "read apprule conf")
actor.action_set(apprule.subtype, "write", write, "set conf, {period = number, max_rule_cnt = number, rule_clean_cnt = number}")
actor.action_set(apprule.subtype, "add", add, "add app rules, {ip = string/nil, port = number/nil, ruleid = number, appid = number}")
actor.action_set(apprule.subtype, "del", del, "del app rules, {key = ip:port, ruleid = number}")
actor.action_set(apprule.subtype, "flush", flush, "flush app rules")
actor.action_set(apprule.subtype, "get_kernel", function () kernel.call(CENUM.MEMSHR_APPINFO, "", apprule_get) end, "get kernel") 

return apprule
]=], "@apprule.lua"))

package.preload["http"] = assert((loadstring or load)([=[
local actor = require("luactor")
local kernel = require("c.kernel")
local myip = require("myip")
local cjson = require("cjson")
local timer = require("timer")
local log = require("log")

local http = {
    type = "http",
    subtype = "http",
    help = "get dns from kernel and send to server",
    period = 0,
    timer_name = "http_get",

    -- stat
    all_len = 0,
    all_count = 0,
    pub_cnt = 0
}

local function http_get_one(sbytes, pos, len)
    local http_table = {}
    local all_len, next_pos, url_len, ref_len, ua_len, cookie_len = 0, 0, 0, 0, 0, 0
    all_len, http_table.sport, http_table.ip, http_table.mac, http_table.dport,
    http_table.ts_sec, http_table.ts_usec, http_table.dstip, http_table.method, url_len, ref_len, ua_len, cookie_len, http_table.appid, http_table.ruleid, http_table.proto, next_pos
        = string.unpack("=HHc4c6HIIc4IIIIIIIH", sbytes, pos)

    assert(all_len >= next_pos - pos + url_len + ref_len + ua_len + cookie_len)

    if url_len > 0 then
        http_table.url, next_pos = string.unpack(string.format("c%d", url_len), sbytes, next_pos)
    end
    if ref_len > 0 then
        http_table.ref, next_pos = string.unpack(string.format("c%d", ref_len), sbytes, next_pos)
    end
    if ua_len > 0 then
        http_table.ua, next_pos = string.unpack(string.format("c%d", ua_len), sbytes, next_pos)
    end
    if cookie_len > 0 then
        http_table.cookie, next_pos = string.unpack(string.format("c%d", cookie_len), sbytes, next_pos)
    end

    return all_len, http_table
end

local function http_get(sbytes)
    local len = sbytes:len() used_len = 0 one_size = 0
    local http_tables = {} tt = {}
    local info

    while used_len < len do
        one_size, tt = http_get_one(sbytes, used_len + 1, len)
        used_len = used_len + one_size
        table.insert(http_tables, tt)
    end

    assert(used_len == len)
    actor.publish({msgtype = "HTTP", http_tables = http_tables, http_period = http.period})
    http.pub_cnt = http.pub_cnt +1
    for k,v in pairs(http_tables) do
        v.mac = myip.mac_ntoa(v.mac)
        v.ip = myip.inet_ntoa(v.ip)
        v.dstip = myip.inet_ntoa(v.dstip)
        v.type = "http_data"
    end

    return len
end

local function http_set_engine(period)
    if period == 0 then
        kernel.set_engine(CENUM.ENGINE_TYPE_HFILTER, 0)
    else
        kernel.set_engine(CENUM.ENGINE_TYPE_HFILTER, 1)
    end
end

local function write(t)
    kernel.set_engine(CENUM.ENGINE_TYPE_HFILTER, 1)
    if t.period and tonumber(t.period) ~= http.period then
        log.info("http period change to ", t.period, "from ", http.period)
        http.period = tonumber(t.period)
        if http.period > 0 then
            timer.mod(http.timer_name, http.period, 0, function () kernel.call(CENUM.MEMSHR_K2U_HTTP, "", http_get) end)
        else                    -- default is 5s
            timer.mod(http.timer_name, 5, 0, function () kernel.call(CENUM.MEMSHR_K2U_HTTP, "", http_get) end)
        end
    end
end

local function debug_get_one(sbytes, pos, len)
    local all_len, url_len, code, next_pos = string.unpack("=III", sbytes, pos)

    local url = string.unpack(string.format("c%d", url_len), sbytes, next_pos)
    return all_len, url, code
end

local function debug_get(sbytes)
    local len = sbytes:len() used_len = 0 one_size = 0
    local debug_tables = {} tt = {}
    local code_string = {[0] = "normal", [1] = "black", [2] = "white", [3] = "rule"}

    while used_len < len do
        local one_size, url, code = debug_get_one(sbytes, used_len + 1, len)
        used_len = used_len + one_size
        table.insert(debug_tables, {url = url, code = code_string[code]})
    end
    
    http.debug = debug_tables
    return len
end

local function http_debug(t)
    if t.enable == true then 
        kernel.send(CENUM.MEMSHR_K2U_HTTP_DEBUG, string.pack("=I", 1))
    elseif t.enable == false then
        kernel.send(CENUM.MEMSHR_K2U_HTTP_DEBUG, string.pack("=I", 0))
    else
        kernel.call(CENUM.MEMSHR_K2U_HTTP_DEBUG, "", debug_get)
        local tt = http.debug
        http.debug = nil
        return tt
    end
end

function http.postinit()
    kernel.set_engine(CENUM.ENGINE_TYPE_HFILTER, 1)
    if http.period > 0 then
        timer.mod(http.timer_name, http.period, 0, function () kernel.call(CENUM.MEMSHR_K2U_HTTP, "", http_get) end)
    else                    -- default is 5s
       timer.mod(http.timer_name, 5, 0, function () kernel.call(CENUM.MEMSHR_K2U_HTTP, "", http_get) end)
    end
end

actor.action_set(http.subtype, "read", function () return { period = http.period} end, "read http conf")
actor.action_set(http.subtype, "stat", function () return { all_count = http.all_count, all_len = http.all_len, pub_cnt = http.pub_cnt } end, "read stat")
actor.action_set(http.subtype, "write", write, [[set http period and send conf, {period = number}, 0 means close engine]])
actor.action_set(http.subtype, "show_conf_svr", function() return {type = "lua_cmd", subtype = "http"} end, "show http conf msg to oper svr")
actor.action_set(http.subtype, "debug", http_debug, "{enable = true/false}, default is dump when no enable args}")

return http
]=], "@http.lua"))

package.preload["https"] = assert((loadstring or load)([=[
local cjson = require("cjson")
local kernel = require("c.kernel")
local actor = require("luactor")
local myip = require("myip")
local log = require("log")
local timer = require("timer")
local https = {
    subtype = "https",
    period = 0,
    timer_name = 'https_get',
    all_count = 0,
    all_len = 0,
    pub_cnt = 0,
    help = "get https from kernel and send to server"
}

local function https_get_one(sbytes, pos, len, now)
    local all_len, appid = string.unpack('=II', sbytes, pos)
    local sip = string.sub(sbytes, pos + 8, pos + 11)
    local dip = string.sub(sbytes, pos + 12, pos + 15)
    local sport, dport, ruleid, mac, svrname_len, next_post = string.unpack('=HHIc6H', sbytes, pos + 16)
    local svrname = string.unpack('c'..svrname_len, sbytes, next_post)

    assert(pos + all_len - 1 <= len and all_len >= svrname_len + 32)
    local https_table = {
        type = "https_domain",
        mac = myip.mac_ntoa(mac),
        sip = myip.inet_ntoa(sip),
        dip = myip.inet_ntoa(dip),
        sport = sport,
        dport = dport,
        appid = appid,
        ruleid = ruleid,
        domain = svrname,
        timestamp = tostring(now)
    }

    -- log.info("recv one https_table from kernel, ", cjson.encode(https_table))
    actor.publish({msgtype = "HTTPS", https_table = https_table})
    https.pub_cnt = https.pub_cnt +1
    if https.period > 0 then
        lcmd_run({subtype = "__svr_data", action = "add_json", data = https_table})
        https.all_count = https.all_count + 1
        https.all_len = https.all_len + string.len(cjson.encode(https_table))
    end
    return all_len
end

local function https_get(sbytes)
    local len = sbytes:len() used_len = 0
    local now = os.time()
    while used_len < len do
        local one_size = https_get_one(sbytes, used_len + 1, len, now)
        used_len = used_len + one_size
    end
    assert(used_len == len)
    return len
end

local function write(msg)
    log.info("https period change to", msg.period, "from ", https.period)
    if msg.period and msg.period ~= https.period then
        https.period = msg.period
        if https.period > 0 then
            timer.mod(https.timer_name, https.period, 0, function () kernel.call(CENUM.MEMSHR_K2U_SSL_SVRNAME, "", https_get) end)
        else
            timer.mod(https.timer_name, 5, 0, function () kernel.call(CENUM.MEMSHR_K2U_SSL_SVRNAME, "", https_get) end)
        end
    end
end

function https.postinit()
    timer.mod(https.timer_name, 5, 0, function () kernel.call(CENUM.MEMSHR_K2U_SSL_SVRNAME, "", https_get) end)
end

actor.action_set(https.subtype, "get_kernel", function () kernel.call(CENUM.MEMSHR_K2U_SSL_SVRNAME, "", https_get) end, 
                 "get https from kernel manualy")
actor.action_set(https.subtype, "read", function () return {period = https.period} end, "read https conf")
actor.action_set(https.subtype, "write", write, [[set https period, {period = number}, 0 means close engine]])
actor.action_set(https.subtype, "stat", function () return {all_len = https.all_len, all_count = https.all_count, pub_cnt =https.pub_cnt} end, "read https stat")
actor.action_set(https.subtype, "show_conf_svr", function() return {type = "lua_cmd", subtype = "https"} end, 
                 [[show https conf msg to oper svr]])

return https
]=], "@https.lua"))

package.preload["http_imei"] = assert((loadstring or load)([=[
local actor = require("luactor")
local timer = require("timer")
local log = require("log")
local mystring = require("mystring")
local cj = require"cjson"
local ctime = require"c.time"
local myip = require"myip"

local mm = {
    period = 0,
    subtype = "httpimei",
    type = "httpimei",
    help = "pick http key using kv pair with keywords from url/cookie",
    tname = "httpimei", 
    uptype = "http_imei",
    maxmsg = 128,
    maxsendcnt = 1024, 
    timeout = 7200,             -- every 2 hours to send httpkw
    timeout = 7,

    -- var
    handle = 0,

    sendcnt = 0,
    lasttime = 0, 
    msg = {}, 
}

local policy = {
    --keywords = {"mac", "model"},
    keywords = {"imei"},
    othwords = {"mac$"},
    attr = {"url", "cookie"},
}

local function kw_search(words, patterns)
    kk, vv = mystring.split(words, "=")
    if not kk or not vv then
        return
    end

    kk = mystring.trim(kk)
    vv = mystring.trim(vv)
    for _, p in ipairs(patterns) do
        if string.find(kk:lower(), p:lower()) then
            return kk, vv, p
        end
    end
end

local function keywords_match(httpstr, attr, keywords, othwords)
    local delim 
    if attr == "url" then
        delim = "&"
        httpstr = string.match(httpstr, "?(.*)")
        if not httpstr or httpstr == "" then
            return
        end
    elseif attr == "cookie" then
        delim = ";"
    else
        return
    end

    local var = {}
    string.gsub(httpstr,'[^'..delim..']+',function ( w )
        table.insert(var, w)
    end)
    
    local kk, vv, result, haskey = nil, nil, {}, {}
    result['hmac'] = ''
    for _, words in ipairs(var) do
        kk, vv, pattern = kw_search(words, keywords)
        if kk and #vv==15 then
            result['imei'] = vv
            haskey[pattern] = true
        end

        kk, vv = kw_search(words, othwords)
        if kk and vv then
            result['hmac'] = vv
        end
    end

    for _, p in ipairs(keywords) do
        if not haskey[p] then
            return
        end
    end

    --log.error("match keywords"..cj.encode(result))
    return result
end

local function pick_one(v, p)
    local value
    for _, attr in pairs(p.attr) do
        if v[attr] then
            value = keywords_match(v[attr], attr, p.keywords, p.othwords)
            --if value and type(value) == "table" and #mm.msg < mm.maxmsg then
            if value and type(value) == "table" then
                local myip = require("myip")
                value["__mac"] = myip.mac_ntoa(v.mac)
                value["type"] = mm.uptype
                --add to osinfo
                if value['imei'] and myip.mac_check("", value["__mac"]) then
                    lcmd_run({subtype = "osinfo", action = "add_sig", key = "imei", value = value['imei'], mac = value["__mac"], from = "httpimei"})
                end
                --table.insert(mm.msg, value)
            end
        end
    end
end

local function pick_http_kw(t)
    for _, v in pairs(t) do
        pick_one(v, policy)
    end
end

--[[
local function sendmsg(msg)
    for _, v in ipairs(mm.msg) do
        lcmd_run{subtype = "__oper_data", action = "add", data = v}
        mm.sendcnt = mm.sendcnt + 1
    end
end

local function keywords_send()
    if #mm.msg >= mm.maxmsg then
        sendmsg(mm.msg)
        mm.msg = {}
    end

    local uptime = ctime.get_uptime()
    if uptime > mm.lasttime + mm.timeout then
        mm.lasttime = uptime
        sendmsg(mm.msg)
        mm.msg = {}
    end
end
--]]


local function httpkw_stat()
    return {
        uptype = mm.uptype,
        maxmsg = mm.maxmsg,
        maxsendcnt = mm.maxsendcnt,
        timeout = mm.timeout, 
        sendcnt = mm.sendcnt, 
    }
end

local function httpkw_write(t)
    if type(t.maxmsg) == "number" then
        mm.maxmsg = t.maxmsg
    end
    if type(t.maxsendcnt) == "number" then
        mm.maxsendcnt = t.maxsendcnt
    end
    if type(t.timeout) == "number" then
        mm.timeout = t.timeout
    end
    if type(t.sendcnt) == "number" then
        mm.sendcnt = t.sendcnt
    end
end

function mm.postinit()
    mm.handle = actor.subscribe("HTTP",
                                function(msg)
                                    --if type(msg.http_tables) == "table" and mm.maxsendcnt > mm.sendcnt then
                                    if type(msg.http_tables) == "table" then
                                        pick_http_kw(msg.http_tables)
                                    end
                                end
    )
    --timer.mod(mm.tname, 10, 0, keywords_send)
    --local uptime = ctime.get_uptime()
    --mm.lasttime = uptime

    actor.action_set(mm.subtype, "stat", httpkw_stat, "show stat of httpkw.lua")
    actor.action_set(mm.subtype, "write", httpkw_write, "write conf of httpkw.lua, {maxmsg = xx, maxsendcnt = xx, timeout = xx, sendcnt = xx}")
end

function mm.finish()
    timer.del(mm.tname)
    if type(actor.unsubscribe) == "function" then
        actor.unsubscribe("HTTP", mm.handle)
    end
end

return mm
]=], "@http_imei.lua"))

package.preload["osinfo"] = assert((loadstring or load)([=[
local cjson = require("cjson")
local kernel = require("c.kernel")
local actor = require("luactor")
local myip = require("myip")
local log = require("log")
local timer = require("timer")
local mystring = require("mystring")
local ct_enable, ct = pcall(require, "ct")

local osinfo = {
    type = "osinfo",
    subtype = "osinfo",
    help = "get osinfo from kernel, send to server",

    period_kernel = 5,
    period = 0,
    update_period = 300,
    timer_name = 'osinfo_get',
    uptimer_name = 'osinfo_update',
    chktimer_name = 'ossnum_check',
    count = 0,
    max_sigarr = 10,
    max_siglen = 1500,
    oss = {
        -- mac, key
          -- ip
          -- lasttime, firsttime
          -- hostname, opt60
          -- osids, table for all osid
          -- decide_osid
    },
    send_time = 0,
    alive_time = 86400,
    ctinfo_max = 512,
    maclevel = {
        other = -1,
        term_pkt = 1,
        term_domain = 2,
        mdns_pcap = 3,
        repeater = 4,
        httpimei = 5,
        http = 6,
        url_cookie = 7,
        mesh = 8,
        brctl = 9,
        lanhost = 10,
    },
    connd_type = {  -- 组网设备类型配置，格式为，类型 = elinktype
        elink = 1,
        FTTRsub = 2,
    },
    elink_type = {  -- 由 connd_type 生成的 elinktype 取值表，方便使用，格式为，elinktype = 类型
        [1] = "elink",
        [2] = "FTTRsub",
    }
}

local mac_info_add

local function full_osid_unpack(osid_full) -- osid, ruleid, prio
    return (osid_full & 0xffff), (osid_full & 0xff0000) >> 16, (osid_full & 0x7000000) >> 24
end

local function osinfo_publish(one, changed)
    local tt = {}
    tt.mac = one.mac
    tt.ip = one.ip
    tt.hostname = one.hostname or ""
    tt.osid_pushed = one.decide_osid
    tt.firsttime = one.firsttime
    
    -- publish to other modules
    actor.publish({msgtype = "OSINFO", changed = changed, oss = tt})
end

local function table_copy_value(src, dst, key, changed)
    if dst[key] and dst[key] ~= src[key] then
        src[key] = dst[key]
        changed[key] = true
    end
end

local function osid_merge(origin, new)
    local ruleid_insert = true

    -- use the max prio    
    if new.prio > origin.prio then
        origin.prio = new.prio
    end

    -- merge ruleid to array
    for _, v in pairs(origin.ruleid) do
        if v == new.ruleid then
            ruleid_insert = false
            break
        end
    end
    if ruleid_insert then
        table.insert(origin.ruleid, new.ruleid)
    end

    -- merge stream_cnt
    origin.stream_cnt = origin.stream_cnt + new.stream_cnt
end

local function osinfo_decide_osid(origin)
    local host_prio, host_rule, host_osid, max_prio, max_osid = 0, 0, 0, 0, 0
    if origin.cloud_osid then
        return origin.cloud_osid, 4
    end

    if origin.osid_hostname > 0 then
        host_osid, host_rule, host_prio = full_osid_unpack(origin.osid_hostname)
    end

    for osid, v in pairs(origin.osids) do
        if v.prio > max_prio then
            max_osid = osid
            max_prio = v.prio
        end
    end

    if max_prio <= host_prio then
        return host_osid, host_prio
    else
        return max_osid, max_prio
    end
end

local function update_desc(origin, desc)

    local oridesc = origin.desc or {}

    local updesc = {model = desc.model_name, brand = desc.brand_name, dev_type = desc.dev_type_string, devtypeint = desc.dev_type_osgi, os = desc.os_string, elinktype = desc.elinktype or oridesc.elinktype or 0, dev_subtype = desc.dev_subtype}

    if osinfo.elink_type[updesc.elinktype] then
        updesc.dev_type = osinfo.elink_type[updesc.elinktype]
    end

    if not mystring.same_table(updesc, oridesc) then
        origin.set_fail = 0
        origin.desc = updesc
    end
end

local function save_dev_desc(t)
    if not t.mac or not t.desc then
        return
    end
    local one = {mac = t.mac, desc = t.desc}
    local os = osinfo.oss[t.mac] or {}
    if (not os.desc or os.desc.dev_type ~= t.desc.dev_type) or t.need_save  then
        lcmd_run({subtype = "osinfo", action = "pdev_update", devices = {one}})
    end

end

local function decide_update_save(mac, origin)
   local ok, desc = lcmd_run({subtype = "sig", action = "read", osid = origin.decide_osid})
   local odesc = origin.desc or {}
   if ok and desc and not osinfo.elink_type[odesc.elinktype] then
        if desc.dev_type_string == "STB" then
            save_dev_desc({mac = mac, desc = {dev_type = desc.dev_type_string, os = desc.os_string, brand = desc.brand_name, model = desc.model_name, devtypeint = desc.dev_type_osgi}})
        else
            -- 临时注释此行，解决影响智能家居设备的 dev_subtype 字段丢失的问题
            -- update_desc(origin, desc)
        end
   end
end

local function osinfo_update(origin, new, changed)
    origin.lasttime = new.lasttime
    table_copy_value(origin, new, "hostname", changed)
    table_copy_value(origin, new, "opt60", changed)
    table_copy_value(origin, new, "ip", changed)

    if new.osid_hostname > 0 and new.osid_hostname ~= origin.osid_hostname then
        origin.osid_hostname = new.osid_hostname
    end

    -- merge osid
    for osid_full, tt in pairs(new.osids) do
        tt.osid, tt.ruleid, tt.prio = full_osid_unpack(osid_full)
        if not origin.osids[tt.osid] then
            origin.osids[tt.osid] = {}
            origin.osids[tt.osid].osid = tt.osid
            origin.osids[tt.osid].ruleid = {tt.ruleid}
            origin.osids[tt.osid].prio = tt.prio
            origin.osids[tt.osid].stream_cnt = tt.stream_cnt
            origin.osids[tt.osid].ttl = tt.ttl
        else
            osid_merge(origin.osids[tt.osid], tt)
        end
    end

    local decide_osid, prio = osinfo_decide_osid(origin)
    if decide_osid ~= origin.decide_osid then
        origin.decide_osid = decide_osid
        origin.decide_prio = prio
        changed.osid = true
        decide_update_save(origin.mac, origin)
    end
    return origin.decide_osid
end

local function osinfo_get_one(sbytes, pos, len)
    local one, changed = {}, {}
    local opt60_len, hostlen, osid_cnt, uid = 0, 0, 0, 0

    local all_len = string.unpack('=H', sbytes, pos)
    assert(all_len == 168 and pos + 167 <= len, string.format("all_len %d, pos %d, len %d", all_len, pos, len))

    local mac = string.sub(sbytes, pos + 2, pos + 7)
    one.ip = string.sub(sbytes, pos + 8, pos + 11)
    one.ip = myip.inet_ntoa(one.ip)
    mac = myip.mac_ntoa(mac)
    one.mac = mac

    uid, one.lasttime, one.firsttime, opt60_len, hostlen, one.osid_hostname, osid_cnt = string.unpack('=IIIIIII', sbytes, pos + 12)
    if opt60_len > 0 then
        one.opt60 = string.sub(sbytes, pos + 104, pos + 104 + opt60_len - 1)
    end
    if hostlen > 0 then
        one.hostname = string.sub(sbytes, pos + 136, pos + 136 + hostlen - 1)
    end

    one.osids = {}
    for i = 0, osid_cnt - 1 do
        local tt, osid_full = {}, 0
        osid_full, tt.stream_cnt, tt.ttl = string.unpack("=IHB", sbytes, pos + 40 + 8 * i)
        one.osids[osid_full] = tt
    end

    local oss = osinfo.oss
    if ct_enable then
        -- if mac not in lan_host then return
        if not oss[mac] then
            return all_len
        end
        if not oss[mac].osids then
            oss[mac].osids = {}
            changed['all'] = true
        end
    else
        if not oss[mac] then
            mac_info_add({mac=mac, key="osids", value={}})
            changed['all'] = true
        end
    end
    oss[mac].firsttime = one.firsttime
    oss[mac].mac = one.mac
    oss[mac].osid_hostname = one.osid_hostname
    if one.hostname then
        oss[mac].hostname = one.hostname
    end

    -- mysys.print(string.format("mac = %s, ip = %s", mac, one.ip))
    if ct_enable then
        one.decide_osid = osinfo_update(oss[mac], one, changed)
        lcmd_run({subtype = "ct", action = "update", mac = mac, ip = one.ip, id = one.decide_osid})
    else
        one.decide_osid = osinfo_update(oss[mac], one, changed)
    end

    oss[mac].send = true
    osinfo_publish(one, changed)

    return all_len
end

local function osinfo_hostname_walk()
    for mac, v in pairs(osinfo.oss) do
        if v.hostname and v.osid_hostname == 0 and not v.hostname_walk then
            local id_string = kernel.read(CENUM.MEMSHR_DEV_HOTSNAME_WALK, 4, v.hostname:lower())
            if id_string and #id_string == 4 then
                v.osid_hostname = string.unpack("=I", id_string);
            end
            v.hostname_walk = true
            v.decide_osid, v.decide_prio = osinfo_decide_osid(v)
            decide_update_save(mac, v)
        end
    end
end

local function osinfo_get(sbytes)
    local len, used_len, one_size = sbytes:len(), 0, 0
    while used_len < len do
        one_size = osinfo_get_one(sbytes, used_len + 1, len)
        used_len = used_len + one_size
    end

    assert(used_len == len)
    return len
end

local function osinfo_period_send()
    if osinfo.period <= 0 then
        return                  -- do not send if period is zero
    end
    local now = os.time()
    if now < osinfo.send_time + osinfo.period then
        return                  -- send must after period
    end

    for mac, v in pairs(osinfo.oss) do
        if v.send then
            local tt = {}
            tt.mac = mac
            tt.ip = v.ip
            tt.hostname = v.hostname or ""
            tt.osid_pushed = v.decide_osid
            tt.firsttime = v.firsttime

            tt.type = "data_osinfo"
            lcmd_run{subtype = "__oper_data", action = "add", data = tt}
            log.info("send osinfo , ", cjson.encode(tt))
            osinfo.count = osinfo.count + 1

            if ct_enable then
                lcmd_run{subtype = "ct", action = "send_osinfo", mac = mac, ip = v.ip, osid = v.decide_osid, hostname = v.hostname or ""} -- send DMP
            end
            v.send = false
        end
    end
    
    osinfo.send_time = now
end

local function get_kernel()
    kernel.call(CENUM.MEMSHR_K2U_OSINFO, "", osinfo_get)
    osinfo_hostname_walk()
    osinfo_period_send()
    return {}
end

local function merge_sig(origin, key, value)
    local old = origin[key]
    if not old or type(old) ~= "table" then
        origin[key] = {value}
        return
    end
    if #origin[key] >= osinfo.max_sigarr or #value > osinfo.max_siglen then
        return
    end

    for k,v in pairs(old) do
        if v == value then
            return
        end
    end
    table.insert(old, value)
end

local function add_mac_from(from, fromnew)
    local macfrom = from
    local new = fromnew or "other"
    if not osinfo.maclevel[macfrom] then
        macfrom = "other"
    elseif from ~= new and osinfo.maclevel[new] and osinfo.maclevel[from] < osinfo.maclevel[new] then
        macfrom = new
    end
    return macfrom
end

local function add_sig(t)
    local mac, key, value, table = myip.mac_fmt(t.mac, ":"), t.key, t.value, t.table
    local oss = osinfo.oss
    if not mac or not key or not value then
        return
    end
    if not oss[mac] then
        oss[mac] = {sigs = {}, firsttime = os.time()}
    elseif not oss[mac]["sigs"] then
        oss[mac]["sigs"] = {}
    end
    oss[mac]["lasttime"] = os.time()
    local origin = oss[mac]["sigs"] 

    if table then
        origin[key] = value    
        return
    end
    oss[mac].macfrom = add_mac_from(oss[mac].macfrom or "other", t.from)
    merge_sig(origin, key, value)
end

function mac_info_add(t)
    local mac, key, value = myip.mac_fmt(t.mac, ":"), t.key, t.value
    local oss = osinfo.oss
    if mac and key and value then
        if not oss[mac] then
            oss[mac] = {[key] = value, firsttime = os.time(), lasttime = os.time()}
        else
            oss[mac][key] = value
        end

        if oss[mac]['active'] == 1 or not oss[mac]['active'] then
            oss[mac]["lasttime"] = os.time()
        end

        oss[mac].macfrom = add_mac_from(oss[mac].macfrom or "other", t.from)
    end
end

local function mac_info_del(t)
    local mac, key = myip.mac_fmt(t.mac, ":"), t.key
    local oss = osinfo.oss
    if mac and key then
        local one = oss[mac]
        if not one or not one[key] then
            return
        end
        one[key] = nil
    end
end

local function del_sig(t)
    local mac, key = myip.mac_fmt(t.mac, ":"), t.key
    local oss = osinfo.oss
    if mac and key and oss[mac] then
        local sig = oss[mac]["sigs"]
        if type(sig) == "table" then
            sig[key] = nil
        end
    end
end

local function pdev_update(t)
    local ok, result = lcmd_run({subtype = "oscloud", action = "pdev_update", devices = t.devices, flush = t.flush, source = t.source, elink_type = osinfo.elink_type})
    if not ok then
        return
    end
    local need_save, oss, rt_dev = result.need_save, result.macdesc, result.rt_dev

    for mac,info in pairs(oss) do
        local _,desc = lcmd_run({subtype = "sig", action = "read_string", ostype = info.ostype, devtype = info.devtype})
        desc = desc or {}
        local macdesc = {model_name = info.model, brand_name = info.brand, dev_type_string = info.dev_type_string or desc.dev_type, os_string = info.os or desc.os, dev_type_osgi = info.devtypeint or desc.devtypeint, elinktype = info.elinktype or 0, dev_subtype = info.dev_subtype}
        if info.id then
            mac_info_add({mac=mac, key="cloud_osid", value=info.id})
            mac_info_add({mac=mac, key="iscloud", value=1})
            mac_info_add({mac=mac, key="source", value=info.source})
            mac_info_add({mac=mac, key="support_acctype", value=info.support_acctype})
            mac_info_add({mac=mac, key="cloud_elinktype", value=info.elinktype or 0})
        end
        if not osinfo.oss[mac] then
            mac_info_add({mac=mac, key="lasttime", value=os.time()})
        end
        update_desc(osinfo.oss[mac], macdesc)
    end
    
    for mac,info in pairs(rt_dev) do
        mac_info_add({mac=mac, key="rt_dev", value=info})
    end

    if need_save then
        lcmd_run{type = "sys", action = "save_conf_change"}
    end
end

local function ct_update(not_ct_update)
    local _, allhost = lcmd_run({subtype = "ct", action = "get_lan_info", all=1})
    for k,v in pairs(allhost) do
        mac_info_add({subtype = "osinfo", action = "add", mac=v.macstring, key="hostname", value=v.hostname, from = "lanhost"})
        mac_info_add({subtype = "osinfo", action = "add", mac=v.macstring, key="acc_type", value=v.acc_type, from = "lanhost"})
        mac_info_add({subtype = "osinfo", action = "add", mac=v.macstring, key="acc_port", value=v.acc_port, from = "lanhost"})
        mac_info_add({subtype = "osinfo", action = "add", mac=v.macstring, key="active", value=v.active, from = "lanhost"})
        mac_info_add({subtype = "osinfo", action = "add", mac=v.macstring, key="devname", value=v.devname, from = "lanhost"})
    end

    local _, devname = lcmd_run{subtype = "ct", action = "call_api", func = "devname"} 
    for k,v in pairs(devname) do
        local mac = myip.mac_check("", v.mac)
        if mac then
            mac_info_add({subtype = "osinfo", action = "add", mac=mac, key="devname", value=v.devname, from = "devname"})
        end
    end
    if not_ct_update then
        return
    end

    for k,v in pairs(osinfo.oss) do
        if not v.set_fail or v.set_fail < 3 then
            local ok, ret = lcmd_run({subtype = "ct", action = "update", mac = k, desc = v.desc})
            if ret and ret ~= 0 then
                v.set_fail = (v.set_fail or 0) + 1
            end
        end
    end
end

local function write(msg)
    if msg.period and msg.period ~= osinfo.period then
        log.info("osinfo period change to ", msg.period, "from ", osinfo.period)
        osinfo.period = tonumber(msg.period)
    end

    if msg.period_kernel and osinfo.period_kernel ~= msg.period_kernel then
        local tt = tonumber(msg.period_kernel)
        if tt > 0 then
            osinfo.period_kernel = tt
            timer.mod(osinfo.timer_name, osinfo.period_kernel, 0, get_kernel)
        end
    end

    if msg.update_period and osinfo.update_period ~= msg.update_period then
        local tt = tonumber(msg.update_period)
        osinfo.update_period = tt
        if ct_enable then
            timer.mod(osinfo.uptimer_name, osinfo.update_period, 0, ct_update)
        end
    end

    if msg.pdev_conf then
        pdev_update(msg.pdev_conf)
    end

    if type(msg.alive_time) == "number" and msg.alive_time ~= osinfo.alive_time then
        osinfo.alive_time = msg.alive_time
    end

    if type(msg.ctinfo_max) == "number" and msg.ctinfo_max ~= osinfo.ctinfo_max then
        osinfo.ctinfo_max = msg.ctinfo_max
    end
    if type(msg.maclevel) == "table" then
        osinfo.maclevel = msg.maclevel
        if not osinfo.maclevel["other"] then
            osinfo.maclevel["other"] = -1
        end
    end
    if type(msg.connd_type) == "table" then
        osinfo.connd_type = msg.connd_type
        osinfo.elink_type = {}
        for key, value in pairs(osinfo.connd_type) do
            osinfo.elink_type[value] = key
        end
    end
    if type(msg.max_sigarr) == "number" and msg.max_sigarr ~= osinfo.max_sigarr then
        osinfo.max_sigarr = msg.max_sigarr
    end
    if type(msg.max_siglen) == "number" and msg.max_siglen ~= osinfo.max_siglen then
        osinfo.max_siglen = msg.max_siglen
    end
end

local function osinfo_save()
    local r = {}
    osinfo.pdev_conf = {}

    r.action = "write"
    r.type = "lua_cmd"
    r.subtype = osinfo.subtype
    r.period = osinfo.period
    
    local _, pdev_info = lcmd_run({subtype = "oscloud", action = "pdev_show"})
    osinfo.pdev_conf.devices = {}
    for k,v in pairs(pdev_info) do
        if type(v) == "table" and v.desc then
            table.insert(osinfo.pdev_conf.devices,{mac = k, osid = v.osid, desc = v.desc, source = v.source})
        end
    end
    
    r.pdev_conf = osinfo.pdev_conf
    return r
end

local function get_oss_tree()
    local tree = ""
    if osinfo.oss then
        for mac,info in pairs(osinfo.oss) do
            local one_osinfo = string.format("|--- mac(%s) macfrom(%s) active(%s) firsttime(%s) lasttime(%s) iscloud(%s) cloud_osid(%s) hostname(%s) cloud_elinktype(%s) ",mac, info.macfrom, info.active, os.date("%Y-%m-%d %H:%M:%S",info.firsttime), os.date("%Y-%m-%d %H:%M:%S",info.lasttime), tostring(info.iscloud), tostring(info.cloud_osid), info.hostname, tostring(info.cloud_elinktype))
            if info.desc then
                local desc = string.format("elinktype(%s) model(%s) os(%s) brand(%s) dev_type(%s) devtypeint(%s)",tostring(info.desc.elinktype), info.desc.model, info.desc.os, info.desc.brand, info.desc.dev_type, tostring(info.desc.elinktype), tostring(info.desc.devtypeint))
                one_osinfo = one_osinfo .. desc .. "\n"
            else
                one_osinfo = one_osinfo .. "\n"
            end
            tree = tree .. one_osinfo
        end
    end
    return tree
end

local function get_oss(t)
    if t.mac then
        return osinfo.oss[t.mac] or {}
    end
    return osinfo.oss
end

local function flush_oss()
    osinfo.oss = {}
    kernel.send(CENUM.MEMSHR_U2K_DEV_FLUSH, '')
    return {}
end

local function pdev_show(t)
    local _, pdevinfo = lcmd_run({subtype = "oscloud", action = "pdev_show"})
    if t.mac then
        return pdevinfo[t.mac] or {}
    end
    return pdevinfo
end

local function sig_desc(t)
    local _,msg = lcmd_run({subtype="sig", action = "read", osid = t.osid})
    for m,n in pairs(tt) do
        if n.desc and n.desc.ostype and n.desc.devtype then
            local _,msg = lcmd_run({subtype="sig", action = "read_string", ostype = n.desc.ostype, devtype = n.desc.devtype})
            n.desc.os_str = msg.os or ""
            n.desc.devtype_str = msg.devtype or ""
        end
    end
    return tt
end

local function update_term_info()
    local devinfo = {}
    local now = os.time()
    for kmac, info in pairs(osinfo.oss) do
        if info.par_mac and type(info.desc) == "table" and info.lasttime + osinfo.alive_time >= now then
            local tt  = {
                mac = myip.mac_fmt(kmac),
                par_mac = info.par_mac,
                model = info.desc.model,
                brand = info.desc.brand,
                dev_type = info.desc.dev_type,
                dev_subtype = info.desc.dev_subtype,
                os = info.desc.os,
            }
            pmac = myip.mac_fmt(info.par_mac,":")
            if not devinfo[pmac] then
                devinfo[pmac] = {}
            end
            table.insert(devinfo[pmac], tt)
        end
    end
    return devinfo
end

local function get_rtdev(t)
    local rtdev = {}
    local devinfos = update_term_info()
    for k,v in pairs(osinfo.oss) do
        local mac = myip.mac_fmt(k)
        if type(v.rt_dev) == "table" and v.desc and (v.desc.dev_type == "ROUTER" or osinfo.connd_type[v.desc.dev_type]) then
            local hosts = {}
            for _,info in pairs(v.rt_dev) do
                local model = info.model or ""
                hosts[model] = {par_mac = mac, model = info.model, os = info.os, brand = info.brand, dev_type = info.devtype, dev_subtype = info.devsubtype}
            end

            if type(devinfos[k]) == "table" then
                for _, info in pairs(devinfos[k]) do
                    local model = info.model
                    if hosts[model] then
                        hosts[model] = nil
                    end
                    local tt = {mac = info.mac, par_mac = info.par_mac, model = info.model, os = info.os, brand = info.brand, dev_type = info.dev_type, dev_subtype = info.dev_subtype}
                    table.insert(rtdev, tt)
                end
            end
            for k,v in pairs(hosts) do
                table.insert(rtdev, v)
            end
        end
    end

    return rtdev
end

local function ossnum_check(ossnum_check_accordingto_lasttime)
    local now, osschk = os.time(), {}
    for k, v in pairs(osinfo.oss) do
        local tt = {lasttime = v.lasttime, mac = k}
        table.insert(osschk, tt)
    end

    if #osschk > osinfo.ctinfo_max then
        table.sort(osschk, function(t1, t2) return t1.lasttime < t2.lasttime end)
        for j = 1, #osschk - osinfo.ctinfo_max do
            local mac = osschk[j].mac
            osinfo.oss[mac] = nil
            osschk[j] = nil
        end
    end

    for k, v in pairs(osschk) do
        local info = osinfo.oss[v.mac]
        if info.par_mac and info.lasttime + osinfo.alive_time < now then
            osinfo.oss[v.mac] = nil
        end
    end
end

function osinfo.postinit()
    kernel.set_engine(CENUM.ENGINE_TYPE_OS_OTHER, 1)
    kernel.set_engine(CENUM.ENGINE_TYPE_OS_HTTP, 1)
    timer.mod(osinfo.timer_name, osinfo.period_kernel, 0, get_kernel)
    timer.mod(osinfo.chktimer_name, 300, 0, ossnum_check)
    if ct_enable then
        ct_update(true)
        timer.mod(osinfo.uptimer_name, osinfo.update_period, 0, ct_update)
    end
end

actor.action_set(osinfo.subtype, "get_kernel", get_kernel, "get osinfo from kernel manualy")
actor.action_set(osinfo.subtype, "write", write, [[set osinfo period,{period=number,period_kernel=number,pdev_conf=table,max_sigarr=number,max_siglen=number,maclevel=table,connd_type=table}, period 0 will not set]])
actor.action_set(osinfo.subtype, "read", function () return {update_period = osinfo.update_period, period = osinfo.period, period_kernel = osinfo.period_kernel, count = osinfo.count, alive_time = osinfo.alive_time, ctinfo_max = osinfo.ctinfo_max, max_sigarr = osinfo.max_sigarr, max_siglen = osinfo.max_siglen} end, "read conf")
actor.action_set(osinfo.subtype, "show_maclevel", function () return  osinfo.maclevel end, "read conf")
actor.action_set(osinfo.subtype, "get_conndtype", function () return  osinfo.connd_type end, "get connd_type conf")
actor.action_set(osinfo.subtype, "get_oss", get_oss, "get osinfo msg")
actor.action_set(osinfo.subtype, "flush_oss", flush_oss, "clean osinfo msg")
actor.action_set(osinfo.subtype, "pdev_update", pdev_update, 'update cloud dev desc, {devices=table},eg:[{mac=string,osid=number,desc={ostype=number,brand=string,model=string,devtype=number,groupid=number,elinktype=number,support_acctype=number,dev_type_string=string,dev_subtype=string}}]')
actor.action_set(osinfo.subtype, "pdev_show", pdev_show, "show cloud put msg")
actor.action_set(osinfo.subtype, "show_conf_svr", function() return {type = "lua_cmd", subtype = "osinfo"} end, "show osinfo conf msg to oper svr")
actor.action_set(osinfo.subtype, "show_conf_save", osinfo_save, "show osinfo save conf msg")
actor.action_set(osinfo.subtype, "stat", function() local _,info =  lcmd_run({subtype="ct",action="stat"})  if info then return {all_len=info.all_len,all_count=info.all_count} end end, "get osinfo stat")
actor.action_set(osinfo.subtype, "add", mac_info_add, "[[oss add key value, {mac=string,value=string or table, from=string}]]")
actor.action_set(osinfo.subtype, "add_sig", add_sig, "[[oss add sigs, {mac=string,key=string,value=string}]]")
actor.action_set(osinfo.subtype, "del_sig", del_sig, "[[oss del sigs, {mac=string,key=string}]]")
actor.action_set(osinfo.subtype, "del", mac_info_del, "[[oss del key, {mac=string,key=string}]]")
actor.action_set(osinfo.subtype, "get_rtdev", get_rtdev, "[[get route dev from plt]]")
actor.action_set(osinfo.subtype, "save_dev_desc", save_dev_desc, "[[save to oscloud, {mac=string,desc=table}]]")
actor.action_set(osinfo.subtype, "get_oss_tree", get_oss_tree, "[[show osinfo in tree]]")
return osinfo
]=], "@osinfo.lua"))

package.preload["sigcollect"] = assert((loadstring or load)([=[
local cjson = require("cjson")
local actor = require("luactor")
local log = require("log")
local timer = require("timer")
local mystring = require("mystring")
local myip = require("myip")
local myutil = require("myutil")
local cregex = require("c.regex")
local sigcollect = {
   type = "sigcollect",
   subtype = "sigcollect",
   timer_name = "collect_upload", 
   help="get collect msg from osinfo/http and send to server",
   period = 0,
   enable = true,
   -- mdns/upnp
   other_period = 86400,
   newdev_period = 600,
   brmacs_period = 600,
   briface = "br0",
   send_brshowerr = false,
   other_name = "collect_other",
   send_newdev_name = "collect_newdev",
   brmacs_name = "brmacs_name",
   coll_type = {"term_ua","term_uri","hostname","elink","mdns","upnp","vendor","dhcp_hostname","imei","mac","devname","term_pkt","term_domain"},
   all_count = 0,
   all_len = 0,
   max_count = 1000,
   sindex = nil,
   addr = {},
   maconf = {key= {"url","cookie"},rules = {"mac%s?=%s?([%x][%x])[:-]?([%x][%x])[:-]?([%x][%x])[:-]?([%x][%x])[:-]?([%x][%x])[:-]?([%x][%x])","mac%s?=%s?([%x][%x])[%%]3A([%x][%x])[%%]3A([%x][%x])[%%]3A([%x][%x])[%%]3A([%x][%x])[%%]3A([%x][%x])"}},
   conf = {ua = {{type = "term_ua",val = {"[;(][ ]?(Windows[^);]+)","[;(][ ]?([^);/]+) Build","iPhone[1-9][0-9]?,[0-9][0-9]?","iPad[1-9][0-9]?,[0-9][0-9]?"},max = 128}},url = {{type = "term_uri",val = {"model=([^?&$]+)","stbType=([^?&$]+)","ua_model=([^?&$]+)","device_type=([^?&$]+)"},max = 128}}},
   blacklist = "^((windows[ ]((98)|(nt)))|(empty)|(unknown)|(anonymous)|(mi[ ]4w))$",
   host_blacklist = {"ad-imp.hismarttv.com"}
}

local function sig_deal(addr, action, msg, ...)
    if not msg or msg == "" then
        log.info(string.format("ignore empty msg, action 0x%x", action))
        return
    end
    log.info(string.format("receive %s server, action 0x%x, msg(%s)", addr, action, msg))

    local ok, t = pcall(cjson.decode, msg)
    if not ok then
        log.error(string.format("failed json decode msg(%s), err(%s)", msg, t))
        return
    end
    if type(t) ~= "table" then
        log.info(string.format("ignore empty json or not table for msg(%s)", msg))
        return
    end
    lcmd_run(t)

    local args = {...}
    local coll_type = args[1] or {}
    local macs = args[2] or {}

    for _, mac in pairs(macs) do
        for k,v in pairs(coll_type) do
            if v then
                lcmd_run({subtype = "osinfo", action = "del_sig", key = k, mac = mac})
            end
        end
    end

end

local function sigcollect_send(data, coll_type, macs)
    if sigcollect.enable == false then
        return
    end
    if #data > 0 then
        local addr = sigcollect.addr
        if not addr or #addr == 0 then
            addr = nil
        end
        -- disabled_upload({subtype = "__svr_oper", action = "oper_raw", action_type = CENUM.COMM_ACTION_DEVOPS_DPI_SIGCOLLECT_UPDATE, data = data, addr = addr ,recvcall = sig_deal, recvargs = {coll_type, macs}})
        sigcollect.all_len = sigcollect.all_len + string.len(cjson.encode(data))
        sigcollect.all_count = sigcollect.all_count + 1
    end
end

local function get_termac(mac, info)
    if type(info) ~= "table" or type(sigcollect.maconf) ~= "table" then
        return nil
    end

    -- filter host blacklist from url
    for _, host in pairs(sigcollect.host_blacklist) do
        if type(info.url) == "string" and info.url:sub(1, host:len()) == host then
            return nil
        end
    end
    -- collect hmac from url and cookie
    for _, v in pairs(sigcollect.maconf.key) do
        if info[v] then
            for _, rule in pairs(sigcollect.maconf.rules) do
                local m1, m2, m3, m4, m5, m6 = string.match(info[v], rule)
                if m1 and m2 and m3 and m4 and m5 and m6 then
                    local value = string.format("%s%s%s%s%s%s", m1, m2, m3, m4, m5, m6)
                    local hmac = myip.mac_check(mac, value, true)
                    if hmac then
                        lcmd_run({subtype = "osinfo", action = "add", key = "par_mac", value = myip.mac_fmt(mac), mac = hmac, from = "url_cookie"})
                        return hmac
                    end
                end
            end
        end
    end
    return nil
end

local function deal_one_filter(hmac, mac, info, sigconf)
    if type(sigconf) ~= "table" then
       return 
    end

    for _,conf in pairs(sigconf) do
        if type(conf) ~= "table" or type(conf.val) ~= "table" then
            return
        end
        for k,v in pairs(conf.val) do
            value = string.match(info, v)
            local max = conf.max or #info + 1
            if value and #value < max and #value >= 2 then
                mac = myip.mac_fmt(mac)
                lcmd_run({subtype = "osinfo", action = "add_sig", key = conf.type, value = value, mac = mac, from = "http"})
                if hmac then
                    lcmd_run({subtype = "osinfo", action = "add_sig", key = conf.type, value = value, mac = hmac, from = "url_cookie"})
                end
            end
        end
    end
end

local function collect_http(msg)
    for k,v in pairs(msg.http_tables) do
        local mac = mystring.data2hex(v.mac, nil)
        if not myip.mac_check("", mac) then
            log.info("invalid http mac", mac)
            goto continue
        end
        local hmac = get_termac(mac, v)
        for sigtype, sigconf in pairs(sigcollect.conf) do
            if v[sigtype] then
                deal_one_filter(hmac, mac, v[sigtype], sigconf)
            end
        end
        ::continue::
    end
end

local function filter_blacklist(value)
    if string.len(value) < 3 then
        return false
    end

    if cregex.match(value:lower(),sigcollect.blacklist) then
        return false
    end

    return true
end

local function mergeinfo(oss, types, maxcnt)
    local mm, macs = {}, {}
    local count = 0
    for mac, info in pairs(oss) do
        if info.macfrom ~= "lanhost" and (info.lasttime == info.firsttime or math.floor(info.lasttime/86400) ~= math.floor(os.time()/86400)) then
            goto continue
        end
        local tt ={mac = mac, macfrom = info.macfrom or {}, osid = info.decide_osid or info.cloud_osid or 0, iscloud = info.iscloud or 0, acc_type = info.acc_type or -1, acc_port = info.acc_port or -1, elink_type = info.cloud_elinktype or -1, active = info.active or 1, sigs = {}}
        for k,v in pairs(types) do
            local sigs = info.sigs or {}
            local value
            if sigs[k] and v then
                value = sigs[k]
            elseif info[k] and v then
                value = info[k]
            end
            if type(value) == "table" and #value > 0 then
                local data = {}
                for _,vv in pairs (value) do
                    if filter_blacklist(vv) then
                        table.insert(data,vv)
                    end
                end
                if #data > 0 then
                    table.insert(tt.sigs, {type = k, data = data})
                    count = count + #data
                end
            elseif type(value) == "string" then
                if filter_blacklist(value) then
                    table.insert(tt.sigs, {type = k, data = {value}})
                    count = count + 1
                end
            end
        end

        if #tt.sigs == 0 then
            goto continue
        end

        --check collect count
        if count >= maxcnt then
            break
        end

        table.insert(mm, tt)
        table.insert(macs, mac)
        ::continue::
    end
    return mm, macs
end

local function sigcollect_upload(t)
    -- hot_patch
    local ok, data = lcmd_run({subtype = "hot_sigcollect", action = "sigcollect_get", coll_type = sigcollect.coll_type})
    if ok and type(data) == "table" then
        sigcollect_send(data.data, data.coll_type, data.macs)
        return
    end

    local mm, macs, coll_type = {}, {}, {}
    local ok, oss = lcmd_run({subtype = "osinfo", action = "get_oss"})
    for k,v in pairs(sigcollect.coll_type) do
        coll_type[v] = true
    end

    if ok then
        mm, macs = mergeinfo(oss, coll_type, sigcollect.max_count)
    end

    sigcollect_send(mm, coll_type, macs)

    return
end

local function sigcollect_other()
    local _, mdns = lcmd_run({subtype = "mdns", action = "get_mdns"})
    local _, upnp = lcmd_run({subtype = "upnp", action = "get_upnp"})
    if type(mdns) == "table" then
        for k,v in pairs(mdns) do
            lcmd_run({subtype = "osinfo", action = "add_sig", table=true, key = "mdns", value = v, mac = k, from = "mdns"})
        end
    end
    if type(upnp) == "table" then
        for k,v in pairs(upnp) do
            lcmd_run({subtype = "osinfo", action = "add_sig", table=true, key = "upnp", value = v, mac = k, from = "upnp"})
        end
    end
end

local function sigcollect_new_dev()
    local _, oss = lcmd_run({subtype = "osinfo", action = "get_oss"})
    local coll_type = {}
    for k,v in pairs(sigcollect.coll_type) do
        coll_type[v] = true
    end
    if type(oss) == "table" then
        local tt = {}
        local time = os.time() or 0
        for k,v in pairs(oss) do
            local firsttime = v.firsttime or 0
            if not v.cloud_osid and v.active ~= 0 and firsttime < time and firsttime >= time - sigcollect.newdev_period then
                tt[k] = v
            end
        end
        local mm, macs = mergeinfo(tt, coll_type, sigcollect.max_count)
        sigcollect_send(mm, coll_type, macs)
    end
end

local function send_gwinfo()
    local _, devinfo = lcmd_run({type = "capi", action = "get_devinfo"})
    if type(devinfo) ~= "table" then
        devinfo = {}
    end

    local info = {
        type = "showmacs_error",
        dmfr = devinfo.Manufacturer or "",
        dswver = devinfo.SWVersion or "",
        dhwver = devinfo.HDVersion or "",
        dmod = devinfo.ProductClass or "",
        cpuclass = devinfo.CPUClass or "",
        devtype = devinfo.DevType or "",
    }
    log.info("send brctl showmacs error, ", cjson.encode(info))
    lcmd_run{subtype = "__oper_data", action = "add", data = info}
end

local function brctl_showmacs(t)
    local all = {}
    local bridge_name = t.iface or sigcollect.briface
    local path = "/sys/class/net/" .. bridge_name .. "/brforward"
    local f = io.open(path, "rb")
    if f then
        local content = f:read("a")
        f:close()
        if content then
            local blocklen = 16
            local i = 1
            local j = i + blocklen - 1
            while j <= #content do
                local block = string.sub(content, i, j)
                local mac_addr, port_no, is_local, ageing_timer, port_hi, pad,unused = string.unpack("c6BBIBBH", block)
                mac_addr = mystring.data2hex(mac_addr)
                mac_addr = myip.mac_check("", mac_addr)
                port_no = tostring(port_no)
                is_local = (is_local > 0) and "yes" or "no"
                ageing_timer = string.format("%.2f", ageing_timer / 100)
                if mac_addr and port_no and string.match(is_local, "no") and ageing_timer then
                    table.insert(all, {port = port_no, mac = mac_addr, islocal = is_local, ageingtime = ageing_timer})
                end
                i = i + blocklen
                j = i + blocklen - 1
            end
        end
    end
    return all
end

local function sigcollect_brmacs(msg)
    local res = brctl_showmacs({})
    if not res then
        if not sigcollect.send_brshowerr  then
            send_gwinfo()
            sigcollect.send_brshowerr = true
            lcmd_run{type = "sys", action = "save_conf_change"}
        end
        timer.del(sigcollect.brmacs_name)
        return
    end
    for k,v in pairs(res) do
        lcmd_run({subtype = "osinfo", action = "add", key = "mac", value = v.mac, mac = v.mac, from = "brctl"})
    end
end

local function write(t)
    if t.period and tonumber(t.period) ~= sigcollect.period then
        sigcollect.period = tonumber(t.period)
        timer.mod(sigcollect.timer_name, sigcollect.period, 0, sigcollect_upload)
    end

    if t.coll_type and type(t.coll_type) == "table" then
        sigcollect.coll_type = t.coll_type
    end

    if t.max_count and t.max_count ~= sigcollect.max_count then
        sigcollect.max_count = t.max_count
    end

    if t.conf and type(t.conf) == "table" then
        sigcollect.conf = t.conf
    end

    if t.maconf and type(t.maconf) == "table" then
        sigcollect.maconf = t.maconf
    end

    if t.host_blacklist and type(t.host_blacklist) == "table" then
        sigcollect.host_blacklist = t.host_blacklist
    end

    if t.other_period and tonumber(t.other_period) ~= sigcollect.other_period then
        sigcollect.other_period = tonumber(t.other_period)
        -- disabled mdns/upnp poll
    end

    if t.newdev_period and tonumber(t.newdev_period) ~= sigcollect.newdev_period then
        sigcollect.newdev_period = tonumber(t.newdev_period)
        timer.mod(sigcollect.send_newdev_name, sigcollect.newdev_period, 0, sigcollect_new_dev)
    end

    if t.addr and type(t.addr) == "table" then
        sigcollect.addr = t.addr
    end

    if type(t.briface) == "string" then
        sigcollect.briface = t.briface
    end

    if t.brmacs_period and tonumber(t.brmacs_period) ~= sigcollect.brmacs_period then
        sigcollect.brmacs_period = tonumber(t.brmacs_period)
        timer.mod(sigcollect.brmacs_name, sigcollect.brmacs_period, 0, sigcollect_brmacs)
    end

    if type(t.send_brshowerr) == "boolean" and t.send_brshowerr ~= sigcollect.send_brshowerr then
        sigcollect.send_brshowerr = t.send_brshowerr
    end

    if type(t.enable) == "boolean" and t.enable ~= sigcollect.enable then
        sigcollect.enable = t.enable
    end
end

function collect_conf_save()
    return { type = sigcollect.subtype, action = "write", send_brshowerr = sigcollect.send_brshowerr}
end

function sigcollect.postinit()
    sigcollect.sindex = actor.subscribe("HTTP", collect_http)
    -- disabled mdns/upnp poll
    timer.mod(sigcollect.send_newdev_name, sigcollect.newdev_period, 0, sigcollect_new_dev)
    timer.mod(sigcollect.brmacs_name, sigcollect.brmacs_period, 0, sigcollect_brmacs)
end

function sigcollect.finish()
    if sigcollect.sindex then
        actor.unsubscribe("HTTP", sigcollect.sindex)
    end
end

actor.action_set(sigcollect.subtype, "read", function () return {period = sigcollect.period, max_count = sigcollect.max_count, conf = sigcollect.conf, other_period = sigcollect.other_period, newdev_period = sigcollect.newdev_period, addr = sigcollect.addr, maconf = sigcollect.maconf, briface = sigcollect.briface, brmacs_period = sigcollect.brmacs_period, send_brshowerr = sigcollect.send_brshowerr, enable = sigcollect.enable, host_blacklist = sigcollect.host_blacklist} end, "read period and other conf")
actor.action_set(sigcollect.subtype, "stat", function () return {all_count = sigcollect.all_count, all_len = sigcollect.all_len} end, "read stat count")
actor.action_set(sigcollect.subtype, "write", write, 'set collect coll_type, coll_type default {"term_ua","term_uri","hostname","elink","mdns","upnp"}')
actor.action_set(sigcollect.subtype, "send", sigcollect_upload, "send msg to server")
actor.action_set(sigcollect.subtype, "brctl_showmacs", brctl_showmacs, "brctl showmacs, iface default br0 {iface = string}")
actor.action_set(sigcollect.subtype, "show_conf_save", collect_conf_save, "save collect conf to local file")

return sigcollect
]=], "@sigcollect.lua"))

package.preload["dns"] = assert((loadstring or load)([=[
local actor = require("luactor")
local cjson = require("cjson")
local myip = require("myip")

local dns = {
    type = "dns",
    subtype = "dns",
    help = "get dns from pcap",
    upload_type = "dns_info_v2",
    period = 0,
    all_count = 0,
    all_len = 0,
    pub_cnt = 0,
    sindex = nil,
}

local function dns_get_queries(sbytes, offset, len)
    local tt = {}
    local pos = 0
    while pos < (len-offset) do
        section = string.byte(sbytes, pos+offset)
        if section == 0 then
            break
        end
        table.insert(tt, string.sub(sbytes, pos+offset+1, pos+offset+section))
        pos = pos + section + 1
    end

    local domain = table.concat(tt, '.')
    local qtype, qclass = string.unpack(">HH", sbytes, offset+pos+1)
    return domain, qtype, qclass, pos+5
end

local function dns_get_ips(sbytes, dnstable)
    local ips = {}
    local maxttl = 0
    for i = 1, dnstable.answersNum do
        local _, atype, aclass, ttl, datalen = string.unpack(">HHHI4H", sbytes, dnstable.offset)
        if atype == 1 and aclass == 1 and datalen == 4 then
            local one = string.unpack(">c4", sbytes, dnstable.offset+12)
            one = myip.inet_ntoa(one)
            table.insert(ips, one)
            if ttl and ttl > maxttl then
                maxttl = ttl
            end
        end
        dnstable.offset = dnstable.offset + 12 + datalen
    end
    return ips, maxttl
end

local function dns_get_one(sbytes, dnstable)
    if dnstable.flsgs>>15 ~= 1 or dnstable.flsgs&0x0f ~= 0 or dnstable.answersNum == 0 then
        return
    end

    local ips, maxttl = dns_get_ips(sbytes, dnstable)

    -- add appid
    local _, ruleid = lcmd_run({action = "match", subtype = "appsig_bin", stype = "domain", value = dnstable.domain})
    local _, desc = lcmd_run({action = "get_desc", subtype = "appsig_bin", ruleid = ruleid})
    dnstable.appid = (type(desc) == "table" and desc.appid) or 0
    local tt = {
        type = dns.upload_type,
        mac = dnstable.mac,
        user_ip = dnstable.user_ip,
        server_ip = dnstable.server_ip,
        domain = dnstable.domain,
        ip = table.concat(ips, ",")
    }
    actor.publish({msgtype = "DNS", dnstable = dnstable, maxttl = maxttl, ips = table.concat(ips, ",")})
    dns.pub_cnt = dns.pub_cnt +1
    if dns.period > 0 then
        lcmd_run({subtype = "__svr_data", action = "add_json", data = tt})
        dns.all_count = dns.all_count + 1
        dns.all_len = dns.all_len + string.len(cjson.encode(tt))
    end
end

local function dns_get(msg)
    local pcap_tables = msg.pcap_tables
    if type(pcap_tables) ~= "table" or pcap_tables.l7_len <= 0 or pcap_tables.sport ~= 53 or (pcap_tables.proto ~= 17 and pcap_tables.proto ~= 6) then
        return
    end
    
    local sbytes = pcap_tables.data
    local offset = pcap_tables.offset
    if pcap_tables.proto == 6 then
        local dlen = string.unpack(">H", sbytes, offset)
        if dlen > pcap_tables.l7_len then
            -- at present, we don't support handle one dns response in several packets
            return
        end
        offset = offset + 2
    end
    local dnsdata = {
        mac = pcap_tables.mac,
        user_ip = pcap_tables.dip,
        server_ip = pcap_tables.sip,
        offset = offset,
        sport = pcap_tables.sport,
        dport = pcap_tables.dport,
        timestamp = pcap_tables.timestamp,
    }
    local len = sbytes:len()
    dnsdata.transActionId, dnsdata.flsgs, dnsdata.questionsNum, dnsdata.answersNum = string.unpack(">HHHH", sbytes, dnsdata.offset)
    dnsdata.offset = dnsdata.offset + 12
    dnsdata.domain, dnsdata.qtype, dnsdata.qclass, qoffset = dns_get_queries(sbytes, dnsdata.offset, len)
    dnsdata.offset = dnsdata.offset + qoffset
    
    if dnsdata.questionsNum ~= 1 or dnsdata.qtype ~= 1 or dnsdata.qclass ~= 1 then
        return
    end
    dns_get_one(sbytes, dnsdata)
end

local function write(t)
    if type(t.period) == "number" and t.period ~= dns.period then
        dns.period = t.period
    end
end

function dns.postinit()
    dns.sindex = actor.subscribe("PCAP", dns_get)
end

function dns.finish()
    if dns.sindex then
        actor.unsubscribe("PCAP", dns.sindex)
    end
end

actor.action_set(dns.subtype, "read", function () return {period = dns.period} end, "read dns configs")
actor.action_set(dns.subtype, "write", write, "set dns period, period = 0 means close dns module")
actor.action_set(dns.subtype, "stat", function () return {all_len = dns.all_len, all_count = dns.all_count, pub_cnt = dns.pub_cnt} end, "read dns stat ")
return dns
]=], "@dns.lua"))

package.preload["httpdns"] = assert((loadstring or load)([=[

local actor = require("luactor")
local cjson = require("cjson")
local log = require("log")
local timer = require("timer")
local myip = require("myip")
local mystring = require("mystring")
local ccrypto = require("c.crypto")


local httpdns = {
    type="httpdns",
    subtype="httpdns",
    help="http dns parse",

    enable = true,

    upload_type = "httpdns_data",
    upload_enable = false,


    filter = "tcp port 80 and net 203.107.1.0/24",

    timer_name = "httpdns_expired_check",
    timeout = 10,

    list = {},
    listmax = 20,
    listcount = 0,
    asmax = 2000,
    sindex = nil,

    pub_count = 0,

    cencoding_err_count = 0,
    json_err_count = 0,
}




local chunk_status = {
    CHUNK_SIZE = 1,
    SIZE_CR = 2,
    SIZE_LF = 3,
    CHUNK_CONTENT = 4,
    CHUNK_CONTENT_CR = 5,
    CHUNK_CONTENT_LF = 6,
}

local function terminator_found(data, start_offset)
    local offset = string.find(data, "\r\n\r\n", start_offset)
    return offset
end

local function get_one_line(data, pos)
    local spos, epos = string.find(data, "\r\n", pos)
    if not spos then
        return string.sub(data, pos), nil
    elseif spos == pos then
        return "", nil
    end
    return string.sub(data, pos, spos - 1), epos + 1
end

local function parse_http_resp_header(data)
    local header_table = {}
    local header_key, soffset, eoffset, header_value = nil, nil, nil, nil
    local line, next_pos = get_one_line(data, 1)
    _, header_table.code = mystring.split(line, " ")
    while next_pos do
        line, next_pos = get_one_line(data, next_pos)
        if #line > 0 then
            soffset, eoffset = string.find(line, ": ")
            if soffset and soffset > 1 then
                header_key = string.sub(line, 1, soffset - 1)
                header_value = string.sub(line, eoffset + 1)
                header_table[header_key] = header_value
            end
        end
    end
    return header_table
end

local function parse_resp_header_attr(item)
    if item.header_attr["Transfer-Encoding"] then
        if item.header_attr["Transfer-Encoding"] ~= "chunked" then
            return "unknown Transfer-Encoding: "..item.header_attr["Transfer-Encoding"]
        end
        item.chunked = true
    elseif item.header_attr["Content-Length"] then
        item.clen = tonumber(item.header_attr["Content-Length"])
        if not item.clen then
            return "unknown Content-Length: "..item.header_attr["Content-Length"]
        end
    else
        return "unknown len"
    end

    if item.header_attr["Content-Encoding"] then
        item.cencoding = item.header_attr["Content-Encoding"]
    end
end

local function parse_chunk(item)
    if not item.chunkinfo then
        item.chunkinfo = {
            loffset = item.body_offset,
            status = chunk_status.CHUNK_SIZE,
            size = 0,
            consume = 0,
        }
    end

    ::parse_size::
    if item.chunkinfo.status == chunk_status.CHUNK_SIZE then
        local spos, epos = string.find(item.buf, "\r", item.chunkinfo.loffset)
        if not spos then
            -- do nothing, no enough data
            return nil
        elseif spos == item.chunkinfo.loffset then
            return "chunk size loss"
        else
            local sizestr = string.sub(item.buf, item.chunkinfo.loffset, spos - 1)
            local size = tonumber(sizestr, 16)
            if not size then
                return "chunk size invalid"
            elseif size == 0 then
                item.body_done = true
                return nil
            end
            item.chunkinfo.loffset = spos
            item.chunkinfo.status = chunk_status.SIZE_CR
            item.chunkinfo.size = size
        end
    end
    if item.chunkinfo.status == chunk_status.SIZE_CR then
        if #item.buf >= item.chunkinfo.loffset then
            item.chunkinfo.loffset = item.chunkinfo.loffset + 1
            item.chunkinfo.status = chunk_status.SIZE_LF
        end
    end
    if item.chunkinfo.status == chunk_status.SIZE_LF then
        if #item.buf >= item.chunkinfo.loffset then
            item.chunkinfo.loffset = item.chunkinfo.loffset + 1
            item.chunkinfo.status = chunk_status.CHUNK_CONTENT
        end
    end
    if item.chunkinfo.status == chunk_status.CHUNK_CONTENT then
        local chunk_content_end_offset = item.chunkinfo.loffset + item.chunkinfo.size - 1 
        if #item.buf >= chunk_content_end_offset then
            item.bcontent = item.bcontent..string.sub(item.buf, item.chunkinfo.loffset, chunk_content_end_offset)
            item.chunkinfo.consume = item.chunkinfo.size
            item.chunkinfo.loffset = chunk_content_end_offset + 1 
            item.chunkinfo.status = chunk_status.CHUNK_CONTENT_CR
        elseif #item.buf >= item.chunkinfo.loffset then
            item.bcontent = item.bcontent..string.sub(item.buf, item.chunkinfo.loffset, #item.buf)
            item.chunkinfo.consume = #item.buf - item.chunkinfo.loffset + 1
        end
    end
    if item.chunkinfo.status == chunk_status.CHUNK_CONTENT_CR then
        if #item.buf >= item.chunkinfo.loffset then
            item.chunkinfo.loffset = item.chunkinfo.loffset + 1
            item.chunkinfo.status = chunk_status.CHUNK_CONTENT_LF
        end
    end
    if item.chunkinfo.status == chunk_status.CHUNK_CONTENT_LF then
        if #item.buf >= item.chunkinfo.loffset then
            item.chunkinfo.loffset = item.chunkinfo.loffset + 1
            item.chunkinfo.status = chunk_status.CHUNK_SIZE
            item.chunkinfo.size = 0
            item.chunkinfo.consume = 0
            if #item.buf >= item.chunkinfo.loffset then
                goto parse_size 
            end
        end
    end
end

local function parse_body(item)
    if item.body_offset > #item.buf then
        return
    end

    if item.chunked then
        return parse_chunk(item)
    end

    local body_end_offset = item.body_offset + item.clen - 1
    if #item.buf >= body_end_offset then
        item.body_done = true
        item.bcontent = string.sub(item.buf, item.body_offset, body_end_offset)
    end
end

local function http_new_resp(ht, key)
    if httpdns.listcount >= httpdns.listmax then
        return
    end

    if string.find(ht.data, "^HTTP/", ht.offset) ~= ht.offset then
        -- not first pkt
        return
    end

    local item = {
        mac = ht.mac,
        sip = ht.sip,
        dip = ht.dip,
        sport = ht.sport,
        dport = ht.dport,
        buf = string.sub(ht.data, ht.offset),
        bcontent = "",
    }
    item.ts_sec = math.modf(ht.timestamp)
    item.ts_usec = math.ceil((ht.timestamp - item.ts_sec) * 1000000)
    item.header_terminator_offset = terminator_found(item.buf, 1)

    httpdns.list[key] = item
    httpdns.listcount = httpdns.listcount + 1

    return item
end

local function assemble_data(item, ht)
    local start_offset = 1
    if #item.buf >= 3 then
        start_offset = #item.buf - 3 + 1
    end
    -- here just assemble, ignore abnormal
    item.buf = item.buf..string.sub(ht.data, ht.offset)
    if not item.header_terminator_offset then
        item.header_terminator_offset = terminator_found(item.buf, start_offset)
    end
end

local function http_deal(key)
    local item = httpdns.list[key]
    httpdns.list[key] = nil
    httpdns.listcount = httpdns.listcount - 1

    if item.err or not item.body_done then
        return
    end

    local content
    if item.cencoding then
        if item.cencoding == "gzip" then
            content = ccrypto.gunzip(item.bcontent)
        else
            -- "deflate", "br"
            httpdns.cencoding_err_count = httpdns.cencoding_err_count + 1 
        end
    else
        content = item.bcontent
    end
    if not content then
        return
    end
    -- log.info("[httpdns content]", content)

    local dnsinfo = cjson.decode(content)
    if not dnsinfo then
        httpdns.json_err_count = httpdns.json_err_count + 1
        return
    end

    if type(dnsinfo.dns) ~= "table" or #dnsinfo.dns <= 0 then
        return
    end
    for _, v in ipairs(dnsinfo.dns) do
        if type(v.host) == "string" and type(v.ips) == "table" and #v.ips > 0 and myip.is_ipstring(v.ips[1]) then
            local pubinfo = {
                mac = item.mac,
                domain = v.host,
                user_ip = item.dip,
                server_ip = item.sip,
                sport = item.sport,
                dport = item.dport,
                timestamp = tostring(item.ts_sec),
                ips = table.concat(v.ips, ","),
            }
            local _, ruleid = lcmd_run({action = "match", subtype = "appsig_bin", stype = "domain", value = v.host})
            local _, desc = lcmd_run({action = "get_desc", subtype = "appsig_bin", ruleid = ruleid})
            pubinfo.appid = desc and desc.appid or 0
            -- log.info("[httpdns]", cjson.encode(pubinfo))
            actor.publish({msgtype = "DNS", dnstable = pubinfo, maxttl = v.ttl or v.origin_ttl, ips = pubinfo.ips})
            httpdns.pub_count = httpdns.pub_count + 1

            if httpdns.upload_enable then
                local tt = {
                    type = httpdns.upload_type,
                    mac = item.mac,
                    user_ip = item.dip,
                    server_ip = item.sip,
                    domain = v.host,
                    ip = table.concat(v.ips, ",")
                }
                lcmd_run({subtype = "__svr_data", action = "add_json", data = tt})
            end
        end
    end
end

local function is_target_ip(ip)
    if not httpdns.fips or #httpdns.fips == 0 then
        return true
    end

    for _, v in ipairs(httpdns.fips) do
        if myip.ip_is_in_subnet(ip, v) then
            return true
        end
    end

    return false
end

local function reload_filter_ip()
    local t = {}
    for v in string.gmatch(httpdns.filter, "net%s+([%d%./]+)") do
        table.insert(t, v)
    end
    for v in string.gmatch(httpdns.filter, "host%s+([%d%.]+)") do
        table.insert(t, v)
    end
    httpdns.fips = t
end

local function pkt_handle(msg)
    if not httpdns.enable then
        return
    end
    local pt = msg.pcap_tables
    if pt.proto ~= 6 or pt.sport ~= 80 or not is_target_ip(pt.sip) then
        return
    end
    if pt.l7_len <= 0 then
        return
    end

    local ht = {
        mac = pt.mac,
        sip = pt.sip,
        dip = pt.dip,
        sport = pt.sport,
        dport = pt.dport,
        data = pt.data,
        offset = pt.offset,
        timestamp = pt.timestamp,
    }

    local key = string.format("%s:%d-%s:%d", ht.sip, ht.sport, ht.dip, ht.dport)
    local item = httpdns.list[key]
    if not item then
        item = http_new_resp(ht, key)
        if not item then
            return
        end
    else
        assemble_data(item, ht)
    end

    if not item.header_attr and item.header_terminator_offset then
        local header = string.sub(item.buf, 1, item.header_terminator_offset + 3)
        item.header_attr = parse_http_resp_header(header)
        item.err = parse_resp_header_attr(item)
        if not item.err then
            item.body_offset = item.header_terminator_offset + 4
        end
    end
    if item.body_offset then
        item.err = parse_body(item)
    end

    if item.err or item.body_done or #item.buf >= httpdns.asmax then
        http_deal(key)
    end
end

local function http_expired_check()
    local now = os.time()
    for k, v in pairs(httpdns.list) do
        if now <= v.ts_sec + httpdns.timeout then
            v.err = "timeout"
            http_deal(k)
        end
    end
end

local function stat()
    return {
        enable = httpdns.enable,
        filter = httpdns.filter,
        listmax = httpdns.listmax,
        listcount = httpdns.listcount,
        asmax = httpdns.asmax,
        pub_count = httpdns.pub_count,
        upload_enable = httpdns.upload_enable,
        cencoding_err_count = httpdns.cencoding_err_count,
        json_err_count = httpdns.json_err_count,
    }
end

local function set_pcap_filter(enable)
    if enable then
        reload_filter_ip()
        lcmd_run({ type = "pcap_dump", action = "dynfilter_set", keyname = httpdns.type, filter = httpdns.filter })
    else
        lcmd_run({ type = "pcap_dump", action = "dynfilter_unset", keyname = httpdns.type })
    end
end

local function write(t)
    if type(t.enable) == "boolean" and t.enable ~= httpdns.enable then
        httpdns.enable = t.enable
        set_pcap_filter(httpdns.enable)
    end
    if type(t.upload_enable) == "boolean" and t.upload_enable ~= httpdns.upload_enable then
        httpdns.upload_enable = t.upload_enable
    end
    if type(t.filter) == "string" and t.filter ~= httpdns.filter then
        httpdns.filter = t.filter
        set_pcap_filter(httpdns.enable)
    end
end

function httpdns.finish()
    if httpdns.enable then
        set_pcap_filter(false)
    end

    if httpdns.sindex then
        actor.unsubscribe("PCAP", httpdns.sindex)
    end

    timer.del(httpdns.timer_name)
end

function httpdns.postinit()
    if httpdns.enable then
        set_pcap_filter(true)
    end

    httpdns.sindex = actor.subscribe("PCAP", pkt_handle)

    timer.mod(httpdns.timer_name, httpdns.timeout, 0, http_expired_check)

    actor.action_set(httpdns.subtype, "stat", stat, "stat")
    actor.action_set(httpdns.subtype, "write", write, "write conf, { enable = BOOLEAN , upload_enable = BOOLEAN }")
end

return httpdns

]=], "@httpdns.lua"))

package.preload["quic"] = assert((loadstring or load)([=[
local cjson = require("cjson")
local actor = require("luactor")
local log = require("log")
local myutil = require("myutil")
local mystring = require("mystring")
local ccrypto = require("c.crypto")

local quic = {
    type = "quic",
    subtype = "quic",
    help = "get quic from PCAP and send to server",

    upload_type = "https_domain",
    upload_mode = "none", -- "none", "svrdata", "operdata", "all"

    period = 5,
    sindex = nil,

    pub_count = 0,
    all_count = 0,
    all_len = 0,

    filter = "udp port 443",
}


local function get_quic_varint(data, offset)
    -- variable-length integer (https://www.rfc-editor.org/rfc/rfc9000.html#name-variable-length-integer-enc)
    local first_byte = string.byte(data, offset)
    local two_msb = first_byte >> 6
    local length, value = nil, nil
    if two_msb == 0 then
        length = 1
        value = first_byte & 0x3F
    elseif two_msb == 1 then
        length = 2
        value = string.unpack(">H", string.sub(data, offset, offset + 1))
        value = value & 0x3FFF
    elseif two_msb == 2 then
        length = 4
        value = string.unpack(">I", string.sub(data, offset, offset + 3))
        value = value & 0x3FFFFFFF
    elseif two_msb == 3 then
        length = 8
        -- in case that ">I8" may overflow, so get real str first and then unpack
        local real_str = string.char(first_byte & 0x3F)..string.sub(data, offset + 1, offset + 7)
        value = string.unpack(">I8", real_str)
    else
        -- impossible
    end
    return length, value
end

local function generate_hkdf_label(length, label, context)
    -- HKDF-Expand-Label and HkdfLabel (https://datatracker.ietf.org/doc/html/rfc8446#section-7.1)
    local len_bytes = string.pack(">H", length)
    local real_label = "tls13 "..label
    local label_bytes = string.pack("B", #real_label)..real_label
    local context_bytes = string.pack("B", #context)..context
    return len_bytes..label_bytes..context_bytes
end

local function adjust_packet_number(max_pkt_num, pkt_num, n)
    local k = max_pkt_num + 1 -- max_pkt_num == G_MAXUINT64 ? max_pkt_num : max_pkt_num + 1
    local u = k & ~((1 << n) - 1)
    local a = u | pkt_num
    local b = (u + (1 << n)) | pkt_num
    local a1 = k < a and a - k or k - a
    local b1 = k < b and b - k or k - b
    return (a1 < b1 and a or b)
end

local function extractSniWithQUICCrypto(chlo_data)
    if string.sub(chlo_data, 1, 4) ~= "CHLO" then
        -- Unexpected handshake message
        return
    end

    local pos = 5
    local tagnum = string.unpack("<H", string.sub(chlo_data, pos, pos + 1))
    -- skip Tag Number
    pos = pos + 2
    -- skip Padding
    pos = pos + 2

    local tagsInOrder = {}
    local tagsOffsetEnd = {}
    for i = 1,tagnum,1 do
        local tag_type = string.sub(chlo_data, pos, pos + 3)
        pos = pos + 4
        if string.byte(tag_type, 4, 4) == 0x00 then
            tag_type = string.sub(tag_type, 1, 3)
        end
        local tag_offset_end = string.unpack("<I", string.sub(chlo_data, pos, pos + 3))
        pos = pos + 4
        table.insert(tagsInOrder, tag_type)
        tagsOffsetEnd[tag_type] = tag_offset_end
    end

    local vdata = string.sub(chlo_data, pos)
    for i, tag_type in ipairs(tagsInOrder) do
        if tag_type == "SNI" then
            local pos_start = 1
            if i > 1 then
                pos_start = tagsOffsetEnd[tagsInOrder[i-1]] + 1
            end
            local sni = string.sub(vdata, pos_start, tagsOffsetEnd[tag_type])
            return sni
        end
    end
    return
end

local function extractSniWithTLS(data)
    -- the format of the ClientHello is described in https://datatracker.ietf.org/doc/html/rfc8446
    --[[******************************* TLS Handshake Format ********************************
    * handshake-type(1byte) + length(3bytes)
    * client-hello, version(2bytes) + random(32bytes) + sessionid(1byte len + sessionid) + cipher(2bytes len + cipher) + compress(1byte len + compress)
    * extension len(2bytes)
    * extension, type(2bytes) + length(2bytes)
    * servname ext, length(2bytes) + type(1byte) + len(2bytes) + real server name
    ************************************************************************************--]]
    local hand_type = string.byte(data, 1)
    if hand_type ~= 0x01 then
        -- not Client Hello
        return
    end

    local data_len = #data
    local pos = 1
    local session_len, next_pos, cipher_len, compress_len, ext_all_len, ext_type, ext_len = 0, 0, 0, 0, 0, 0, 0

    -- get skip session ID len
    -- len(handshake-type + length + client-hello + version + random) == 38
    session_len, next_pos = string.unpack(">B", data, pos + 38)
    if data_len < next_pos + session_len + 2 - 1 then
        return nil
    end

    -- get skip cipher len and skip session ID
    cipher_len, next_pos = string.unpack(">H", data, next_pos + session_len)
    if data_len < next_pos + cipher_len + 1 - 1 then
        return nil
    end

    -- get skip compress len and skip cipher
    compress_len, next_pos = string.unpack(">B", data, next_pos + cipher_len)
    if data_len < next_pos + compress_len + 2 - 1 then
        return nil
    end

    -- get ext_all len and skip compress
    ext_all_len, next_pos = string.unpack(">H", data, next_pos + compress_len)

    -- find svrname
    local len = 0
    local svrname
    while len < ext_all_len do
        ext_type, ext_len, next_pos = string.unpack(">HH", data, next_pos + ext_len)
        if ext_type == 0 then
            local svrname_list_length, svrname_type, svrname_length, next_pos = string.unpack(">HBH", data, next_pos)
            if len + 4 + 5 + svrname_length > ext_all_len then
                return nil
            end
            svrname = string.unpack(">c"..svrname_length, data, next_pos)
            return svrname
        end
        len = len + 4 + ext_len
    end
    return
end

local function get_full_crypto_data(payload)
    -- The payload of an Initial packet includes a CRYPTO frame (or frames) containing a cryptographic handshake message, ACK frames, or both.
    -- PING, PADDING, and CONNECTION_CLOSE frames of type 0x1c are also permitted.
    -- See <https://datatracker.ietf.org/doc/html/rfc9000#section-17.2.2>
    local datarr = {}
    local payload_len = #payload
    local pos = 1
    while pos <= payload_len do
        local len_frame_type, frame_type = get_quic_varint(payload, pos)
        pos = pos + len_frame_type
        if frame_type == 0x00 or frame_type == 0x01 then
            -- PADDING or PING
        elseif frame_type == 0x02 or frame_type == 0x03 then
            -- ACK
            local len_largest_acked, largest_acked = get_quic_varint(payload, pos)
            pos = pos + len_largest_acked
            local len_ack_delay, ack_delay = get_quic_varint(payload, pos)
            pos = pos + len_ack_delay
            local len_ack_range_count, ack_range_count = get_quic_varint(payload, pos)
            pos = pos + len_ack_range_count
            local len_first_ack_range, first_ack_range = get_quic_varint(payload, pos)
            pos = pos + len_first_ack_range
            for i=1,ack_range_count,1 do
                local len_gap, gap = get_quic_varint(payload, pos)
                pos = pos + len_gap
                local len_range_length, range_length = get_quic_varint(payload, pos)
                pos = pos + len_range_length
            end
            if frame_type == 0x03 then
                local len_ect0_count, ect0_count = get_quic_varint(payload, pos)
                pos = pos + len_ect0_count
                local len_ect1_count, ect1_count = get_quic_varint(payload, pos)
                pos = pos + len_ect1_count
                local len_ecn_ce_count, ecn_ce_count = get_quic_varint(payload, pos)
                pos = pos + len_ecn_ce_count
            end
        elseif frame_type == 0x06 then
            -- CRYPTO
            local len_offset, offset = get_quic_varint(payload, pos)
            pos = pos + len_offset
            local len_length, length = get_quic_varint(payload, pos)
            pos = pos + len_length
            local one_piece = string.sub(payload, pos, pos + length - 1)
            pos = pos + length
            table.insert(datarr, { offset = offset, data = one_piece })
        elseif frame_type == 0x1c then
            -- CONNECTION_CLOSE
            local len_errcode, errcode = get_quic_varint(payload, pos)
            pos = pos + len_errcode
            local len_err_frame_type, err_frame_type = get_quic_varint(payload, pos)
            pos = pos + len_err_frame_type
            local len_reason_phrase_length, reason_phrase_length = get_quic_varint(payload, pos)
            pos = pos + len_reason_phrase_length
            -- skip reason_phrase
            pos = pos + reason_phrase_length
        else
            -- spurious
            return
        end
    end
    if #datarr <= 0 then
        -- no CRYPTO
        return
    end
    table.sort(datarr, function(a, b)
        return a.offset < b.offset
    end)
    local crypto_data = ""
    for _, v in ipairs(datarr) do
        crypto_data = crypto_data..v.data
    end
    return crypto_data
end

local function extractCryptoStreamData(payload, version)
    local crypto_data

    if version == "Q043" or version == "Q046" then
        -- iterate over the payload and skip all non-CRYPTO-stream frames
        local counter = 1

        -- skip over any zero-bytes at the start of the payload as they indicate padding
        while string.byte(payload, counter, counter) == 0x00 do
            counter = counter + 1
        end

        local first_nonzero_payload_byte = string.byte(payload, counter, counter)
        local fnz_payload_byte_bit3 = ((first_nonzero_payload_byte & 0x20) ~= 0)

        if (first_nonzero_payload_byte & 0x9f) ~= 0x80 then
            -- Unexpected frame
            -- we just care the first Client Hello
            return
        end
        if string.byte(payload, counter + 1, counter + 1) ~= 0x01 then
            -- Unexpected stream ID
            return
        end
        counter = counter + 2
        if fnz_payload_byte_bit3 then
            -- indicates that a Data Length(16 bit) is present in the STREAM header
            local stream_data_length = string.unpack(">H", string.sub(payload, counter, counter + 1))
            crypto_data = string.sub(payload, counter + 2, counter + 2 + stream_data_length - 1)
        else
            -- indicates that the STREAM frame extends to the end of the Packet
            crypto_data = string.sub(payload, counter + 2)
        end
    elseif version == "Q050" or version == "T051" then
        -- See <https://datatracker.ietf.org/doc/html/rfc9000#section-19> but with one change: the PING frame uses type 0x07 instead of 0x01.
        return
    elseif version == string.char(0xff, 0x00, 0x00, 0x1d) then
        -- See <https://datatracker.ietf.org/doc/html/draft-ietf-quic-transport-29#section-19>.
        crypto_data = get_full_crypto_data(payload)
    elseif version == string.char(0x00, 0x00, 0x00, 0x01) then
        -- See <https://datatracker.ietf.org/doc/html/rfc9000#section-19>.
        crypto_data = get_full_crypto_data(payload)
    else
        -- Unexpected version
        return
    end

    return crypto_data
end

local function initialDecrypt(data, initial_salt, dcid)
    -- To decrypt the packet using the initial_salt, follow the IETF specification in the Packet Protection Section of RFC 9001: https://datatracker.ietf.org/doc/html/rfc9001#section-5

    -- also refer https://datatracker.ietf.org/doc/html/draft-ietf-quic-transport-22#section-17.2.2, https://datatracker.ietf.org/doc/html/rfc9001#appendix-A.2
    -- type(1 byte) + version(4) + DCIL(1) + DCID + SCIL(1) + SCID + TOKEN_L(<=8) + TOKEN + LENGTH(<=8) + Packet_Numer(<=4) + Protected_PAYLOAD + Authentication_Tag(16 bytes)
    -- Protected_PAYLOAD:  [Protected Payload (1/2/3)] + Sampled part of Protected Payload (16) + Protected Payload Remainder (*)
    -- LENGTH = len(Packet_Numer) + len(Protected_PAYLOAD) + len(Authentication_Tag)
    local scid_len_offset = 1 + 4 + 1 + #dcid + 1
    local scid_len = string.byte(data, scid_len_offset)
    local token_len_offset = scid_len_offset + scid_len + 1
    local len_token_len, token_len = get_quic_varint(data, token_len_offset)
    local token_offset = token_len_offset + len_token_len
    local token = string.sub(data, token_offset, token_offset + token_len - 1)
    local payload_len_offset = token_offset + token_len
    local len_length, length = get_quic_varint(data, payload_len_offset)
    local packet_number_offset = payload_len_offset + len_length
    local smaple_offset = packet_number_offset + 4
    local sample = string.sub(data, smaple_offset, smaple_offset + 16 - 1)

    -- get the unmasked first byte and packet number
    local initial_secret = ccrypto.hkdf_extract("SHA256", initial_salt, dcid)
    if not initial_secret then
        return
    end
    local client_initial_secret = ccrypto.hkdf_expand("SHA256", initial_secret, generate_hkdf_label(32, "client in", ""), 32)
    if not client_initial_secret then
        return
    end
    local hp_key = ccrypto.hkdf_expand("SHA256", client_initial_secret, generate_hkdf_label(16, "quic hp", ""), 16)
    if not hp_key then
        return
    end
    local sample_cryp = ccrypto.encrypt(sample, hp_key, "ecb")
    local mask = string.sub(sample_cryp, 1, 5)
    local mask_uint8_arr = {}
    for i=1,#mask,1 do
        mask_uint8_arr[i] = string.byte(mask, i)
    end
    local packet0 = string.byte(data, 1)
    if (packet0 & 0x80) == 0x80 then
        -- Long header: 4 bits masked
        packet0 = packet0 ~ (mask_uint8_arr[1] & 0x0f);  -- ~ is XOR
    else
        -- Short header, should not happen
        return
    end
    local packet_number_len = (packet0 & 0x03) + 1
    local packet_number = 0
    for i=1,packet_number_len,1 do
        local one_byte_int = string.byte(data, packet_number_offset + i - 1)
        packet_number = packet_number | ((one_byte_int ~ mask_uint8_arr[1 + i]) << (8 * (packet_number_len - i)))
    end
    -- here the packet_number is not the full packet number(8 bytes), which need to calculate with the last stored packet number.
    -- we just care the first Initial packet, so assume 0 as the last stored packet number
    local full_packet_number = adjust_packet_number(0, packet_number, packet_number_len * 8)
    --if full_packet_number ~= 0 and full_packet_number ~= 1 then
    --    return
    --end

    -- get pp_key and nonce
    local pp_key = ccrypto.hkdf_expand("SHA256", client_initial_secret, generate_hkdf_label(16, "quic key", ""), 16)
    local pp_iv = ccrypto.hkdf_expand("SHA256", client_initial_secret, generate_hkdf_label(12, "quic iv", ""), 12)
    if not pp_key or not pp_iv then
        return
    end
    local nonce_uint8_arr = {}
    for i=1,#pp_iv,1 do
        nonce_uint8_arr[i] = string.byte(pp_iv, i)
    end
    for i=1,8,1 do
        local j = #nonce_uint8_arr - i + 1
        nonce_uint8_arr[j] = nonce_uint8_arr[j] ~ ((full_packet_number << 8 * (8 - i)) >> 56) -- here means (uint8_t )(full_packet_number >> 8 * (i-1))
    end
    local nonce = ""
    for i=1,#nonce_uint8_arr,1 do
        nonce = nonce..string.char(nonce_uint8_arr[i])
    end
    -- get real header, replace encrypted first byte and packet_number by plaintext
    local header_length = packet_number_offset + packet_number_len - 1
    local packet_number_bytes = string.sub(string.pack(">I", full_packet_number), 4 - packet_number_len + 1, 4)
    local real_header = string.char(packet0)..string.sub(data, 2, header_length - packet_number_len)..packet_number_bytes
    -- get payload and atag, header + payload + auth tag (16 bytes)
    local payload_offset = packet_number_offset + packet_number_len
    local payload_len = #data - header_length - 16
    local payload = string.sub(data, payload_offset, payload_offset + payload_len - 1)
    local atag = string.sub(data, #data - 16 + 1)

    -- decrypt the payload
    local plaintext, atag_r = ccrypto.gcm_decrypt(payload, pp_key, nonce, real_header)
    if atag ~= atag_r then
        -- authentication failed

        -- Some abnormal case: (Now we are not clear about details, which we need to read rfc for understanding.)
        --     About initial_secret, it seems that it is related with connection. It generates the initial_secret with DCID in the first Initial packet.
        --     For second (and later) Initial packet, if DCID is different, it also use the previous initial_secret, and do not generate it again.
        --
        --     But now we generate the initial_secret for every Initial packet, so many info will be wrong, and we can ignore them here.
        --     Since the SNI seems appear in the first Initial packet, so it should be ok for this behavior.
        return
    end

    return plaintext
end

local function version_to_string(version)
    if myutil.is_printable_string(version) then
        return version
    end
    return string.format("0x%s", mystring.data2hex(version))
end

local function get_sni(data)
    local first_byte = string.byte(data, 1, 1)
    local first_byte_bit1 = ((first_byte & 0x80) ~= 0)
    local first_byte_bit2 = ((first_byte & 0x40) ~= 0)
    local first_byte_bit3 = ((first_byte & 0x20) ~= 0)
    local first_byte_bit4 = ((first_byte & 0x10) ~= 0)
    local first_byte_bit5 = ((first_byte & 0x08) ~= 0)
    local first_byte_bit6 = ((first_byte & 0x04) ~= 0)
    local first_byte_bit7 = ((first_byte & 0x02) ~= 0)
    local first_byte_bit8 = ((first_byte & 0x01) ~= 0)

    -- Identifying the QUIC Version of a Packet
    local version
    if first_byte_bit1 then
        -- [quic: long header], [gquic Q046: long header]
        version = string.sub(data, 2, 5)
    elseif first_byte_bit5 and not first_byte_bit2 then
        -- [gquic Q043]
        if not first_byte_bit8 then
            -- packet without version
            return
        end
        version = string.sub(data, 10, 13)
    else
        -- [quic: short header]
        -- packet without version
        return
    end

    -- Extracting the CID
    local cid_len, cid = nil, nil
    if version == "Q043" then
        if not first_byte_bit5 then
            -- packet without CID
            return
        end
        cid_len = 8
        cid = string.sub(data, 2, 9)
    elseif version == "Q046" then
        if string.byte(data, 6, 6) ~= 0x50 then
            -- Unexpected CID length
            return
        end
        cid_len = 8
        cid = string.sub(data, 7, 14)
    else
        -- [quic: long header]
        cid_len = string.byte(data, 6, 6)
        cid = string.sub(data, 7, 7 + cid_len - 1)
    end

    -- Extracting the Payload from Initial Packets
    -- Some versions of QUIC encrypt their initial packets. This applies to all currently supported versions, except for Q043 and Q046.
    local payload
    if version == "Q043" or version == "Q046" then
        -- Skip decryption because initial packet is not encrypted
        if version == "Q043" then
            if first_byte_bit3 or first_byte_bit4 then
                -- Unexpected packet number length
                -- Two bits should be 00, which indicates that 1 byte of the packet number is present
                return
            end
            payload = string.sub(data, 27)
        else
            if not first_byte_bit7 or not first_byte_bit8 then
                -- Unexpected packet number length
                -- Two bits should be 11, which indicates that 4 bytes of the packet number is present
                return
            end
            payload = string.sub(data, 31)
        end
    else
        if first_byte_bit3 or first_byte_bit4 then
            -- Not an initial packet
            -- Non-initial packets are encrypted with keys not available to anyone except the client and server.
            return
        end
        local initial_salt
        if version == "Q050" then
            initial_salt = string.char(0x50, 0x45, 0x74, 0xef, 0xd0, 0x66, 0xfe, 0x2f, 0x9d, 0x94, 0x5c, 0xfc, 0xdb, 0xd3, 0xa7, 0xf0, 0xd3, 0xb5, 0x6b, 0x45)
        elseif version == "T051" then
            initial_salt = string.char(0x7a, 0x4e, 0xde, 0xf4, 0xe7, 0xcc, 0xee, 0x5f, 0xa4, 0x50, 0x6c, 0x19, 0x12, 0x4f, 0xc8, 0xcc, 0xda, 0x6e, 0x03, 0x3d)
        elseif version == string.char(0xff, 0x00, 0x00, 0x1d) then
            -- about quic version (https://datatracker.ietf.org/doc/html/draft-ietf-quic-transport-29#section-15)
            -- The version number for the final version of this specification(0x00000001), is reserved for the version of the protocol that is published as an RFC 9000.
            -- Version numbers used to identify IETF drafts are created by adding the draft number to 0xff000000.  For example, draft-ietf-quic-transport-29 would be identified as 0xff00001D.
            initial_salt = string.char(0xaf, 0xbf, 0xec, 0x28, 0x99, 0x93, 0xd2, 0x4c, 0x9e, 0x97, 0x86, 0xf1, 0x9c, 0x61, 0x11, 0xe0, 0x43, 0x90, 0xa8, 0x99)
        elseif version == string.char(0x00, 0x00, 0x00, 0x01) then
            initial_salt = string.char(0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a)
        else
            -- Unknown version
            return
        end
        -- Decrypt the payload according to the IETF specification
        payload = initialDecrypt(data, initial_salt, cid)
    end
    if not payload then
        return
    end

    -- Extracting Crypto Data from the Payload
    -- QUIC payloads contain any number of QUIC frames. The Client Hello is contained in what we call the CRYPTO stream, and accessing its crypto data depends on the version.
    local crypto_data = extractCryptoStreamData(payload, version)
    if not crypto_data then
        return
    end

    -- Extracting the SNI of Client Hello from the Crypto Data
    -- The Client Hello has a different format depending on the version in use.
    -- Versions that start with a Q (such as Q043, Q046 and Q050) use the QUIC Crypto format. Other versions use the TLS format.
    local sni
    if version == "Q043" or version == "Q046" or version == "Q050" then
        sni = extractSniWithQUICCrypto(crypto_data)
    else
        sni = extractSniWithTLS(crypto_data)
    end
    return sni, version_to_string(version)
end

local function quic_get(sbytes)
    if quic.period <= 0 then
        return
    end

    local dt = sbytes.pcap_tables
    if type(dt) ~= "table" or dt.dport ~= 443 or dt.proto ~= 17 then
        return
    end
    local l7_data = string.sub(dt.data, dt.offset)
    if dt.l7_len <= 0 or #l7_data < dt.l7_len then
        return
    end
    if #l7_data > dt.l7_len then
        l7_data = string.sub(l7_data, 1, dt.l7_len)
    end

    local ok, sni, version = pcall(get_sni, l7_data)
    if not ok then
        log.error("quic get sni failed:", sni) 
        return
    end
    if not sni then
        return
    end

    local _, ruleid = lcmd_run({ action = "match", subtype = "appsig_bin", stype = "domain", value = sni })
    local _, desc = lcmd_run({ action = "get_desc", subtype = "appsig_bin", ruleid = ruleid })
    local appid = desc and desc.appid or 0
    local quic_table = {
        type = quic.upload_type,
        timestamp = tostring(os.time()),
        mac = dt.mac,
        sip = dt.sip,
        dip = dt.dip,
        sport = dt.sport,
        dport = dt.dport,
        appid = appid,
        ruleid = ruleid or 0,
        domain = sni,
    }

    --log.info("recv one quic_table, ", version, ":", cjson.encode(quic_table))
    actor.publish({msgtype = "QUIC", quic_table = quic_table})
    quic.pub_count = quic.pub_count + 1

    if quic.upload_mode ~= "none" then
        if quic.upload_mode == "operdata" or quic.upload_mode == "all" then
            lcmd_run({subtype = "__oper_data", action = "add", data = quic_table})
        end
        if quic.upload_mode == "svrdata" or quic.upload_mode == "all" then
            lcmd_run({subtype = "__svr_data", action = "add_json", data = quic_table})
        end
        quic.all_count = quic.all_count + 1
        quic.all_len = quic.all_len + string.len(cjson.encode(quic_table))
    end
end

local function set_pcap_filter(enable)
    if enable then
        lcmd_run({ type = "pcap_dump", action = "dynfilter_set", keyname = quic.type, filter = quic.filter })
    else
        lcmd_run({ type = "pcap_dump", action = "dynfilter_unset", keyname = quic.type })
    end
end

local function write(t)
    if type(t.period) == "number" and t.period >= 0 and t.period ~= quic.period then
        local filter_enable
        if quic.period == 0 then
            filter_enable = true 
        elseif t.period == 0 then
            filter_enable = false
        end
        if type(filter_enable) == "boolean" then
            set_pcap_filter(filter_enable)
        end
        quic.period = t.period
    end

    if type(t.upload_type) == "string" and t.upload_type ~= "" and t.upload_type ~= quic.upload_type then
        quic.upload_type = t.upload_type
    end
    if type(t.upload_mode) == "string" and t.upload_mode ~= "" and t.upload_mode ~= quic.upload_mode then
        if t.upload_mode == "none" or t.upload_mode == "svrdata" or t.upload_mode == "operdata" or t.upload_mode == "all" then
            quic.upload_mode = t.upload_mode
        end
    end
end

local function read()
    return {
        type = quic.type,
        action = "write",
        seed = quic.seed,
        period = quic.period,
        upload_type = quic.upload_type,
        upload_mode = quic.upload_mode,
    }
end

local function readcc()
    if quic.seed then
        return {
            type = quic.type,
            seed = quic.seed,
        }
    end

    return {
        type = quic.type,
        period = quic.period,
        upload_type = quic.upload_type,
        upload_mode = quic.upload_mode,
    }
end

local function stat()
    return {
        all_len = quic.all_len,
        all_count = quic.all_count,
        pub_count = quic.pub_count,
    }
end

function quic.postinit()
    if quic.period > 0 then
        set_pcap_filter(true)
    end
    quic.sindex = actor.subscribe("PCAP", quic_get)
end

function quic.finish()
    if quic.period > 0 then
        set_pcap_filter(false)
    end
    if quic.sindex then
        actor.unsubscribe("PCAP", quic.sindex)
    end
end


actor.action_set(quic.subtype, "write", write, "set quic conf, {period = number}, 0 means disable")
actor.action_set(quic.subtype, "read", read, "read quic conf")
actor.action_set(quic.subtype, "readcc", readcc, "read quic config cut")
actor.action_set(quic.subtype, "stat", stat, "read quic stat")

return quic
]=], "@quic.lua"))

package.preload["tuple"] = assert((loadstring or load)([=[

local cjson = require("cjson")
local kernel = require("c.kernel")
local actor = require("luactor")
local myip = require("myip")
local log = require("log")
local timer = require("timer")
local mystring = require("mystring")
local myip = require("myip")

local tuple = {
    all_count = 0,
    all_len = 0,
    subtype = "tuple",
    upload_type = "tuple_info_v1",
    period = 5,
    upload_mode = "none", -- "none", "svrdata", "operdata", "all"
    timer_name = 'tuple_get', 
    help = "get tuple from kernel, send to server"
}

local function tuple_get_one(sbytes, pos, len)
	local format='=IIIIIc4c4IIHHBBHc6HIIBBBBIIIIIII'
	local tuple_info = {}

	tuple_info.all_len, 
	tuple_info.pkts_in, 
	tuple_info.pkts_out, 
	tuple_info.bytes_in, 
	tuple_info.bytes_out, 
	tuple_info.sip, 
	tuple_info.dip, 
    tuple_info.appid,
    tuple_info.ruleid,
	tuple_info.sport, 
	tuple_info.dport, 
	tuple_info.proto, 
	tuple_info.svr_local, 
	tuple_info.L7_len, 
	tuple_info.mac, 
	tuple_info.pad, 
	tuple_info.start_time, 
	tuple_info.end_time, 
    tuple_info.state,
    tuple_info.latency_valid,
    _ , tuple_info.latency_cnt,
    tuple_info.lat1,
    tuple_info.lat2,
    tuple_info.lat3,
    tuple_info.lat4,
    _ , _ ,
	tuple_info.base_appid = string.unpack(format, sbytes, pos)

	tuple_info['type'] = tuple.upload_type
	tuple_info['is_app'] = 0
	tuple_info['app_id'] = tuple_info.appid
	tuple_info['sip'] = myip.inet_ntoa(tuple_info['sip'])
	tuple_info['dip'] = myip.inet_ntoa(tuple_info['dip'])
	tuple_info['mac'] = mystring.data2hex(tuple_info['mac'], ":")
	tuple_info['pad'] = nil
	tuple_info['L7_len'] = nil

    if tuple_info.proto == 6 then
        if tuple_info.latency_valid > 0 then
            if tuple_info.state == CENUM.CTX_STAT_STATE_TCP_FIN then
                tuple_info.lat_status = "fin"
            elseif tuple_info.state == CENUM.CTX_STAT_STATE_TCP_RST then
                tuple_info.lat_status = "rst"
            elseif tuple_info.latency_cnt >= 2 then
                tuple_info.lat_status = "ok"
            else
                tuple_info.lat_status = "fail"
            end
        else
            tuple_info.lat_status = "abnormal"
        end
    elseif tuple_info.proto == 17 then
        if tuple_info.latency_valid > 0 then
            if tuple_info.latency_cnt >= 1 then
                tuple_info.lat_status = "ok"
            else
                tuple_info.lat_status = "fail"
            end
        else
            tuple_info.lat_status = "abnormal"
        end
    else
        tuple_info.lat_status = "none"
    end
    local all_len = tuple_info.all_len
    tuple_info.all_len = nil
    tuple_info.latency_cnt = nil
    tuple_info.latency_valid = nil
    tuple_info.state = nil

    --log.info("get one tuple, ", cjson.encode(tuple_info))
    actor.publish({msgtype = "TUPLE", tuple_info = tuple_info})

    if tuple.upload_mode ~= "none" then
        if tuple.upload_mode == "operdata" or tuple.upload_mode == "all" then
            lcmd_run({subtype = "__oper_data", action = "add", data = tuple_info})
        end
        if tuple.upload_mode == "svrdata" or tuple.upload_mode == "all" then
            lcmd_run({subtype = "__svr_data", action = "add_json", data = tuple_info})
        end
        tuple.all_len = tuple.all_len + string.len(cjson.encode(tuple_info))
        tuple.all_count = tuple.all_count + 1
    end

	return  all_len
end

local function tuple_get(sbytes)
    local len = sbytes:len() used_len = 0

    while used_len < len do
        one_size = tuple_get_one(sbytes, used_len + 1, len)
        if one_size <= 0 then
            return -1
        end
        used_len = used_len + one_size
    end

    if used_len ~= len then
        return -1;
    end

    return len
end

local function tuple_engine_opt(is_enable)
    local sbytes = "" enable = 0
	if is_enable ~= 0 then
        enable = 1
	end
	sbytes = string.pack("=i", enable)
	kernel.send(CENUM.MEMSHR_U2K_TUPLE_ENABLE, sbytes)
end

local function write(msg)
    log.info("tuple period change to ", msg.period, "from ", tuple.period)
    if type(msg.period) == "number" and msg.period ~= tuple.period then
        tuple.period = msg.period
        timer.mod(tuple.timer_name, tuple.period, 0, function () kernel.call(CENUM.MEMSHR_K2U_TUPLE, "", tuple_get) end)
        if tuple.period > 0 then
			tuple_engine_opt(1)
        else
			tuple_engine_opt(0)
        end
    end
    if type(msg.upload_mode) == "string" and msg.upload_mode ~= tuple.upload_mode then
        if msg.upload_mode == "none" or msg.upload_mode == "svrdata" or msg.upload_mode == "operdata" or msg.upload_mode == "all" then
            tuple.upload_mode = msg.upload_mode
        end
    end
end

function tuple.postinit()
    if tuple.period > 0 then
        tuple_engine_opt(1)
        timer.mod(tuple.timer_name, tuple.period, 0, function () kernel.call(CENUM.MEMSHR_K2U_TUPLE, "", tuple_get) end)
    end
end

actor.action_set(tuple.subtype, "get_kernel", function () kernel.call(CENUM.MEMSHR_K2U_TUPLE, "", tuple_get) end, 
                 "get tuple from kernel manualy")
actor.action_set(tuple.subtype, "read", function () return {period = tuple.period, upload_mode = tuple.upload_mode} end, "read period")
actor.action_set(tuple.subtype, "stat", function () return {all_count = tuple.all_count, all_len = tuple.all_len} end, "read stat count and len")
actor.action_set(tuple.subtype, "write", write, [[set tuple period, {period = number}, 0 means close engine]])

return tuple
]=], "@tuple.lua"))

package.preload["dpinfo"] = assert((loadstring or load)([=[
local actor = require"luactor"
local log = require"log"
local kernel = require"c.kernel"
local myfile = require"myfile"
local mystring = require"mystring"
local sys = require"sys"

local dpinfo = {
    type = "__dpi_info", 
    subtype = "__dpi_info", 
    help = "show some base info, only read", 

    -- var
    ccnt = 0, 
    pcnt = 0, 

    create_cnt = 0,
    destroy_cnt = 0,
}

local function kernel_cnt_get(sbytes)
    local len = sbytes:len()
    local ccnt, pcnt, ctx_ccnt, ctx_dcnt, nnext = string.unpack("=jjjj", sbytes)
    if len + 1 ~= nnext then
        log.error("wrong format kernel_cnt result")
        return len
    end

    dpinfo.ccnt = ccnt
    dpinfo.pcnt = pcnt
    dpinfo.create_cnt = ctx_ccnt
    dpinfo.destroy_cnt = ctx_dcnt
    return len
end

local function dpi_stat()
    local _,sys_uptime = lcmd_run({type = "sys", action = "sys_uptime"})
    local _,dpi_uptime = lcmd_run({type = "sys", action = "dpi_uptime"})
    local _,sys_stime = lcmd_run({type = "sys", action = "sys_stime"})
    local _,dpi_stime = lcmd_run({type = "sys", action = "dpi_stime"})
    --local _, boottime = lcmd_run({type = "sys", action = "boottime"})
    kernel.call(CENUM.USR_KNL_ENGINE_STAT_GET, "", kernel_cnt_get)
    return {sys_uptime = tostring(sys_uptime) or "", dpi_uptime = tostring(dpi_uptime) or "",
            sys_stime = sys_stime or "", dpi_stime = dpi_stime or "",
            deal_ctx_count = dpinfo.ccnt, deal_pkt_count = dpinfo.pcnt,
            ctx_create_count = dpinfo.create_cnt, ctx_destroy_count = dpinfo.destroy_cnt}
end

local function read()
    local _, arch = lcmd_run({type = "arch", action = "read"})
    local _, svrdata_stat = lcmd_run({type = "__svr_data", action = "read_stat"})
    local tt = {}
    tt.base_info = arch
    tt.engine_info = kernel.get_engine()
    tt.dpi_stat = dpi_stat()
    tt.svr_data = svrdata_stat

    return tt
end

actor.action_set(dpinfo.subtype, "read", read, "read statistic info")
actor.action_set(dpinfo.subtype, "kernel_cnt", 
                 function () 
                     kernel.call(CENUM.USR_KNL_ENGINE_STAT_GET, "", kernel_cnt_get) 
                     return {ccnt = dpinfo.ccnt, pcnt = dpinfo.pcnt, ctx_create_count = dpinfo.create_cnt, ctx_destroy_count = dpinfo.destroy_cnt}
                 end, 
                 "get kernel cnt, ccnt(conntrack cnt), pcnt(packet cnt), create_cnt and destroy_cnt")
return dpinfo
]=], "@dpinfo.lua"))

package.preload["devinfo"] = assert((loadstring or load)([=[
local mystring = require"mystring"
local actor = require"luactor"

local devinfo = {
    type = "__dev_info", 
    subtype = "__dev_info", 
    help = "send cpu/mem info to server", 

    period = 0, 

    -- last cpu
    last_use = 0, 
    last_all = 0, 

    -- stat
    all_count = 0,
    all_len = 0,
}

local function getmem()
    local total, available, memfree, buffers, cached = 0, 0, 0, 0, 0
    local available_flag = false
    local used = 0
    for line in io.lines("/proc/meminfo") do
        local attr, size = mystring.split(line, " \t")
        size = tonumber(size)
        if attr == "MemTotal:" then
            total = size
        elseif attr == "MemAvailable:" then
            available_flag = true
            available = size
        elseif attr == "MemFree:" then
            memfree = size
        elseif attr == "Buffers:" then
            buffers = size
        elseif attr == "Cached:" then
            cached = size
        end
    end

    if available_flag then
        used = total - available
    else
        used = total - memfree - buffers - cached
    end

    if total <= 0 or used < 0 or used > total then
        return 0, 0
    else
        return used, total - used
    end
end


local function getcpu()
    local data = io.lines("/proc/stat")()
    local _, u, n, s, i, w, x, y, z = mystring.split(data, " \t")
    if type(z) ~= "string" then
        return 0, 0
    end

    local use_tic = u + n + s + w + x + y + z
    return use_tic, use_tic + i
end

local function calccpu(last_use, last_all, now_use, now_all)
    local all_tics, use_tics = now_all - last_all, now_use - last_use

    if all_tics <= 0 or use_tics <= 0 or all_tics < use_tics then
        return 0
    end

    return math.floor(use_tics * 100 / all_tics)
end

local function senddmp()
    local cpu_use, cpu_all = getcpu()
    local cpu_ratio = calccpu(devinfo.last_use, devinfo.last_all, cpu_use, cpu_all)
    devinfo.last_use = cpu_use
    devinfo.last_all = cpu_all

    local mem_use, mem_free = getmem()
    log.info("will send dmp devinfo", cpu_ratio, mem_use, mem_free)

    local sbytes = string.pack(">IIIII", cpu_ratio, mem_use, mem_free, 0, 0)

    lcmd_run{subtype = "__svr_data", action = "add", sbytes = sbytes, 
             pkttype = CENUM.COMM_BUSINESS_DMP_DEVICE, count = 1}

    devinfo.all_count = devinfo.all_count + 1
    devinfo.all_len = devinfo.all_len + string.len(sbytes)
end

function devinfo.postinit()
    devinfo.last_use, devinfo.last_all = getcpu()
end

actor.action_set(devinfo.subtype, "read", 
                 function() 
                     return {period = devinfo.period, last_use = devinfo.last_use, last_all = devinfo.last_all} 
                 end, "read period and last cpu")
actor.action_set(devinfo.subtype, "write", 
                 function(t) 
                     if type(t.period) == "number" and t.period ~= devinfo.period then
                         local timer = require"timer"
                         devinfo.period = t.period
                         timer.mod("devinfo", t.period, 0, function() senddmp() end)
                     end
                 end, 
                 "change period, {period = xx}")
                 
actor.action_set(devinfo.subtype, "stat",
                function ()
                    return {all_count = devinfo.all_count, all_len = devinfo.all_len }
                end, "read stat")
return devinfo
]=], "@devinfo.lua"))

package.preload["locdata"] = assert((loadstring or load)([=[
local actor = require"luactor"
local cjson = require"cjson"
local lfs = require"lfs"

local locdata = {
    type = "locdata",
    subtype = "locdata",
    help = "dump send data to local dir",

    dir = "",
    maxline = 10000,
    enable = false,
    stat = {},
}

local function tconf_init(t)
    if not locdata.stat[t.type] then
        locdata.stat[t.type] = {
            fname = locdata.dir .. "/" .. "locdata-" .. t.type .."." .. os.date("%Y%m%d_%H%M%S") .. ".json",
            cnt = 0
        }
    end
end

local function save_data(t)
    local stat = locdata.stat[t.type]
    if locdata.maxline > 0 and stat.cnt >= locdata.maxline then
        return
    end

    local fp = io.open(stat.fname, 'a')
    if fp then
        fp:write(cjson.encode(t) .. "\n")
        fp:close()
        stat.cnt = stat.cnt + 1
    end
end

local function add(msg)
    if locdata.dir == "" or not locdata.enable then
        return
    end
    local t = msg.data
    if type(t.type) == "string" then
        tconf_init(t)
        save_data(t)
    end
end

local function read()
    return {
        dir = locdata.dir,
        maxline = locdata.maxline,
        enable = locdata.enable
    }
end

local function stat()
    return locdata.stat
end

local function clean()
    for _,v in pairs(locdata.stat) do
        os.remove(v['fname'])
    end
    locdata.stat = {}
end

local function write(t)
    if type(t.dir) == "string" and t.dir ~= locdata.dir then
        local attr = lfs.attributes(t.dir)
        if not attr or attr.mode ~= "directory" then
            local ok, err = lfs.mkdir(t.dir)
            if not ok then
                return "failed to create directory, err is " .. err
            end
        end
        clean()
        locdata.dir = t.dir
    end

    if type(t.maxline) == "number" and t.maxline > 0 then
        locdata.maxline = t.maxline
    end

    if type(t.enable) == "boolean" and t.enable ~= locdata.enable then
        locdata.enable = t.enable
    end
end

actor.action_set(locdata.subtype, "add", add, "add data to locdata {type = xx, ...}")
actor.action_set(locdata.subtype, "read", read, "read locdata conf")
actor.action_set(locdata.subtype, "stat", stat, "read locdata stat")
actor.action_set(locdata.subtype, "write", write, 'write locdata, {"dir":xxx, "maxline":xxx}')
actor.action_set(locdata.subtype, "clean", clean, 'delete locdata files')

return locdata
]=], "@locdata.lua"))

package.preload["hredirect"] = assert((loadstring or load)([=[

local cjson = require("cjson")
local myip = require("myip")
local mystring = require("mystring")
local kernel = require("c.kernel")
local csys = require("c.sys")
local actor = require"luactor"


local hredirect = {
    help = "redirect http from server", 
    type = "hredirect",
    subtype = "hredirect",

    enable = false,
    rules = {},
    stats = {},
}

local function rule_fill(rule)
    local data_table = {}

    if type(rule.host) ~= 'string' or type(rule.uri) ~= 'string' or type(rule.location) ~= 'string' then
        return nil
    end

    local host_len = rule.host:len()
    local uri_len = rule.uri:len()
    local location_len = rule.location:len()

    table.insert(data_table, string.pack('=I', host_len))
    table.insert(data_table, string.pack('=I', uri_len))
    table.insert(data_table, string.pack('=I', location_len))

    if host_len > 0 then
        table.insert(data_table, rule.host)
    end
    if uri_len > 0 then
        table.insert(data_table, rule.uri)
    end
    if location_len > 0 then
        table.insert(data_table, rule.location)
    end

    local data = table.concat(data_table)
    local data_len = data:len()
    return string.pack('=Ic'..data_len, data_len + 4, data)
end

local function update_rules()
    kernel.send(CENUM.MEMSHR_U2K_HTTP_REDIRECT_FLUSH, "")

    for i = 1, #hredirect.rules do
        local rule_data = rule_fill(hredirect.rules[i])
        if rule_data then
            kernel.send(CENUM.MEMSHR_U2K_HTTP_REDIRECT_ADD, rule_data)
        end
    end
end

local function stat_get_one(sbytes, pos, len)
    local stat = {}

    local all_len, next_pos, err_cnt, send_cnt, host_len, uri_len, location_len = 0,0,0,0,0,0
    all_len, stat.err_cnt, stat.send_cnt, host_len, uri_len, location_len, next_pos = string.unpack("=IIIIII", sbytes, pos)

    assert(all_len >= next_pos - pos + host_len + uri_len + location_len)

    if host_len > 0 then
        stat.host, next_pos = string.unpack(string.format("c%d", host_len), sbytes, next_pos)
    end

    if uri_len > 0 then
        stat.uri, next_pos = string.unpack(string.format("c%d", uri_len), sbytes, next_pos)
    end
    if location_len > 0 then
        stat.location, next_pos = string.unpack(string.format("c%d", location_len), sbytes, next_pos)
    end

    return all_len,stat 
end


local function get_stat(sbytes)
    local len = sbytes:len() used_len = 0 one_size = 0
    local stat_table = {} one = {}

    while used_len < len do
        one_size, one = stat_get_one(sbytes, used_len + 1, len)
        used_len = used_len + one_size
        table.insert(stat_table, one)
    end
    hredirect.stats = stat_table

    return len
end

local function stat(msg)
    kernel.call(CENUM.MEMSHR_K2U_HTTP_REDIRECT_STAT, "", get_stat) 
    return {stats=hredirect.stats}
end

function read(msg)
    return {enable = hredirect.enable, rules = hredirect.rules}
end

local function write(msg)
    if msg.enable ~= nil and msg.enable ~= hredirect.enable then
        hredirect.enable = msg.enable
        if hredirect.enable then
            kernel.set_engine(CENUM.ENGINE_TYPE_HTTP_REDIRECT, 1)
        else
            kernel.set_engine(CENUM.ENGINE_TYPE_HTTP_REDIRECT, 0)
        end
    end
    if msg.rules then
        hredirect.rules = msg.rules
        update_rules()
    end
end

actor.action_set(hredirect.type, "read", read, "read hredirect status")
actor.action_set(hredirect.type, "write", write, "[[{host=string, uri=string, location=string}]]")
actor.action_set(hredirect.type, "stat", stat, "get http redirect stat info")

return hredirect

]=], "@hredirect.lua"))

package.preload["svrcomm.dpi"] = assert((loadstring or load)([=[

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
]=], "@svrcomm.dpi.lua"))

package.preload["svrcomm.pth"] = assert((loadstring or load)([=[

local M = {}
function M.read() return {} end
function M.write() end
function M.stat() return {} end
return M
]=], "@svrcomm.pth.lua"))

package.preload["svrcomm.ckey"] = assert((loadstring or load)([=[

local M = {}
function M.read() return {} end
function M.write() end
function M.stat() return {} end
function M.get() return nil end
function M.flush() end
return M
]=], "@svrcomm.ckey.lua"))

package.preload["svrcomm.pack"] = assert((loadstring or load)([=[

local M = {}
function M.pack() return "" end
function M.unpack() return nil end
return M
]=], "@svrcomm.pack.lua"))

package.preload["svrcomm.packpb"] = assert((loadstring or load)([=[

local M = {}
function M.pack() return "" end
function M.unpack() return nil end
return M
]=], "@svrcomm.packpb.lua"))

package.preload["svrcomm"] = assert((loadstring or load)([=[

local M = {}
return M
]=], "@svrcomm.lua"))

package.preload["pb"] = assert((loadstring or load)([=[

local M = {}
function M.encode() return "" end
function M.decode() return {} end
return M
]=], "@pb.lua"))

package.preload["svroper_noop"] = assert((loadstring or load)([=[

local actor = require("luactor")
local M = { type = "__svr_oper", subtype = "__svr_oper", help = "disabled local stub" }
actor.action_set(M.subtype, "set_ret_code", function() end, "noop")
return M
]=], "@svroper_noop.lua"))

package.preload["config_service"] = assert((loadstring or load)([=[
return {"arch","sys","sig","appsig_bin","apprule","http","https","http_imei","osinfo","sigcollect","dns","httpdns","quic","tuple","pcap_dump","dpinfo","devinfo","locdata","hredirect","my_policy","svroper_noop","my_reporter"}
]=], "@config_service.lua"))

package.preload["my_reporter"] = assert((loadstring or load)([=[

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
]=], "@my_reporter.lua"))

package.preload["my_policy"] = assert((loadstring or load)([=[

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
]=], "@my_policy.lua"))

end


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
