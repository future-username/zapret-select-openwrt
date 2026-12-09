local scope = zs_scope
local function regex_match(s, expression)
    local anchored, finish, atoms = expression[1], expression[2], expression[3]
    local states = {[0] = true}
    for i = 1, #atoms do
        local atom, quantifier = atoms[i][1], atoms[i][2]
        local next_states = {}
        for j = 0, #s do
            local before = states[j] or (i == 1 and not anchored)
            if before and (quantifier == "*" or quantifier == "?") then
                next_states[j] = true
            end
            if j < #s and (before or ((quantifier == "+" or quantifier == "*") and next_states[j]))
                and s:sub(j + 1, j + 1):match(atom) then
                next_states[j + 1] = true
            end
        end
        states = next_states
    end
    if finish then return states[#s] == true end
    return next(states) ~= nil
end

local function match_host(host)
    if type(host) ~= "string" or #host > 254 then return false end
    host = host:lower():gsub("%.$", "")
    if host == "" or not host:match("^[%w._%-]+$") then return false end
    if scope.exact[host] then return true end
    local suffix = host
    while suffix do
        if scope.suffix[suffix] then return true end
        suffix = suffix:match("^[^.]+%.(.+)$")
    end
    for _, keyword in ipairs(scope.keyword) do
        if host:find(keyword, 1, true) then return true end
    end
    for _, expression in ipairs(scope.regex) do
        if regex_match(host, expression) then return true end
    end
    return false
end

local function match_ip(ip, proto, port)
    if not ip then return false end
    for _, net in ipairs(scope.ip) do
        if #ip == #net.raw and (not net.proto or (net.proto == proto and port and port >= net.lo and port <= net.hi)) then
            local whole = math.floor(net.bits / 8)
            local step = 2 ^ (8 - net.bits % 8)
            if ip:sub(1, whole) == net.raw:sub(1, whole)
                and (step == 256 or ip:byte(whole + 1) - ip:byte(whole + 1) % step == net.raw:byte(whole + 1)) then
                return true
            end
        end
    end
    return false
end

local hosts, count = {}, 0
local function selected(d)
    if d.target and match_ip(d.target.ip or d.target.ip6, d.dis and d.dis.l4proto, d.target.port) then return true end
    local host = d.track and d.track.hostname
    if type(host) ~= "string" or #host > 254 then return false end
    if hosts[host] == nil then
        if count >= 1024 then hosts, count = {}, 0 end
        hosts[host], count = match_host(host), count + 1
    end
    return hosts[host]
end

function zs_guard(name)
    local fn = assert(_G[name], "missing zapret2 action: " .. name)
    assert(type(fn) == "function", "zapret2 action is not a function: " .. name)
    _G["zs_" .. name] = function(ctx, desync)
        if selected(desync) then return fn(ctx, desync) end
    end
end
