local M = {}
local options = {}
for name in ("new skip name template import cookie filter-l3 filter-tcp filter-udp filter-l7 " ..
    "hostlist-domains hostlist-exclude-domains ipset-ip ipset-exclude-ip " ..
    "payload in-range out-range lua-desync"):gmatch("%S+") do
    options[name] = true
end
local list_options = {hostlist = true, ["hostlist-exclude"] = true, ipset = true, ["ipset-exclude"] = true}
local actions = {}
for name in ("fake send drop pktmod multisplit multidisorder fakedsplit fakeddisorder " ..
    "hostfakesplit tcpseg syndata wssize rst udplen ipfrag2 oob circular"):gmatch("%S+") do
    actions[name] = true
end

local function tokens(s)
    local result, parts, quoted = {}, {}, false
    local function flush()
        if #parts > 0 then result[#result + 1] = table.concat(parts) end
        parts = {}
    end
    for i = 1, #s do
        local c = s:sub(i, i)
        if c == '"' then
            quoted = not quoted
        elseif not quoted and c:match("%s") then
            flush()
        else
            parts[#parts + 1] = c
        end
    end
    assert(not quoted, "unclosed double quote")
    flush()
    return result
end

function M.ports(value)
    assert(value and value:match("^[%d,%-]+$"), "use explicit port ranges")
    local ports = {}
    for part in (value .. ","):gmatch("(.-),") do
        local lo, hi = part:match("^(%d+)%-(%d+)$")
        lo = tonumber(lo or part:match("^%d+$"))
        hi = tonumber(hi) or lo
        assert(lo and lo > 0 and lo <= hi and hi <= 65535, "invalid port: " .. part)
        ports[#ports + 1] = lo == hi and tostring(lo) or (lo .. "-" .. hi)
    end
    return ports
end

function M.windows(s)
    local body = assert(s:match('winws2%.exe"[ \t]+[^\n]*\n(.*)'), "missing winws2 launch")
    body = body:gsub("\r", "")
    local result = {}
    local game = false
    for line in (body .. "\n"):gmatch("(.-)\n") do
        line = line:gsub("%s*%^%s*$", ""):match("^%s*(.-)%s*$")
        if line:match('^%-%-name="GameFilter') then game = true end
        if not game and line ~= "" and line ~= "%YoutubeWSProfile%" then
            if line == '--lua-init="zero256=string.rep(string.char(0),256)"' then
                result[#result + 1] = "--blob=zero256:0x" .. ("00"):rep(256)
            elseif line:match("^%-%-lua%-init=") then
                local name = line:match('^%-%-lua%-init=@"%%LUA%%(.-)"$')
                assert(name, "unsupported Lua initialization")
                assert(name == "blobs.lua" or name == "zapret-lib.lua" or name == "zapret-antidpi.lua",
                    "uses custom Windows Lua: " .. name)
            elseif line == "--ipcache-hostname=1" then
                -- A cached host on a shared IP would be unsafe for the outer scope.
            else
                assert(line:match("^%-%-"), "unsupported Windows directive")
                result[#result + 1] = line
            end
        end
        if line == "--new" then game = false end
    end
    return table.concat(result, "\n"):gsub("%s+%-%-new%s*$", "")
end

function M.parse(s, imported)
    assert(#s <= 24000, "strategy exceeds 24 KB")
    local lines = {}
    for line in (s .. "\n"):gmatch("(.-)\n") do
        if not line:match("^%s*#") then lines[#lines + 1] = line end
    end
    local result = {args = {}, functions = {}, lists = {}, blobs = {}, tcp = {}, udp = {}}
    for _, token in ipairs(tokens(table.concat(lines, "\n"))) do
        local name, rest = token:match("^%-%-([%w%-]+)(.*)$")
        local value = rest and rest:match("^=(.*)$")
        assert(name and (rest == "" or value), "invalid parameter: " .. token)
        if name == "name" or name == "new" then
            if value then token = "--" .. name .. "=" .. value:gsub("[^%w_.%-]", "_") end
        end
        if name == "ipcache-lifetime" then
            assert(value and value:match("^%d+$") and tonumber(value) > 0
                and tonumber(value) <= 86400, "invalid IP cache lifetime")
            result.args[#result.args + 1] = token
        elseif name == "blob" then
            local blob, hex = (value or ""):match("^(zero%d+):0x(%x+)$")
            assert(blob and #hex % 2 == 0 and #hex <= 2048, "unsupported inline blob")
            result.args[#result.args + 1] = token
        elseif list_options[name] and imported then
            local file = value and value:match("^%%LISTS%%([%w_.%-]+%.txt)$")
            assert(file, "unsupported Flowseal list: " .. token)
            if not file:match("%-user%.txt$") then
                result.lists[file] = true
                result.args[#result.args + 1] = "--" .. name .. "=@LIST@/" .. file
            end
        else
            assert(options[name], "unsupported nfqws2 parameter: " .. token)
            assert(token:match("^[%w_%.%,%+%-%=%:%/%*%~%<%>%%%#%!\\@]+$"),
                "unsupported characters in parameter: " .. token)
            if name == "lua-desync" then
                local fn = value and value:match("^([%w_]+)")
                assert(actions[fn], "unsupported Lua action: " .. tostring(value))
                assert(value == fn or value:sub(#fn + 1, #fn + 1) == ":", "invalid Lua action")
                result.functions[fn] = true
                for blob in value:gmatch("[=:]([%w_]+)") do
                    result.blobs[blob] = true
                end
                token = "--lua-desync=zs_" .. value
            elseif name == "filter-tcp" or name == "filter-udp" then
                local list = result[name:sub(8)]
                for _, port in ipairs(M.ports(value)) do list[port] = true end
            end
            if name ~= "new" or #result.args > 0 then result.args[#result.args + 1] = token end
        end
    end
    assert(next(result.functions), "strategy must contain at least one --lua-desync")
    return result
end

return M
