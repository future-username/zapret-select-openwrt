local base = "/usr/share/zapret-select/"
local scope = dofile(base .. "scope.lua")
local strategy = dofile(base .. "strategy.lua")
local uci_module = require("uci")
local config_dir = os.getenv("ZS_UCI_DIR")
local uci = config_dir and uci_module.cursor(config_dir, config_dir .. "/delta") or uci_module.cursor()
local state = "/etc/zapret-select/"
local mode, output, release, section, devices = arg[1], arg[2], arg[3], arg[4], arg[5]
local package = "zapret_select"
local config = assert(uci:get_all(package, "main"), "missing zapret_select.main")

local builtins = {
    youtube = "youtube.com\nyoutu.be\ngooglevideo.com\nytimg.com\nyoutube-nocookie.com\nyoutubei.googleapis.com\n",
    discord = "discord.com\ndiscord.gg\ndiscordapp.com\ndiscordapp.net\ndiscord.media\ndiscordcdn.com\ndis.gd\n"
}

local function read(path)
    local file = assert(io.open(path, "rb"))
    local data = file:read("*a")
    file:close()
    return data
end

local function write(name, data)
    local file = assert(io.open(output .. "/" .. name, "wb"))
    assert(file:write(data))
    assert(file:close())
end

local function as_list(value)
    return type(value) == "table" and value or (value and {value} or {})
end

local function safe_id(s)
    return s and s:match("^[%w_][%w_.%-]*$") and not s:find("..", 1, true)
end

local function empty_scope()
    return {exact = {}, suffix = {}, keyword = {}, regex = {}, ip = {}}
end

if mode == "list" then
    scope.read_rules(read(output), empty_scope(), true)
    return
end

local function checks()
    local urls = as_list(config.probe)
    assert(#urls <= 12, "at most 12 probe URLs")
    for _, url in ipairs(urls) do
        assert(#url <= 512 and url:match("^https?://[^%s/]+") and
            not url:find("[%s%c]") and not url:match("^https?://[^/]*@"), "invalid probe URL: " .. url)
    end
    return urls
end

if mode == "jobs" then
    local selected = {}
    uci:foreach(package, "strategy", function(s)
        if s.check ~= "0" and (not section or section == "" or section == s[".name"]) then
            if s.source ~= "flowseal" or (s.preset and s.preset ~= "") then
                selected[#selected + 1] = s[".name"]
            end
        end
    end)
    assert(#selected <= 24, "at most 24 checked strategies")
    write("jobs", table.concat(selected, "\n") .. "\n")
    write("urls", table.concat(checks(), "\n") .. "\n")
    return
end

local probe = mode == "probe" or mode == "auto"
local s
if mode == "auto" and section ~= "" then
    s = {source = "flowseal", preset = section, label = "АВТО", builtin = {"youtube", "discord"}}
elseif probe and section ~= "" then
    s = uci:get_all(package, section)
    assert(s and s[".type"] == "strategy", "unknown strategy")
elseif not probe then
    uci:foreach(package, "strategy", function(row)
        if row.active == "1" then
            assert(not s, "select exactly one active strategy")
            s = row
        end
    end)
    assert(s, "select an active strategy")
end

local rules = empty_scope()
local selected_lists = {}
for _, id in ipairs(as_list(s and s.rule_list)) do selected_lists[id] = true end
scope.read_rules(s and s.targets or "", rules)
for _, id in ipairs(as_list(s and s.builtin)) do
    local fallback = assert(builtins[id], "unknown built-in list: " .. id)
    local file = io.open(state .. "lists/" .. id, "rb")
    if file then
        local entries = file:read("*a")
        file:close()
        scope.read_rules(entries, rules, true)
    else
        scope.read_rules(fallback, rules)
    end
end
uci:foreach(package, "rules", function(row)
    if selected_lists[row[".name"]] then scope.read_rules(row.targets or "", rules) end
end)
local domains = next(rules.exact) or next(rules.suffix) or #rules.keyword > 0 or #rules.regex > 0
assert(not s or domains or #rules.ip > 0, "Добавьте назначения в секции стратегии.")
assert(#rules.ip <= 2048 and #rules.keyword <= 128, "too many networks or keywords")

local function lua_literal(value)
    if type(value) == "string" then return ("%q"):format(value) end
    if type(value) ~= "table" then return tostring(value) end
    local parts = {}
    for key, item in pairs(value) do
        parts[#parts + 1] = "[" .. lua_literal(key) .. "]=" .. lua_literal(item)
    end
    return "{" .. table.concat(parts, ",") .. "}"
end

local wan = {}
for dev in (devices or ""):gmatch("%S+") do
    assert(#dev <= 15 and dev:match("^[%w_.%-]+$"), "invalid Linux WAN device: " .. dev)
    wan[#wan + 1] = '"' .. dev .. '"'
end
assert(#wan > 0, "WAN is down or no WAN device is configured")
wan = "{ " .. table.concat(wan, ", ") .. " }"

local engine = os.getenv("ZS_ENGINE")
local lua_dir = os.getenv("ZS_LUA_DIR")
assert(engine and engine:match("^/[%w/_.%-]+$"), "invalid nfqws2 path")
assert(lua_dir and lua_dir:match("^/[%w/_.%-]+$"), "invalid zapret2 Lua directory")
local table_name = probe and "zapret_select_probe" or "zapret_select"
local queue = probe and 339 or 338
local mark, probe_mark = "0x40000000", "0x08000000"
local args = {
    "--qnum=" .. queue, "--fwmark=" .. mark, "--ipcache-hostname=0",
    "--bind-fix4", "--bind-fix6",
    "--lua-init=@" .. lua_dir .. "/zapret-lib.lua",
    "--lua-init=@" .. lua_dir .. "/zapret-antidpi.lua",
    "--lua-init=@" .. lua_dir .. "/zapret-auto.lua",
    "--lua-init=@" .. output .. "/scope.lua",
    "--lua-init=@" .. base .. "match.lua",
    "--lua-init=@" .. output .. "/guards.lua"
}
local tcp, udp = {["80"] = true, ["443"] = true}, {["443"] = true}
local guards, label, active_release = {}, "Без стратегии", ""
if s then
    label = s.label or s[".name"]
    local parsed
    if s.source == "flowseal" then
        assert(safe_id(release) and safe_id(s.preset), "select an imported Flowseal preset")
        local dir = state .. "flowseal/" .. release .. "/"
        local manifest = read(dir .. "blobs")
        local strategy_file = dir .. "profiles/" .. s.preset
        parsed = strategy.parse(read(strategy_file), true)
        for name, file in manifest:gmatch("([%w_]+) ([%w_.%-]+%.bin)\n") do
            if parsed.blobs[name] then args[#args + 1] = "--blob=" .. name .. ":@" .. dir .. "bin/" .. file end
        end
        for i, param in ipairs(parsed.args) do parsed.args[i] = param:gsub("@LIST@/", dir .. "lists/") end
        active_release = release
        label = label .. " [" .. s.preset .. " / " .. release .. "]"
    else
        parsed = strategy.parse(s.arguments or "", false)
    end
    if not probe and s.youtube_tcp == "1" then
        local fallback = {
            "--name=YouTube_TCP_fallback",
            "--filter-udp=443",
            "--hostlist-domains=youtube.com,googlevideo.com,youtube-nocookie.com,youtubei.googleapis.com",
            "--payload=quic_initial",
            "--lua-desync=zs_drop",
            "--new"
        }
        for _, param in ipairs(fallback) do args[#args + 1] = param end
        parsed.functions.drop = true
    end
    for name in pairs(parsed.functions) do guards[#guards + 1] = "zs_guard(" .. ("%q"):format(name) .. ")" end
    for _, param in ipairs(parsed.args) do args[#args + 1] = param end
    for port in pairs(parsed.tcp) do tcp[port] = true end
    for port in pairs(parsed.udp) do udp[port] = true end
end

local function set_items(items)
    local unique, result = {}, {}
    for _, item in ipairs(items) do
        if not unique[item] then result[#result + 1], unique[item] = item, true end
    end
    table.sort(result)
    return table.concat(result, ", ")
end

local function port_items(map)
    local intervals, merged, items = {}, {}, {}
    for port in pairs(map) do
        local lo, hi = port:match("^(%d+)%-(%d+)$")
        lo = tonumber(lo or port)
        intervals[#intervals + 1] = {lo, tonumber(hi) or lo}
    end
    table.sort(intervals, function(a, b) return a[1] < b[1] end)
    for _, interval in ipairs(intervals) do
        local prior = merged[#merged]
        if prior and interval[1] <= prior[2] + 1 then
            prior[2] = math.max(prior[2], interval[2])
        else
            merged[#merged + 1] = interval
        end
    end
    for i, interval in ipairs(merged) do
        items[i] = interval[1] == interval[2] and tostring(interval[1]) or table.concat(interval, "-")
    end
    return table.concat(items, ", ")
end

local nft = {"destroy table inet " .. table_name, "table inet " .. table_name .. " {"}
local function emit(s) nft[#nft + 1] = s end
local address_sets = {}
if not domains then
    for _, family in ipairs({"ip", "ip6"}) do
        local items = {}
        for _, net in ipairs(rules.ip) do
            if #net.raw == (family == "ip" and 4 or 16) then items[#items + 1] = net.cidr end
        end
        if #items > 0 then
            local set = family .. "_selected"
            emit("set " .. set .. " { type " .. (family == "ip" and "ipv4_addr" or "ipv6_addr") ..
                "; flags interval; auto-merge; elements = { " .. set_items(items) .. " }; }")
            address_sets[family] = set
        end
    end
end

local function queue_rules(outgoing)
    local direction = outgoing and "original" or "reply"
    local filter = (outgoing and "oifname " or "iifname ") .. wan .. " ct direction " .. direction ..
        " ct mark & " .. probe_mark .. " " .. (probe and "!= " or "== ") .. "0 "
    if outgoing then filter = filter .. "meta mark & " .. mark .. " == 0 " end
    for _, proto in ipairs({"tcp", "udp"}) do
        if not probe or proto == "tcp" then
            local ports = proto == "tcp" and tcp or udp
            local port_expr = proto .. (outgoing and " dport " or " sport ") .. "{ " .. port_items(ports) .. " } "
            local tail = port_expr .. "ct " .. direction .. " packets 1-" .. (proto == "tcp" and 20 or 12) ..
                " counter queue num " .. queue .. " bypass"
            if domains then
                emit(filter .. tail)
            else
                for family, set in pairs(address_sets) do
                    emit(filter .. family .. (outgoing and " daddr @" or " saddr @") .. set .. " " .. tail)
                end
            end
        end
    end
end

if probe then
    emit("chain tag { type filter hook output priority mangle; policy accept;")
    emit("oifname " .. wan .. " ct direction original tcp sport 26700-26799 ct mark set ct mark | " .. probe_mark)
    emit("}")
end
emit("chain outbound { type filter hook postrouting priority srcnat + 1; policy accept;")
queue_rules(true)
emit("}")
emit("chain inbound { type filter hook prerouting priority filter; policy accept;")
queue_rules(false)
emit("}")
emit("chain raw_output { type filter hook output priority -401; policy accept;")
emit("meta mark & " .. mark .. " != 0 notrack")
emit("}")
emit("}")

write("rules.nft", table.concat(nft, "\n") .. "\n")
write("scope.lua", "zs_scope=" .. lua_literal(rules) .. "\n")
write("guards.lua", table.concat(guards, "\n") .. "\n")
write("arguments", table.concat(args, "\n") .. "\n")
write("engine", engine .. "\n")
write("label", label:gsub("[%c]", " ") .. "\n")
write("release", active_release .. "\n")
