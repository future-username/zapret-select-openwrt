local M = {}

local function ipv4(s)
    local a, b, c, d = s:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
    if not a then return nil end
    local bytes = {tonumber(a), tonumber(b), tonumber(c), tonumber(d)}
    for _, n in ipairs(bytes) do
        if n > 255 then return nil end
    end
    return string.char(unpack(bytes))
end

local function ipv6(s)
    if not s:find(":", 1, true) then return nil end
    local dotted = s:match(":([%d.]+)$")
    if dotted and dotted:find(".", 1, true) then
        local b = ipv4(dotted)
        if not b then return nil end
        local a, c, d, e = b:byte(1, 4)
        s = s:sub(1, -#dotted - 1) .. ("%x:%x"):format(a * 256 + c, d * 256 + e)
    end
    local l, r = s:match("^(.-)::(.-)$")
    local function words(part)
        local out = {}
        if part == "" then return out end
        if part:sub(1, 1) == ":" or part:sub(-1) == ":" or part:find("::", 1, true) then
            return nil
        end
        for word in part:gmatch("[^:]+") do
            if #word > 4 or not word:match("^%x+$") then return nil end
            local n = tonumber(word, 16)
            out[#out + 1] = string.char(math.floor(n / 256), n % 256)
        end
        return out
    end
    if not l then
        local a = words(s)
        return a and #a == 8 and table.concat(a) or nil
    end
    local a, b = words(l), words(r)
    if not a or not b or #a + #b >= 8 then return nil end
    return table.concat(a) .. string.rep(string.char(0, 0), 8 - #a - #b) .. table.concat(b)
end

function M.network(s)
    local address, length = s:match("^([^/]+)/(%d+)$")
    address = address or s
    local raw = ipv4(address) or ipv6(address)
    if not raw then return nil end
    local bits = length and tonumber(length) or #raw * 8
    if bits > #raw * 8 then return nil end
    local bytes = {}
    for i = 1, #raw do
        local step = 2 ^ math.min(8, math.max(0, i * 8 - bits))
        bytes[i] = math.floor(raw:byte(i) / step) * step
    end
    local parts = {}
    if #raw == 4 then
        parts = bytes
    else
        for i = 1, 16, 2 do
            parts[#parts + 1] = ("%x"):format(bytes[i] * 256 + bytes[i + 1])
        end
    end
    return {
        raw = string.char(unpack(bytes)),
        bits = bits,
        cidr = table.concat(parts, #raw == 4 and "." or ":") .. "/" .. bits
    }
end

-- Compile the hostname regex subset to atoms. The matcher uses bounded state
-- per input character, including for repeated wildcards.
function M.regex(s)
    assert(#s > 0 and #s <= 128, "regex length must be 1–128")
    local atoms = {}
    local start = s:sub(1, 1) == "^"
    local finish = false
    local i = start and 2 or 1
    while i <= #s do
        local c = s:sub(i, i)
        if c == "$" and i == #s then
            finish = true
            break
        end
        local p
        if c == "\\" then
            i = i + 1
            c = s:sub(i, i)
            assert(c ~= "" and not c:match("%w"), "unsupported regex escape")
            p = c:gsub("(%W)", "%%%1")
        elseif c == "[" then
            local e = s:find("]", i + 1, true)
            assert(e, "unclosed regex character class")
            local chars = s:sub(i + 1, e - 1)
            assert(chars:match("^%^?[%w._%-]+$"), "unsupported regex character class")
            p = "[" .. chars:lower() .. "]"
            i = e
        elseif c == "." then
            p = "."
        else
            assert(c:match("[%w_%-]"), "unsupported regex operator: " .. c)
            p = c:lower():gsub("(%W)", "%%%1")
        end
        local q = s:sub(i + 1, i + 1)
        if q == "*" or q == "+" or q == "?" then i = i + 1 else q = "" end
        atoms[#atoms + 1] = {p, q}
        i = i + 1
    end
    assert(#atoms > 0, "regex must contain a character")
    return {start, finish, atoms}
end

function M.domain(s)
    s = s:lower():gsub("%.$", "")
    if #s > 253 or not s:find(".", 1, true) or s:find("..", 1, true) or s:match("^[%d.]+$")
        or not s:match("^[%w][%w.%-]*[%w]$") then return nil end
    for label in s:gmatch("[^.]+") do
        if #label > 63 or label:sub(1, 1) == "-" or label:sub(-1) == "-" then return nil end
    end
    return s
end

function M.read_rules(s, rules, library)
    for line in (s .. "\n"):gmatch("([^\n]*)\n") do
        local value = line:match("^%s*(.-)%s*$")
        if value ~= "" and value:sub(1, 1) ~= "#" then
            local kind, name = value:match("^(%a+):(.*)$")
            if library and (kind == "udp" or kind == "tcp") then
                local lo, hi, cidr = name:match("^(%d+)%-(%d+):(.+)$")
                lo, hi = tonumber(lo), tonumber(hi)
                assert(lo and hi and lo >= 1 and hi <= 65535 and lo <= hi, "invalid list port range")
                local net = assert(M.network(cidr), "invalid scoped network: " .. cidr)
                net.proto, net.lo, net.hi = kind == "udp" and 17 or 6, lo, hi
                rules.ip[#rules.ip + 1] = net
            elseif kind == "regex" then
                assert(#rules.regex < 64, "at most 64 regex rules")
                rules.regex[#rules.regex + 1] = M.regex(name)
            elseif kind == "keyword" then
                assert(name:match("^[%w._%-]+$") and #name <= 253, "invalid keyword: " .. value)
                rules.keyword[#rules.keyword + 1] = name:lower()
            else
                local net = M.network(value)
                if net then
                    rules.ip[#rules.ip + 1] = net
                else
                    local host = (kind == "full" and M.domain(name)) or M.domain(value)
                    assert(host, "invalid rule: " .. value)
                    local map = kind == "full" and rules.exact or rules.suffix
                    map[host] = true
                end
            end
        end
    end
end

return M
