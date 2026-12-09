local stage, archive, listing, prefix = arg[1], arg[2], arg[3], arg[4] .. "/"
local strategy = dofile("/usr/share/zapret-select/strategy.lua")
local function quote(s) return "'" .. s:gsub("'", "'\\''") .. "'" end
local members = {}
for entry in io.lines(listing) do
    local name = entry:gsub("^%./", "")
    if name:sub(1, #prefix) == prefix then name = name:sub(#prefix + 1) end
    if name:match("^general[%w .()_%-]*%.bat$") or name == "lua/blobs.lua"
        or name:match("^bin/[%w_.%-]+%.bin$") or name:match("^lists/[%w_.%-]+%.txt$") then
        assert(not members[name], "duplicate archive entry: " .. name)
        members[name] = entry
    end
end

local function extract(name, limit)
    local entry = assert(members[name], "missing archive entry: " .. name)
    local pipe = assert(io.popen("tar -xOzf " .. quote(archive) .. " " .. quote(entry)))
    local contents = pipe:read(limit + 1)
    pipe:close()
    assert(contents and #contents <= limit, "empty or oversized entry: " .. name)
    return contents
end

local function write(name, contents)
    local file = assert(io.open(stage .. "/" .. name, "wb"))
    assert(file:write(contents))
    assert(file:close())
end

local names = {}
local manifest = extract("lua/blobs.lua", 24000)
for name, file in manifest:gmatch('([%w_]+)%s*=%s*"([%w_.%-]+%.bin)"') do
    assert(not names[name], "duplicate blob name: " .. name)
    names[name] = file
end
assert(next(names), "Flowseal blob manifest format changed")

local catalog, loaded, blobs = {}, {}, {}
for filename in pairs(members) do
    if filename:match("%.bat$") then
        local ok, err = pcall(function()
            local raw = strategy.windows(extract(filename, 24000))
            local parsed = strategy.parse(raw, true)
            for name in pairs(parsed.lists) do
                local path = "lists/" .. name
                if not loaded[path] then
                    write(path, extract(path, 1024 * 1024))
                    loaded[path] = true
                end
            end
            for name, file in pairs(names) do
                if parsed.blobs[name] then
                    local path = "bin/" .. file
                    if not loaded[path] then
                        write(path, extract(path, 65536))
                        loaded[path] = true
                    end
                    blobs[name] = file
                end
            end
            local id = filename:sub(1, -5):lower():gsub("[^%w]+", "_"):gsub("_$", "")
            assert(not catalog[id], "duplicate preset identifier: " .. id)
            write("profiles/" .. id, raw .. "\n")
            catalog[id] = filename:sub(1, -5)
        end)
        if not ok then io.stderr:write("Пропуск " .. filename .. " — " .. tostring(err) .. "\n") end
    end
end
assert(next(catalog), "release contains no compatible presets")
local function serialize(map, delimiter)
    local lines = {}
    for key, value in pairs(map) do lines[#lines + 1] = key .. delimiter .. value end
    table.sort(lines)
    return table.concat(lines, "\n") .. "\n"
end
write("catalog", serialize(catalog, "\t"))
write("blobs", serialize(blobs, " "))
