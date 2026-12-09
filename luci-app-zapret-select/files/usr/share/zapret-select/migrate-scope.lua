local uci = require("uci").cursor()
local cfg = "zapret_select"
local settings = uci:get_all(cfg, "main")
if not settings or settings.scope_version == "2" then return end

local lists = {}
uci:foreach(cfg, "rules", function(row)
    if row.enabled ~= "0" then lists[#lists + 1] = row[".name"] end
end)

uci:foreach(cfg, "strategy", function(row)
    local id = row[".name"]
    if settings.targets and row.targets == nil then
        assert(uci:set(cfg, id, "targets", settings.targets))
    end
    if settings.builtin and row.builtin == nil then
        local builtin = settings.builtin
        assert(uci:set(cfg, id, "builtin", type(builtin) == "table" and builtin or {builtin}))
    end
    if #lists > 0 and row.rule_list == nil then
        assert(uci:set(cfg, id, "rule_list", lists))
    end
end)
assert(uci:set(cfg, "main", "scope_version", "2"))
assert(uci:save(cfg))
assert(uci:commit(cfg))
