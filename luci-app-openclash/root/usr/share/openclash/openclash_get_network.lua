#!/usr/bin/lua

require "nixio"
require "luci.sys"
local util = require "luci.util"
local ntm = require "luci.model.network".init()
local cidr = require "luci.ip"
local fs = require "luci.openclash"
local query_type = arg[1]
local rv = {}
local wan, wan6

if not query_type then os.exit(0) end

-- Discover both IPv4 and IPv6 default-route WAN networks in a single ubus pass
-- instead of enumerating all ubus objects and querying each interface status twice.
local function get_all_wan_both()
	local nets4, nets6 = {}, {}
	local seen4, seen6 = {}, {}
	for _, object in ipairs(util.ubus()) do
		local name = object:match("^network%.interface%.(.+)")
		if name then
			local stat = util.ubus(object, "status", {})
			if stat and stat.route then
				for _, rt in ipairs(stat.route) do
					if not rt.table and rt.mask == 0 then
						if rt.target == "0.0.0.0" and not seen4[name] then
							local net = ntm:get_network(name)
							if net then
								seen4[name] = true
								nets4[#nets4 + 1] = net
							end
						elseif rt.target == "::" and not seen6[name] then
							local net = ntm:get_network(name)
							if net then
								seen6[name] = true
								nets6[#nets6 + 1] = net
							end
						end
					end
				end
			end
		end
	end
	return nets4, nets6
end

local ok = pcall(function() wan, wan6 = get_all_wan_both() end)
if not ok then
	ok = pcall(function() wan = ntm:get_wan_networks(); wan6 = ntm:get_wan6_networks(); end)
end
if not ok then
	ok = pcall(function() wan = { ntm:get_wannet() }; wan6 = { ntm:get_wan6net() }; end)
end
if not ok then
	os.exit(0)
end

if wan then
	rv.wan = {}
	for i = 1, #wan do
		rv.wan[i] = {
			ipaddr  = wan[i]:ipaddr(),
			ip6addr = wan[i]:ip6addr(),
			gwaddr  = wan[i]:gwaddr(),
			netmask = wan[i]:netmask(),
			dns     = wan[i]:dnsaddrs(),
			expires = wan[i]:expires(),
			uptime  = wan[i]:uptime(),
			proto   = wan[i]:proto(),
			ifname  = wan[i]:ifname()
		}
	end
end

if wan6 then
	rv.wan6 = {}
	for i = 1, #wan6 do
		rv.wan6[i] = {
			ip6addr   = wan6[i]:ip6addr(),
			gw6addr   = wan6[i]:gw6addr(),
			dns       = wan6[i]:dns6addrs(),
			ip6prefix = wan6[i]:ip6prefix(),
			uptime    = wan6[i]:uptime(),
			proto     = wan6[i]:proto(),
			ifname    = wan6[i]:ifname()
		}
	end
end

local function collect_field(qtype)
	local out = {}
	local function add(v)
		if v ~= nil and tostring(v) ~= "" then
			out[#out + 1] = tostring(v)
		end
	end
	if qtype == "dns" then
		if rv.wan then
			for o = 1, #rv.wan do
				local dns = rv.wan[o].dns or {}
				for i = 1, #dns do
					if dns[i] ~= rv.wan[o].ipaddr then add(dns[i]) end
				end
			end
		end
	elseif qtype == "dns6" then
		if rv.wan6 then
			for o = 1, #rv.wan6 do
				local dns = rv.wan6[o].dns or {}
				for i = 1, #dns do
					if dns[i] ~= rv.wan6[o].ip6addr then add(dns[i]) end
				end
			end
		end
	elseif qtype == "gateway" then
		if rv.wan then
			for o = 1, #rv.wan do add(rv.wan[o].gwaddr) end
		end
	elseif qtype == "gateway6" then
		if rv.wan6 then
			for o = 1, #rv.wan6 do add(rv.wan6[o].gw6addr) end
		end
	elseif qtype == "dhcp" then
		if rv.wan then
			for o = 1, #rv.wan do
				if rv.wan[o].proto == "dhcp" then add(rv.wan[o].ifname) end
			end
		end
		if rv.wan6 then
			for o = 1, #rv.wan6 do
				if rv.wan6[o].proto == "dhcpv6" then add(rv.wan6[o].ifname) end
			end
		end
	elseif qtype == "pppoe" then
		if rv.wan then
			for o = 1, #rv.wan do
				if rv.wan[o].proto == "pppoe" then add(rv.wan[o].ifname) end
			end
		end
		if rv.wan6 then
			for o = 1, #rv.wan6 do
				if rv.wan6[o].proto == "pppoe" then add(rv.wan6[o].ifname) end
			end
		end
	elseif qtype == "wanip" then
		if rv.wan then
			for o = 1, #rv.wan do
				if rv.wan[o].proto == "pppoe" then add(rv.wan[o].ipaddr) end
			end
		end
	elseif qtype == "wanip6" then
		if rv.wan6 then
			for o = 1, #rv.wan6 do
				if rv.wan6[o].proto == "pppoe" or rv.wan6[o].proto == "dhcpv6" then add(rv.wan6[o].ip6addr) end
			end
		end
	elseif qtype == "lan_cidr" then
		if rv.wan then
			for o = 1, #rv.wan do
				if rv.wan[o].proto ~= "pppoe" and rv.wan[o].ipaddr and rv.wan[o].netmask then
					local ip_obj = cidr.IPv4(rv.wan[o].ipaddr, rv.wan[o].netmask)
					if ip_obj then
						add(ip_obj:network():string() .. "/" .. ip_obj:prefix())
					end
				end
			end
		end
	elseif qtype == "lan_cidr6" then
		if rv.wan6 then
			for o = 1, #rv.wan6 do
				if rv.wan6[o].proto ~= "pppoe" and rv.wan6[o].ip6addr then
					local ip6, prefix = rv.wan6[o].ip6addr:match("([^/]+)/(%d+)")
					if ip6 and prefix then
						local ip6_obj = cidr.IPv6(ip6, tonumber(prefix))
						if ip6_obj then
							add(ip6_obj:network():string() .. "/" .. ip6_obj:prefix())
						end
					end
				end
			end
		end
	end
	return out
end

-- Batch mode: openclash_get_network.lua --eval var1=dns var2=dns6 ...
-- Emits shell-safe assignments so callers can fetch multiple network queries in one Lua/ubus run.
if query_type == "--eval" then
	for idx = 2, #arg do
		local spec = arg[idx]
		local var_name, field = spec:match("^([A-Za-z_][A-Za-z0-9_]*)=(.+)$")
		if var_name and field then
			local vals = collect_field(field)
			local joined = table.concat(vals, "\n")
			print(var_name .. "=" .. util.shellquote(joined))
		end
	end
	os.exit(0)
end

for _, v in ipairs(collect_field(query_type)) do
	print(v)
end

os.exit(0)