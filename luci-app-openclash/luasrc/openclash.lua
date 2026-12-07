--[[
LuCI - Filesystem tools

Description:
A module offering often needed filesystem manipulation functions

FileId:
$Id$

License:
Copyright 2008 Steven Barth <steven@midlink.org>

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

	http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.

]]--

local io    = require "io"
local os    = require "os"
local ltn12 = require "luci.ltn12"
local nixio = require "nixio"
local fs	= require "nixio.fs"
local nutil = require "nixio.util"

local uci = require "luci.model.uci".cursor()
local SYS  = require "luci.sys"
-- The section types used to be written with a hyphen, convert the stored package once.
-- Check file mtime against a /tmp stamp and inspect in-process via nixio.fs to avoid
-- spawning /bin/sh + grep on every LuCI HTTP request.
do
	local function migrate_uci_hyphens(path, stamp)
		local st = fs.stat(path)
		if not st or st.type ~= "reg" then return end
		local key = tostring(st.mtime) .. ":" .. tostring(st.size)
		if stamp and fs.readfile(stamp) == key then return end
		local raw = fs.readfile(path)
		if raw and (raw:find("\nconfig proxy-groups", 1, true)
			or raw:find("\nconfig proxy-providers", 1, true)
			or raw:sub(1, 19) == "config proxy-groups"
			or raw:sub(1, 22) == "config proxy-providers") then
			local updated = raw
				:gsub("(\n)config proxy%-groups", "%1config proxy_groups")
				:gsub("(\n)config proxy%-providers", "%1config proxy_providers")
				:gsub("^config proxy%-groups", "config proxy_groups")
				:gsub("^config proxy%-providers", "config proxy_providers")
			if updated ~= raw then
				local tmp = path .. ".oc_mig"
				if fs.writefile(tmp, updated) then
					if st.modedec then fs.chmod(tmp, st.modedec) end
					fs.move(tmp, path)
					st = fs.stat(path)
					key = st and (tostring(st.mtime) .. ":" .. tostring(st.size)) or key
				else
					fs.unlink(tmp)
				end
			end
		end
		if stamp then fs.writefile(stamp, key) end
	end
	migrate_uci_hyphens("/etc/config/openclash", "/tmp/.openclash_uci_migrated")
	migrate_uci_hyphens("/tmp/.uci/openclash", nil)
end
local HTTP = require "luci.http"
local json = require "luci.jsonc"
local UTIL = require "luci.util"
local i18n = require "luci.i18n"

local type  = type
local pairs = pairs
local string  = string
local tonumber = tonumber
local tostring = tostring
local table = table
local math = math
local pcall = pcall
local ipairs = ipairs
local b64chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'

local _cached_lanip = nil
local _cached_ps_cmd = nil
local _cached_pkg_type = nil
local _etag_cache_mtime = nil
local _etag_time_by_path = nil

--- LuCI filesystem library.
module "luci.openclash"

--- Browser-like User-Agent for plugin HTTP requests, some endpoints reject curl's default.
user_agent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36"

--- sec-ch-ua client hint of user_agent, the Chrome version has to be bumped together.
user_agent_ch_ua = '"Google Chrome";v="156", "Chromium";v="156", "Not.A/Brand";v="24"'

--- Test for file access permission on given path.
-- @class		function
-- @name		access
-- @param str	String value containing the path
-- @return		Number containing the return code, 0 on sucess or nil on error
-- @return		String containing the error description (if any)
-- @return		Number containing the os specific errno (if any)
access = fs.access

--- Evaluate given shell glob pattern and return a table containing all matching
-- file and directory entries.
-- @class			function
-- @name			glob
-- @param filename	String containing the path of the file to read
-- @return			Table containing file and directory entries or nil if no matches
-- @return			String containing the error description (if no matches)
-- @return			Number containing the os specific errno (if no matches)
function glob(...)
	local iter, code, msg = fs.glob(...)
	if iter then
		return nutil.consume(iter)
	else
		return nil, code, msg
	end
end

--- Checks wheather the given path exists and points to a regular file.
-- @param filename	String containing the path of the file to test
-- @return			Boolean indicating wheather given path points to regular file
function isfile(filename)
	return fs.stat(filename, "type") == "reg"
end

--- Checks wheather the given path exists and points to a directory.
-- @param dirname	String containing the path of the directory to test
-- @return			Boolean indicating wheather given path points to directory
function isdirectory(dirname)
	return fs.stat(dirname, "type") == "dir"
end

--- Read the whole content of the given file into memory.
-- @param filename	String containing the path of the file to read
-- @return			String containing the file contents or nil on error
-- @return			String containing the error message on error
-- Wrapped readfile: if file is age-encrypted, try to decrypt with matching UCI secret first
function readfile(filename)
	local content, err = fs.readfile(filename)
	if not content then return nil, err end
	if content:sub(1, 1024):find("BEGIN AGE ENCRYPTED FILE", 1, true) then
		local keys = get_age_keys(filename)
		if keys and keys.secret and keys.secret ~= "" then
			return age_decrypt(keys.secret, content) or content
		else
			return content
		end
	end
	return content
end

--- Write the contents of given string to given file.
-- @param filename	String containing the path of the file to read
-- @param data		String containing the data to write
-- @return			Boolean containing true on success or nil on error
-- @return			String containing the error message on error
-- Wrapped writefile: if public key exists for filename, encrypt before writing
function writefile(filename, data)
	local keys = get_age_keys(filename)
	if keys and keys.public and keys.public ~= "" then
		return fs.writefile(filename, age_encrypt(keys.public, data) or data)
	end
	return fs.writefile(filename, data)
end

--- Copies a file.
-- @param source	Source file
-- @param dest		Destination
-- @return			Boolean containing true on success or nil on error
copy = fs.datacopy

--- Renames a file.
-- @param source	Source file
-- @param dest		Destination
-- @return			Boolean containing true on success or nil on error
rename = fs.move

--- Get the last modification time of given file path in Unix epoch format.
-- @param path	String containing the path of the file or directory to read
-- @return		Number containing the epoch time or nil on error
-- @return		String containing the error description (if any)
-- @return		Number containing the os specific errno (if any)
function mtime(path)
	return fs.stat(path, "mtime")
end

--- Set the last modification time  of given file path in Unix epoch format.
-- @param path	String containing the path of the file or directory to read
-- @param mtime	Last modification timestamp
-- @param atime Last accessed timestamp
-- @return		0 in case of success nil on error
-- @return		String containing the error description (if any)
-- @return		Number containing the os specific errno (if any)
function utime(path, mtime, atime)
	return fs.utimes(path, atime, mtime)
end

--- Return the last element - usually the filename - from the given path with
-- the directory component stripped.
-- @class		function
-- @name		basename
-- @param path	String containing the path to strip
-- @return		String containing the base name of given path
-- @see			dirname
basename = fs.basename

--- Return the directory component of the given path with the last element
-- stripped of.
-- @class		function
-- @name		dirname
-- @param path	String containing the path to strip
-- @return		String containing the directory component of given path
-- @see			basename
dirname = fs.dirname

--- Return a table containing all entries of the specified directory.
-- @class		function
-- @name		dir
-- @param path	String containing the path of the directory to scan
-- @return		Table containing file and directory entries or nil on error
-- @return		String containing the error description on error
-- @return		Number containing the os specific errno on error
function dir(...)
	local iter, code, msg = fs.dir(...)
	if iter then
		local t = nutil.consume(iter)
		t[#t+1] = "."
		t[#t+1] = ".."
		return t
	else
		return nil, code, msg
	end
end

--- Entry names of the given directory, sorted case-insensitively and never nil.
--- glob() returns nil for an empty directory, which broke callers that iterated the
--- result with ipairs; hidden entries (leading dot) are skipped like a shell glob.
--- @param path String containing the path of the directory to scan
--- @return Table containing the entry names
function listdir(path)
	local names = {}
	for _, name in ipairs(dir(path) or {}) do
		if name:sub(1, 1) ~= "." then
			names[#names + 1] = name
		end
	end
	table.sort(names, function(a, b) return string.lower(a) < string.lower(b) end)
	return names
end

--- Create a new directory, recursively on demand.
-- @param path		String with the name or path of the directory to create
-- @param recursive	Create multiple directory levels (optional, default is true)
-- @return			Number with the return code, 0 on sucess or nil on error
-- @return			String containing the error description on error
-- @return			Number containing the os specific errno on error
function mkdir(path, recursive)
	return recursive and fs.mkdirr(path) or fs.mkdir(path)
end

--- Remove the given empty directory.
-- @class		function
-- @name		rmdir
-- @param path	String containing the path of the directory to remove
-- @return		Number with the return code, 0 on sucess or nil on error
-- @return		String containing the error description on error
-- @return		Number containing the os specific errno on error
rmdir = fs.rmdir

local stat_tr = {
	reg = "regular",
	dir = "directory",
	lnk = "link",
	chr = "character device",
	blk = "block device",
	fifo = "fifo",
	sock = "socket"
}
--- Get information about given file or directory.
-- @class		function
-- @name		stat
-- @param path	String containing the path of the directory to query
-- @return		Table containing file or directory properties or nil on error
-- @return		String containing the error description on error
-- @return		Number containing the os specific errno on error
function stat(path, key)
	local data, code, msg = fs.stat(path)
	if data then
		data.mode = data.modestr
		data.type = stat_tr[data.type] or "?"
	end
	return key and data and data[key] or data, code, msg
end

--- Set permissions on given file or directory.
-- @class		function
-- @name		chmod
-- @param path	String containing the path of the directory
-- @param perm	String containing the permissions to set ([ugoa][+-][rwx])
-- @return		Number with the return code, 0 on sucess or nil on error
-- @return		String containing the error description on error
-- @return		Number containing the os specific errno on error
chmod = fs.chmod

--- Create a hard- or symlink from given file (or directory) to specified target
-- file (or directory) path.
-- @class			function
-- @name			link
-- @param path1		String containing the source path to link
-- @param path2		String containing the destination path for the link
-- @param symlink	Boolean indicating wheather to create a symlink (optional)
-- @return			Number with the return code, 0 on sucess or nil on error
-- @return			String containing the error description on error
-- @return			Number containing the os specific errno on error
function link(src, dest, sym)
	return sym and fs.symlink(src, dest) or fs.link(src, dest)
end

--- Remove the given file.
-- @class		function
-- @name		unlink
-- @param path	String containing the path of the file to remove
-- @return		Number with the return code, 0 on sucess or nil on error
-- @return		String containing the error description on error
-- @return		Number containing the os specific errno on error
unlink = fs.unlink

--- Retrieve target of given symlink.
-- @class		function
-- @name		readlink
-- @param path	String containing the path of the symlink to read
-- @return		String containing the link target or nil on error
-- @return		String containing the error description on error
-- @return		Number containing the os specific errno on error
readlink = fs.readlink

function filename(str)
	if not str then
		return nil
	end
	local idx = str:match(".+()%.%w+$")
	if idx then
		return str:sub(1, idx-1)
	else
		return str
	end
end

--- Every name a directory entry may use is accepted, so configs created by older versions
--- or by the shell stay usable; only path separators, control bytes (they break crontab
--- lines and shell arguments) and hidden names (leading dot, never listed) are rejected.
function is_safe_filename(name)
	if type(name) ~= "string" or name == "" or #name > 255 or name:sub(1, 1) == "." then
		return false
	end
	return name:find("[/%z\1-\31\127]") == nil
end

function filesize(e)
	local t=0
	local a={' KB',' MB',' GB',' TB',' PB'}
	if e < 0 then
		e = -e
	end
	repeat
		e=e/1024
		t=t+1
	until(e<=1024)
	return string.format("%.1f",e)..a[t] or "0.0 KB"
end

function lanip(loopback)
	if loopback then
		return "127.0.0.1"
	end
	if _cached_lanip and _cached_lanip ~= "" then
		return _cached_lanip
	end
	local lan_int_name = uci:get("openclash", "@overwrite[0]", "lan_interface_name") or uci:get("openclash", "config", "lan_interface_name") or "0"
	local lan_ip
	if lan_int_name == "0" then
		local raw_ip = uci:get("network", "lan", "ipaddr")
		if type(raw_ip) == "table" then
			raw_ip = raw_ip[1]
		end
		if type(raw_ip) == "string" and raw_ip ~= "" then
			lan_ip = raw_ip:match("^([^/%s]+)")
		end
	end
	if (not lan_ip or lan_ip == "") and nixio.getifaddrs then
		local ok, ifaddrs = pcall(nixio.getifaddrs)
		if ok and type(ifaddrs) == "table" then
			local target_if = (lan_int_name ~= "0" and lan_int_name ~= "") and lan_int_name
				or uci:get("network", "lan", "device")
				or uci:get("network", "lan", "ifname")
				or "br-lan"
			local fallback_ip
			for _, ifa in ipairs(ifaddrs) do
				if ifa.family == "inet" and ifa.addr and ifa.addr ~= "127.0.0.1" then
					if ifa.name == target_if then
						lan_ip = ifa.addr
						break
					elseif not fallback_ip and ifa.broadaddr and not (ifa.flags and ifa.flags.loopback) then
						fallback_ip = ifa.addr
					end
				end
			end
			if (not lan_ip or lan_ip == "") and lan_int_name == "0" then
				lan_ip = fallback_ip
			end
		end
	end
	if not lan_ip or lan_ip == "" then
		if lan_int_name ~= "0" then
			lan_ip = SYS.exec(string.format("ip address show %s 2>/dev/null | grep -w 'inet' 2>/dev/null | grep -Eo 'inet [0-9\.]+' | awk '{print $2}' | head -1 | tr -d '\n'", UTIL.shellquote(lan_int_name)))
		else
			lan_ip = SYS.exec("ip address show $(uci -q -p /tmp/state get network.lan.ifname || uci -q -p /tmp/state get network.lan.device) | grep -w 'inet'  2>/dev/null | grep -Eo 'inet [0-9\.]+' | awk '{print $2}' | head -1 | tr -d '\n'")
		end
	end
	if not lan_ip or lan_ip == "" then
		lan_ip = SYS.exec("ip addr show 2>/dev/null | grep -w 'inet' | grep 'global' | grep 'brd' | grep -Eo 'inet [0-9\.]+' | awk '{print $2}' | head -n 1 | tr -d '\n'")
	end
	if lan_ip and lan_ip ~= "" then
		_cached_lanip = lan_ip
	end
	return lan_ip
end

function find_case_insensitive_path(path)
	local dir = dirname(path)
	local base = basename(path)
	local files = dir and fs.dir(dir)
	if not files then
		return nil
	end

	for f in files do
		if f:lower() == base:lower() then
			return dir .. "/" .. f
		end
	end
	return nil
end

local function read_etag_timestamp_map()
	local etag_file = "/etc/openclash/history/etag"
	local st = fs.stat(etag_file)
	if not st then
		_etag_cache_mtime = nil
		_etag_time_by_path = nil
		return nil
	end
	local key = tostring(st.mtime) .. ":" .. tostring(st.size)
	if _etag_cache_mtime == key and _etag_time_by_path then
		return _etag_time_by_path
	end
	local raw = fs.readfile(etag_file)
	if not raw then return nil end
	local map = {}
	local cur_path, cur_time
	local function flush_section()
		if cur_path and cur_path ~= "" and cur_time and cur_time ~= "" then
			map[cur_path] = cur_time
		end
		cur_path, cur_time = nil, nil
	end
	for line in raw:gmatch("[^\r\n]+") do
		if line:sub(1, 1) == "[" then
			flush_section()
		elseif line:sub(1, 5) == "path=" then
			cur_path = line:sub(6):gsub('^"', ''):gsub('"$', '')
		elseif line:sub(1, 5) == "time=" then
			cur_time = line:sub(6):gsub('^"', ''):gsub('"$', '')
		end
	end
	flush_section()
	_etag_cache_mtime = key
	_etag_time_by_path = map
	return map
end

function get_resourse_mtime(path)
	local real_path = path
	if not fs.access(path) then
		local found = find_case_insensitive_path(path)
		if found then
			real_path = found
		elseif uci_get_config("config", "small_flash_memory") == "1" then
			local fallback_path = path:gsub("^/etc/openclash/", "/tmp/etc/openclash/")
			local fallback_found = find_case_insensitive_path(fallback_path)
			if fallback_found then
				real_path = fallback_found
			else
				return "File Not Exist"
			end
		else
			return "File Not Exist"
		end
	end
	local file = fs.readlink(real_path) or real_path
	local etag_map = read_etag_timestamp_map()
	local resourse_etag_version = etag_map and etag_map[file]
	if resourse_etag_version and resourse_etag_version ~= "" then
		return resourse_etag_version
	end
	local file_mtime = mtime(file)
	local resourse_version = file_mtime and os.date("%Y-%m-%d %H:%M:%S", file_mtime)
	if resourse_version and resourse_version ~= "" then
		return resourse_version
	end
	return "Unknown"
end

function uci_get_config(section, key)
	local val
	if section == "config" then
		val = uci:get("openclash", "@overwrite[0]", key)
	end
	if val == nil then
		val = uci:get("openclash", section, key)
	end
	return val
end

--- Runs an account command of the core. The request goes over stdin, which keeps its
-- contents out of the process list; the reply is one JSON object.
-- @param command	Command name
-- @param request	Table with the request fields
-- @return			Decoded reply, or nil when the core gave none
function oix_cli(command, request)
	local core = "/etc/openclash/core/clash_meta"
	if uci_get_config("config", "small_flash_memory") == "1" then
		core = "/tmp/etc/openclash/core/clash_meta"
	end
	if not fs.access(core) then
		return nil
	end
	-- A core without the oix dispatcher treats the subcommand as a config path and
	-- starts a server, so the version has to be checked before anything is run.
	if not string.find(SYS.exec(UTIL.shellquote(core) .. " -v 2>/dev/null") or "", "oix", 1, true) then
		return nil
	end
	local temporary = (SYS.exec("mktemp /tmp/.oix_cli.XXXXXX 2>/dev/null") or ""):match("^(%S+)")
	if not temporary then
		return nil
	end
	request = request or {}
	-- Only an already running local core may supply the fallback route.
	if SYS.call("pidof clash >/dev/null 2>&1") == 0 then
		local port = tonumber(uci_get_config("config", "mixed_port") or "7893")
		if port and port > 0 and port <= 65535 and port == math.floor(port) then
			local credentials = ""
			uci:foreach("openclash", "authentication", function(section)
				if (section.enabled == nil or section.enabled == "1") and section.username and section.username ~= ""
					and section.password and section.password ~= "" then
					credentials = HTTP.urlencode(section.username) .. ":" .. HTTP.urlencode(section.password) .. "@"
					return false
				end
			end)
			request.proxy = "http://" .. credentials .. "127.0.0.1:" .. port
		end
	end
	local payload = json.stringify(request)
	if payload == "[]" then
		payload = "{}"
	end
	local out
	if fs.writefile(temporary, payload) then
		out = SYS.exec(string.format("OIX_CLIENT=openclash OIX_DEVICE_KEY_DIR=/etc/openclash CLASH_HOME_DIR=/etc/openclash %s oix %s < %s 2>/dev/null",
			UTIL.shellquote(core), command, UTIL.shellquote(temporary)))
	end
	fs.remove(temporary)
	local ok, reply = pcall(json.parse, out or "")
	if not ok or type(reply) ~= "table" then
		return nil
	end
	if reply.code == "usage" then
		return nil
	end
	return reply
end

--- Appends one line to the plugin log without going through a shell.
function append_log(line, path)
	local file = io.open(path or "/tmp/openclash.log", "a")
	if file then
		file:write((tostring(line):gsub("%c", " ")), "\n")
		file:close()
	end
end

--- Decode HTTP/1.1 chunked response payload in pure Lua.
local function decode_chunked_body(raw)
	local out = {}
	local pos = 1
	local len = #raw
	while pos <= len do
		local crlf = raw:find("\r\n", pos, true)
		if not crlf then break end
		local size_hex = raw:sub(pos, crlf - 1):match("^%s*([0-9a-fA-F]+)")
		local chunk_size = size_hex and tonumber(size_hex, 16)
		if not chunk_size or chunk_size == 0 then break end
		local chunk_start = crlf + 2
		local chunk_end = chunk_start + chunk_size - 1
		if chunk_end > len then
			out[#out + 1] = raw:sub(chunk_start)
			break
		end
		out[#out + 1] = raw:sub(chunk_start, chunk_end)
		pos = chunk_end + 3
	end
	return table.concat(out)
end

--- Direct in-process HTTP/1.1 request to the local Clash/Mihomo controller via nixio.socket.
-- Eliminates /bin/sh + curl/wget fork overhead (40-120ms per request on embedded routers)
-- and returns both the decoded body and HTTP status code.
-- @param method     HTTP method ("GET", "POST", "PUT", "PATCH", "DELETE")
-- @param host       IPv4 or IPv6 literal (e.g. "127.0.0.1" or "192.168.1.1")
-- @param port       Controller port number or numeric string
-- @param secret     Controller secret (Bearer token, may be nil/"")
-- @param path       Request path starting with "/" (e.g. "/configs")
-- @param body       Optional request payload string
-- @param timeout_ms Total timeout in milliseconds (default 2000)
-- @return           response_body (string or nil), status_code (number or nil)
function core_api_request(method, host, port, secret, path, body, timeout_ms)
	local port_num = tonumber(port)
	if not host or host == "" or not port_num or port_num < 1 or port_num > 65535 then
		return nil, nil
	end
	if not nixio.socket or not nixio.poll then
		local out = SYS.exec(core_api_command("-m 3", method, secret, host, port_num, path, body or "") .. " 2>/dev/null")
		if out == nil then return nil, nil end
		return out, 200
	end

	local clean_host = tostring(host):match("^%[(.+)%]$") or tostring(host)
	local family
	if clean_host:match("^%d+%.%d+%.%d+%.%d+$") then
		family = "inet"
	elseif clean_host:find(":", 1, true) then
		family = "inet6"
	else
		-- Non-IP hostname: resolve via nixio.getaddrinfo if available
		if nixio.getaddrinfo then
			local ok_ai, res = pcall(nixio.getaddrinfo, clean_host, "any", tostring(port_num))
			if ok_ai and type(res) == "table" and res[1] and res[1].address then
				clean_host = res[1].address
				family = res[1].family or (clean_host:find(":", 1, true) and "inet6" or "inet")
			end
		end
		if not family then
			local out = SYS.exec(core_api_command("-m 3", method, secret, host, port_num, path, body or "") .. " 2>/dev/null")
			if out == nil then return nil, nil end
			return out, 200
		end
	end

	local sock = nixio.socket(family, "stream")
	if not sock then
		return nil, nil
	end

	local total_ms = tonumber(timeout_ms) or 2000
	local connect_ms = math.min(total_ms, 1000)
	local EINPROGRESS = nixio.const and nixio.const.EINPROGRESS
	local EINTR = nixio.const and nixio.const.EINTR

	local function close_sock()
		if sock then
			pcall(sock.close, sock)
			sock = nil
		end
	end

	sock:setblocking(false)
	local ok_conn, conn_err = sock:connect(clean_host, port_num)
	if ok_conn ~= true then
		if ok_conn == nil and EINPROGRESS and conn_err ~= EINPROGRESS and conn_err ~= EINTR then
			close_sock()
			return nil, nil
		end
		local pfds = { { fd = sock, events = nixio.poll_flags("out", "err", "hup") } }
		local nfds = nixio.poll(pfds, connect_ms)
		if not nfds or nfds <= 0 then
			close_sock()
			return nil, nil
		end
		local serr = sock:getopt("socket", "error")
		if tonumber(serr) ~= 0 then
			close_sock()
			return nil, nil
		end
	end

	local host_hdr = family == "inet6" and ("[" .. clean_host .. "]:" .. port_num) or (clean_host .. ":" .. port_num)
	local req_lines = {
		string.format("%s %s HTTP/1.1", tostring(method or "GET"), tostring(path or "/")),
		"Host: " .. host_hdr,
		"Accept: application/json",
		"Connection: close"
	}
	local sec_str = tostring(secret or ""):gsub("[\r\n]", "")
	if sec_str ~= "" then
		req_lines[#req_lines + 1] = "Authorization: Bearer " .. sec_str
	end
	if body ~= nil then
		body = tostring(body)
		req_lines[#req_lines + 1] = "Content-Type: application/json"
		req_lines[#req_lines + 1] = "Content-Length: " .. tostring(#body)
	end
	local raw_req = table.concat(req_lines, "\r\n") .. "\r\n\r\n" .. (body or "")

	local remaining_ms = total_ms
	while #raw_req > 0 do
		local sent, serr = sock:send(raw_req)
		if type(sent) == "number" and sent > 0 then
			raw_req = raw_req:sub(sent + 1)
		elseif sent == false or (sent == nil and EINTR and serr == EINTR) then
			local step = math.min(remaining_ms, 250)
			if step <= 0 then
				close_sock()
				return nil, nil
			end
			local nfds = nixio.poll({ { fd = sock, events = nixio.poll_flags("out", "err", "hup") } }, step)
			remaining_ms = remaining_ms - step
			if not nfds or nfds <= 0 then
				close_sock()
				return nil, nil
			end
		else
			close_sock()
			return nil, nil
		end
	end

	local chunks = {}
	local in_flags = nixio.poll_flags("in", "hup", "err")
	while remaining_ms > 0 do
		local step = math.min(remaining_ms, 500)
		local nfds = nixio.poll({ { fd = sock, events = in_flags } }, step)
		if nfds and nfds > 0 then
			while true do
				local chunk, rerr = sock:recv(8192)
				if type(chunk) == "string" then
					if #chunk == 0 then
						close_sock()
						remaining_ms = 0
						break
					end
					chunks[#chunks + 1] = chunk
				elseif chunk == false then
					break
				elseif EINTR and rerr == EINTR then
					-- interrupted, retry recv
				else
					close_sock()
					remaining_ms = 0
					break
				end
			end
		elseif nfds == 0 then
			remaining_ms = remaining_ms - step
		else
			break
		end
	end
	close_sock()

	local resp = table.concat(chunks)
	if resp == "" then
		return nil, nil
	end
	local hdr_end = resp:find("\r\n\r\n", 1, true)
	if not hdr_end then
		return nil, nil
	end
	local hdr_block = resp:sub(1, hdr_end - 1)
	local resp_body = resp:sub(hdr_end + 4)
	local status_code = tonumber(hdr_block:match("^HTTP/1%.%d%s+(%d+)"))
	if not status_code then
		return nil, nil
	end
	if hdr_block:lower():find("transfer%-encoding:%s*chunked") then
		resp_body = decode_chunked_body(resp_body)
	end
	return resp_body, status_code
end

--- A curl command for the core's controller.
function core_api_command(timing, method, secret, host, port, path, body)
	return string.format("curl -sL %s -H 'Content-Type: application/json' -H %s -X%s %s -d %s", timing,
		UTIL.shellquote("Authorization: Bearer " .. tostring(secret or "")), method,
		UTIL.shellquote("http://" .. tostring(host) .. ":" .. tostring(port) .. path), UTIL.shellquote(body))
end

--- Files rebuilt at the next start, and what an interrupted write of them left behind.
-- Archives store member names with "./", and BusyBox matches the whole name.
local function rebuilt_files(extra)
	local patterns = {}
	for _, name in ipairs({".oix_age_key*", "..oix_age_key*", ".oix_device_id*", "..oix_device_id*",
		"proxy_provider/oixCloud", "proxy_provider/.oixCloud.tmp-*"}) do
		patterns[#patterns + 1] = UTIL.shellquote(name)
		patterns[#patterns + 1] = UTIL.shellquote("./" .. name)
	end
	if extra then
		patterns[#patterns + 1] = UTIL.shellquote(extra)
	end
	return table.concat(patterns, " ")
end

--- Writes an archive of the plugin directory to stdout, without the rebuilt files.
function backup_command(target, extra)
	local root, list = "/etc/openclash/", "/tmp/oc_exclude.txt"
	return string.format("printf '%%s\\n' %s > %s && exec tar -C %s -X %s -cz %s 2>/dev/null",
		rebuilt_files(extra), UTIL.shellquote(list), UTIL.shellquote(root), UTIL.shellquote(list), target)
end

function get_file_path_from_request()
	local file_path = HTTP.formvalue("file")

	if not file_path or file_path == "" then
		local referer = HTTP.getenv("HTTP_REFERER")
		if referer then
			local file_value = referer:match("[?&]file=([^&]*)")
			if file_value and file_value ~= "" then
				file_path = HTTP.urldecode(file_value)
			end
		end
	end

	if file_path == "/" or file_path == "" then
		file_path = nil
	end

	return file_path
end

function restore_backup(archive)
	local root, config_path = "/etc/openclash/", "/etc/config/openclash"
	local quoted = UTIL.shellquote(archive)
	local listfile = "/tmp/oc_restore.list"
	local excludefile = "/tmp/oc_restore.exclude"
	-- list the archive before touching /etc/openclash: a broken upload used to report
	-- success because every tar/mv error was discarded, and members with absolute or
	-- parent-relative paths must not be extracted
	local tarok = SYS.call("tar tzf " .. quoted .. " >" .. listfile .. " 2>/dev/null") == 0
	local has_members = SYS.call("grep -q . " .. listfile) == 0
	local has_config = SYS.call("grep -Fxq './openclash' " .. listfile) == 0
	local unsafe = SYS.call("grep -qE '(^|/)\\.\\./|^/' " .. listfile) == 0
	local restored = false
	if tarok and has_members and has_config and not unsafe then
		SYS.call(string.format("printf '%%s\\n' %s > %s", rebuilt_files(), excludefile))
		if SYS.call(string.format("tar -C %s -X %s -xzf %s >/dev/null 2>&1", UTIL.shellquote(root), excludefile, quoted)) == 0 then
			restored = SYS.call(string.format("mv -f %s %s >/dev/null 2>&1", UTIL.shellquote(root .. "openclash"), UTIL.shellquote(config_path))) == 0
		end
	end
	SYS.call("rm -f " .. listfile .. " " .. excludefile)
	return restored
end

function get_age_keys(file)
	local name = filename(basename(file))
	local pub, sec
	uci:foreach("openclash", "config_age_secret", function(s)
		if s and s.name and s.name == name and (not s.hidden or (s.hidden ~= "true")) then
			if not pub and s.public then pub = s.public end
			if not sec and s.secret then sec = s.secret end
			if pub and sec then
				return false
			end
		end
	end)
	return { public = pub, secret = sec }
end

function age_encrypt(public, content)
	if not public or public == "" or not content then return nil end

	local tmp_in = os.tmpname()
	local tmp_out = os.tmpname()
	local f = io.open(tmp_in, "w")
	if not f then return nil end
	f:write(content)
	f:close()

	local cmd = string.format(
		"/etc/openclash/core/clash_meta age encrypt %s %s %s 2>/dev/null",
		UTIL.shellquote(public), UTIL.shellquote(tmp_in), UTIL.shellquote(tmp_out)
	)
	os.execute(cmd)

	local out = nil
	local f_out = io.open(tmp_out, "r")
	if f_out then
		out = f_out:read("*a") or ""
		f_out:close()
	end

	os.remove(tmp_in)
	os.remove(tmp_out)

	return out
end

function age_decrypt(secret, content)
	if not secret or secret == "" or not content then return nil end

	local tmp_in = os.tmpname()
	local tmp_out = os.tmpname()
	local f = io.open(tmp_in, "w")
	if not f then return nil end
	f:write(content)
	f:close()

	local cmd = string.format(
		"/etc/openclash/core/clash_meta age decrypt %s %s %s 2>/dev/null",
		UTIL.shellquote(secret), UTIL.shellquote(tmp_in), UTIL.shellquote(tmp_out)
	)
	os.execute(cmd)

	local out = nil
	local f_out = io.open(tmp_out, "r")
	if f_out then
		out = f_out:read("*a") or ""
		f_out:close()
	end

	os.remove(tmp_in)
	os.remove(tmp_out)

	return out
end

function decode64(data)
	if not data then return nil end
	data = data:gsub('[%s]', ''):gsub('%-', '+'):gsub('_', '/')
	local rem = #data % 4
	if rem == 2 then
		data = data .. "=="
	elseif rem == 3 then
		data = data .. "="
	elseif rem ~= 0 then
		return nil
	end

	local out = {}
	for i = 1, #data, 4 do
		local c1, c2, c3, c4 = data:byte(i, i+3)
		local f1 = c1 and b64chars:find(string.char(c1), 1, true)
		local f2 = c2 and b64chars:find(string.char(c2), 1, true)
		if not f1 or not f2 then return nil end
		local i1 = f1 - 1
		local i2 = f2 - 1
		local i3, i4 = -1, -1
		if c3 ~= 61 then
			local f3 = c3 and b64chars:find(string.char(c3), 1, true)
			if not f3 then return nil end
			i3 = f3 - 1
		end
		if c4 ~= 61 then
			local f4 = c4 and b64chars:find(string.char(c4), 1, true)
			if not f4 then return nil end
			i4 = f4 - 1
		end

		local x = i1 * 0x40000 + i2 * 0x1000
		if i3 >= 0 then x = x + i3 * 0x40 end
		if i4 >= 0 then x = x + i4 end

		table.insert(out, string.char(math.floor(x / 0x10000) % 0x100))
		if i3 >= 0 then
			table.insert(out, string.char(math.floor(x / 0x100) % 0x100))
		end
		if i4 >= 0 then
			table.insert(out, string.char(x % 0x100))
		end
	end

	return table.concat(out)
end

function config_refs(old_file_name, new_file_name)
	if not old_file_name or old_file_name == "" then return end
	local old_name_no_ext = filename(basename(old_file_name))
	local old_file_full = basename(old_file_name)
	local is_rename = new_file_name and new_file_name ~= ""
	local new_name_no_ext, new_file_full

	if is_rename then
		new_name_no_ext = filename(basename(new_file_name))
		new_file_full = basename(new_file_name)
	end

	uci:foreach("openclash", "config_subscribe",
		function(s)
			if s.name == old_name_no_ext then
				if is_rename then
					if old_name_no_ext ~= new_name_no_ext then
						uci:set("openclash", s[".name"], "name", new_name_no_ext)
					end
				else
					uci:delete("openclash", s[".name"])
				end
			end
		end
	)

	uci:foreach("openclash", "subscribe_info",
		function(s)
			if s.name == old_name_no_ext then
				if is_rename then
					if old_name_no_ext ~= new_name_no_ext then
						uci:set("openclash", s[".name"], "name", new_name_no_ext)
					end
				else
					uci:delete("openclash", s[".name"])
				end
			end
		end
	)

	uci:foreach("openclash", "proxy_groups",
		function(s)
			if s.config == old_file_full then
				if is_rename then
					if old_file_full ~= new_file_full then
						uci:set("openclash", s[".name"], "config", new_file_full)
					end
				else
					uci:delete("openclash", s[".name"])
				end
			end
		end
	)

	uci:foreach("openclash", "proxy_providers",
		function(s)
			if s.config == old_file_full then
				if is_rename then
					if old_file_full ~= new_file_full then
						uci:set("openclash", s[".name"], "config", new_file_full)
					end
				else
					uci:delete("openclash", s[".name"])
				end
			end
		end
	)

	uci:foreach("openclash", "proxies",
		function(s)
			if s.config == old_file_full then
				if is_rename then
					if old_file_full ~= new_file_full then
						uci:set("openclash", s[".name"], "config", new_file_full)
					end
				else
					uci:delete("openclash", s[".name"])
				end
			end
		end
	)

	uci:foreach("openclash", "config_age_secret",
		function(s)
			if s.name == old_name_no_ext then
				if is_rename then
					if old_name_no_ext ~= new_name_no_ext then
						uci:set("openclash", s[".name"], "name", new_name_no_ext)
					end
				else
					uci:delete("openclash", s[".name"])
				end
			end
		end
	)

	if is_rename and old_name_no_ext ~= new_name_no_ext then
		-- Traffic history is stored per config name, keep it with the renamed config
		local old_history = "/etc/openclash/history/" .. old_name_no_ext .. ".db"
		local new_history = "/etc/openclash/history/" .. new_name_no_ext .. ".db"
		if isfile(old_history) and not isfile(new_history) then
			fs.move(old_history, new_history)
		end
	end

	uci:commit("openclash")
end

--- Effective auto update settings of a config_subscribe section; entries written
-- by older versions inherit the former global options until they are saved once.
-- @param section String config_subscribe section id
-- @param cursor Optional uci cursor, pass the map cursor to see uncommitted values
-- @return Table with the effective schedule
function config_subscribe_schedule(section, cursor)
	cursor = cursor or uci
	local function read(option, default)
		local value = cursor:get("openclash", section, option)
		if value == nil or value == "" then
			value = cursor:get("openclash", "config", option)
		end
		if value == nil or value == "" then
			value = default
		end
		return tostring(value)
	end
	return {
		auto_update = read("auto_update", "0"),
		mode = read("config_auto_update_mode", "0"),
		week = read("config_update_week_time", "0"),
		hour = read("auto_update_time", "0"),
		interval = read("config_update_interval", "60"),
	}
end

--- Returns the appropriate ps command string for the system's ps implementation.
-- Detects procps-ng (ps -efw) vs busybox (ps -w).
-- @return String containing the ps command prefix
function ps_cmd()
	if _cached_ps_cmd then
		return _cached_ps_cmd
	end
	local ps_version = SYS.exec("ps --version 2>&1") or ""
	if ps_version:find("procps%-ng") then
		_cached_ps_cmd = "ps -efw"
	else
		_cached_ps_cmd = "ps -w"
	end
	return _cached_ps_cmd
end

--- Returns the package manager type (opkg or apk).
-- @return String "opkg" or "apk"
function pkg_type()
	if _cached_pkg_type then
		return _cached_pkg_type
	end
	if fs.access("/usr/bin/apk") then
		_cached_pkg_type = "apk"
	else
		_cached_pkg_type = "opkg"
	end
	return _cached_pkg_type
end

--- Reads the CDN proxy address list from /usr/share/openclash/res/cdn.list,
-- followed by the user-defined addresses stored in uci
-- (openclash.config.github_addr_custom, list or space-separated string).
-- Lines starting with "#" are treated as comments and skipped.
-- @return Table of CDN address strings (deduplicated, file order first)
function cdn_list()
	local list = {}
	local seen = {}
	local raw = fs.readfile("/usr/share/openclash/res/cdn.list")
	if raw then
		for line in raw:gmatch("[^\r\n]+") do
			line = line:gsub("^%s+", ""):gsub("%s+$", "")
			if line ~= "" and line:sub(1, 1) ~= "#" and not seen[line] then
				seen[line] = true
				list[#list + 1] = line
			end
		end
	end
	local custom = uci:get("openclash", "config", "github_addr_custom")
	if type(custom) == "table" then
		custom = table.concat(custom, " ")
	end
	for addr in (custom or ""):gmatch("%S+") do
		if not seen[addr] then
			seen[addr] = true
			list[#list + 1] = addr
		end
	end
	return list
end

--- Read a field of an installed package directly from the package database
-- (/usr/lib/opkg/status or /lib/apk/db/installed), avoiding the opkg/apk
-- binaries and their lock files (/var/lock/opkg.lock, /lib/apk/db/lock).
-- Safe to call repeatedly/concurrently and never blocks on a lock.
-- @param pkg   Package name, e.g. "luci-app-openclash" or "libc"
-- @param field Field name; opkg: "Version"/"Architecture", apk: "V"/"A"
-- @return String field value, or "" when not found
function read_pkg_field(pkg, field)
	local text
	if pkg_type() == "opkg" then
		text = fs.readfile("/usr/lib/opkg/status")
	else
		text = fs.readfile("/lib/apk/db/installed")
	end
	if not text then return "" end
	text = text:gsub("\r\n", "\n")

	local prefix = (pkg_type() == "opkg") and ("Package: " .. pkg .. "\n") or ("P:" .. pkg .. "\n")
	local start = text:find(prefix, 1, true)
	if not start then return "" end
	local block_end = text:find("\n\n", start + #prefix, true) or #text
	local block = text:sub(start + #prefix, block_end - 1)
	local colon = (pkg_type() == "opkg") and ": " or ":"
	local val = block:match("\n" .. field .. colon .. "([^\r\n]+)")
	if not val then
		val = block:match("^" .. field .. colon .. "([^\r\n]+)")
	end
	return val or ""
end

--- Path of the shared version cache (also used by openclash_version.lua)
local VERSION_CACHE_FILE = "/tmp/openclash_version_history.json"

--- Read the shared version cache, or nil when missing/invalid
function read_version_cache()
	local raw = fs.readfile(VERSION_CACHE_FILE)
	if not raw or raw == "" then return nil end
	local ok, parsed = pcall(json.parse, raw)
	if ok and parsed and type(parsed) == "table" then
		return parsed
	end
	return nil
end

--- Update the shared version cache, keeping the other fields intact
function update_version_cache(updater)
	local parsed = read_version_cache() or {}
	updater(parsed)
	local tmp = VERSION_CACHE_FILE .. ".tmp"
	fs.writefile(tmp, json.stringify(parsed))
	os.rename(tmp, VERSION_CACHE_FILE)
end

--- Read a keyed value from the shared version cache, computing it on miss
-- @param field Top-level field name of the shared cache
-- @param key Invalidation key; an empty string disables caching
-- @param compute Function returning the value to cache, nil to skip caching
-- @return Cached or freshly computed value, nil when unavailable
function cached_value(field, key, compute)
	if key ~= "" then
		local cache = read_version_cache()
		local cached = cache and cache[field]
		if cached and cached.key == key and cached.version then
			return cached.version
		end
	end

	local v = compute()
	if v == nil or v == "" then return nil end

	if key ~= "" then
		update_version_cache(function(cache)
			cache[field] = { key = key, version = v }
		end)
	end

	return v
end

function oc_version()
	local db = (pkg_type() == "opkg") and "/usr/lib/opkg/status" or "/lib/apk/db/installed"
	local st = fs.stat(db)
	local key = st and (tostring(st.mtime) .. "-" .. tostring(st.size)) or ""

	local v = cached_value("plugin_cv_cache", key, function()
		local pkgv = read_pkg_field("luci-app-openclash", pkg_type() == "opkg" and "Version" or "V")
		if pkgv == "" then return "0" end
		return pkgv
	end)

	return v or "0"
end

--- Build/Prepare replaces the token with PKG_VERSION (files deployed without make keep it).
OC_VERSION = "@OPENCLASH_VERSION@"

--- Loads common.js + oc-common.css for pages whose templates carry no head include of their own.
function render_page_head()
	local lang = i18n.context and i18n.context.lang or ""
	HTTP.write(string.format([[
<script src="/cgi-bin/luci/admin/services/openclash/translate_js?f=common&v=%s&l=%s"></script>
<link rel="stylesheet" href="/luci-static/resources/openclash/css/oc-common.css?v=%s">
]], OC_VERSION, lang, OC_VERSION))
end

function IsYamlExt(e)
	e = e or ""
	local lower = string.lower(e)
	return lower:sub(-5) == ".yaml" or lower:sub(-4) == ".yml"
end

-- Rename the up/down buttons and drop stray <br> nodes before descriptions on newer LuCI.
-- The i18n module is pinned at the top of this file: this function also runs inside
-- the CBI template context, where looking up globals like require is not possible.
function optimize_cbi_ui()
	HTTP.write([[
		<script type="text/javascript">
			document.querySelectorAll("input.btn.cbi-button.cbi-button-up").forEach(function(btn) {
				btn.value = "]] .. i18n.translate("Move up") .. [[";
			});
			document.querySelectorAll("input.btn.cbi-button.cbi-button-down").forEach(function(btn) {
				btn.value = "]] .. i18n.translate("Move down") .. [[";
			});
			document.querySelectorAll("div.cbi-value-description").forEach(function(descDiv) {
				var prev = descDiv.previousSibling;
				while (prev && prev.nodeType === Node.TEXT_NODE && prev.textContent.trim() === "") {
					prev = prev.previousSibling;
				}
				if (prev && prev.nodeType === Node.ELEMENT_NODE && prev.tagName === "BR") {
					prev.remove();
				}
			});
		</script>
	]])
end
