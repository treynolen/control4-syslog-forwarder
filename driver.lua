--[[
  Syslog Forwarder - Control4 DriverWorks driver
  Copyright (c) 2026 Network Solutions Automation.
  Licensed under the MIT License (see LICENSE).
  Created by Trey Nolen w/ Claude Opus.

  Tails log files in /var/log/debug on the controller (via the LOGGING
  file path alias, OS 3.3.0+) and forwards new lines to an external
  syslog server over UDP or TCP (RFC 5424 or RFC 3164 format).

  Design notes:
    * C4:FileOpen() always positions at EOF, so we track our own byte
      offset per file and C4:FileSetPos() to it on every poll.
    * Rotation is detected when the file shrinks below our offset or the
      first bytes of the file change (file replaced).
    * The driver never calls C4:DebugLog/C4:ErrorLog, and any line
      containing LOG_MARKER is always excluded, so it cannot forward its
      own output in a loop.
--]]

DRIVER_VERSION = "1.3.0"
NET_BINDING    = 6001
LOG_ALIAS      = "LOGGING"
LOG_MARKER     = "[SyslogFwd]"
SIG_LEN        = 64      -- bytes from start of file used to detect replacement
MAX_QUEUE      = 5000    -- messages held while the server is unreachable
MAX_SEND_PER_FLUSH = 2000
RECONNECT_MS   = 10000
TCP_BATCH_BYTES = 16384
BROWSE_PLACEHOLDER = "-- select a file to add --"
REMOVE_PLACEHOLDER = "-- select an entry to remove --"
ALL_LOGS_ITEM      = "* (all .log files)"
RESCAN_MS      = 30000   -- how often wildcard file lists are re-evaluated

-- Rotated / compressed copies are never matched by wildcards.
ROTATED_PATTERNS = { "%.%d+$", "%.gz$", "%.bz2$", "%.xz$", "%.zip$", "%.old$", "%.bak$", "%.tmp$" }

FACILITIES = {
	local0 = 16, local1 = 17, local2 = 18, local3 = 19,
	local4 = 20, local5 = 21, local6 = 22, local7 = 23,
	user = 1, daemon = 3,
}

SEVERITY_BY_NAME = {
	Critical = 2, Error = 3, Warning = 4, Notice = 5, Info = 6, Debug = 7,
}

-- Ordered so the most severe match wins.
SEVERITY_TOKENS = {
	{ "FATAL", 2 }, { "CRITICAL", 2 }, { "CRIT", 2 },
	{ "ERROR", 3 }, { "ERR", 3 },
	{ "WARNING", 4 }, { "WARN", 4 },
	{ "NOTICE", 5 },
	{ "INFO", 6 },
	{ "DEBUG", 7 }, { "TRACE", 7 },
}

Cfg = {
	enabled = false,
	server = "",
	port = 514,
	protocol = "UDP",
	format = "5424",
	facility = 16,
	hostname = "",
	appPrefix = "c4",
	fileSpecs = {},       -- raw entries from the Log Files property
	startAtEnd = true,
	minSeverity = 7,
	include = {},
	exclude = {},
	pollMs = 1000,
	maxBytes = 65536,
	maxLen = 2048,
	debug = false,
}

State = {
	running = false,
	connected = false,
	netTarget = nil,      -- "server:port:protocol" currently bound
	files = {},           -- per-file tail state, keyed by file name
	activeFiles = {},     -- resolved, sorted list of file names being tailed
	msSinceScan = 0,
	queue = {},
	qHead = 1,
	qTail = 0,
	sent = 0,
	dropped = 0,
	pollTimer = nil,
	reconnectTimer = nil,
	lastStatus = nil,
	lastCounters = nil,
	inPoll = false,
}

---------------------------------------------------------------------------
-- Helpers
---------------------------------------------------------------------------

function dbg(...)
	if (not Cfg.debug) then return end
	local parts = { LOG_MARKER }
	for i = 1, select("#", ...) do parts[#parts + 1] = tostring(select(i, ...)) end
	print(table.concat(parts, " "))
end

function trim(s)
	return (string.gsub(s or "", "^%s*(.-)%s*$", "%1"))
end

function splitList(s, sep)
	local out = {}
	s = s or ""
	local pattern = "([^" .. sep .. "]+)"
	for item in string.gmatch(s, pattern) do
		item = trim(item)
		if (item ~= "") then out[#out + 1] = item end
	end
	return out
end

function lowerList(list)
	local out = {}
	for i, v in ipairs(list) do out[i] = string.lower(v) end
	return out
end

function setStatus(text)
	if (text ~= State.lastStatus) then
		State.lastStatus = text
		if (C4 and C4.UpdateProperty) then C4:UpdateProperty("Status", text) end
		dbg("Status:", text)
	end
end

function updateCounters()
	local key = State.sent .. "/" .. State.dropped
	if (key ~= State.lastCounters) then
		State.lastCounters = key
		C4:UpdateProperty("Lines Sent", tostring(State.sent))
		C4:UpdateProperty("Lines Dropped", tostring(State.dropped))
	end
end

function sanitizeToken(s, maxLen)
	-- Syslog HOSTNAME / APP-NAME: printable ASCII, no spaces.
	s = string.gsub(s or "", "[^%w%.%-_:]", "_")
	if (s == "") then s = "-" end
	return string.sub(s, 1, maxLen)
end

function appNameFor(fileName)
	local base = string.gsub(fileName, "%.log$", "")
	local prefix = Cfg.appPrefix
	local name = (prefix ~= "" and (prefix .. "-" .. base)) or base
	return sanitizeToken(name, 48)
end

function effectiveHostname()
	if (Cfg.hostname ~= "") then return sanitizeToken(Cfg.hostname, 255) end
	local ok, ip = pcall(function() return C4:GetControllerNetworkAddress() end)
	if (ok and ip and ip ~= "") then return sanitizeToken(ip, 255) end
	return "control4"
end

---------------------------------------------------------------------------
-- Line classification / filtering / formatting
---------------------------------------------------------------------------

function detectSeverity(line)
	local head = string.sub(line, 1, 200)
	for _, t in ipairs(SEVERITY_TOKENS) do
		-- whole-word, upper-case match (e.g. "ERROR", "|WARN|", "[INFO]")
		if (string.find(head, "%f[%w]" .. t[1] .. "%f[%W]")) then
			return t[2]
		end
	end
	return 6 -- default: informational
end

function containsAny(lowerLine, list)
	for _, needle in ipairs(list) do
		if (string.find(lowerLine, needle, 1, true)) then return true end
	end
	return false
end

function shouldSend(line, severity)
	if (string.find(line, LOG_MARKER, 1, true)) then return false end
	if (severity > Cfg.minSeverity) then return false end
	if (#Cfg.include > 0 or #Cfg.exclude > 0) then
		local l = string.lower(line)
		if (#Cfg.include > 0 and not containsAny(l, Cfg.include)) then return false end
		if (#Cfg.exclude > 0 and containsAny(l, Cfg.exclude)) then return false end
	end
	return true
end

function rfc3164Timestamp()
	local day = tonumber(os.date("%d"))
	return string.format("%s %2d %s", os.date("%b"), day, os.date("%H:%M:%S"))
end

function formatMessage(appName, severity, msg)
	local pri = Cfg.facility * 8 + severity
	local host = effectiveHostname()
	local out
	if (Cfg.format == "3164") then
		out = string.format("<%d>%s %s %s: %s", pri, rfc3164Timestamp(), host, appName, msg)
	else
		out = string.format("<%d>1 %s %s %s - - - %s", pri,
			os.date("!%Y-%m-%dT%H:%M:%SZ"), host, appName, msg)
	end
	if (#out > Cfg.maxLen) then out = string.sub(out, 1, Cfg.maxLen) end
	return out
end

---------------------------------------------------------------------------
-- Queue
---------------------------------------------------------------------------

function queueSize()
	return State.qTail - State.qHead + 1
end

function enqueue(msg)
	if (queueSize() >= MAX_QUEUE) then
		State.queue[State.qHead] = nil
		State.qHead = State.qHead + 1
		State.dropped = State.dropped + 1
	end
	State.qTail = State.qTail + 1
	State.queue[State.qTail] = msg
end

function dequeue()
	if (State.qHead > State.qTail) then return nil end
	local msg = State.queue[State.qHead]
	State.queue[State.qHead] = nil
	State.qHead = State.qHead + 1
	if (State.qHead > State.qTail) then
		State.qHead, State.qTail = 1, 0
	end
	return msg
end

function clearQueue()
	State.queue, State.qHead, State.qTail = {}, 1, 0
end

function flushQueue()
	if (not State.connected) then return end
	local count = 0
	if (Cfg.protocol == "TCP") then
		local batch, batchLen = {}, 0
		while (count < MAX_SEND_PER_FLUSH) do
			local msg = dequeue()
			if (not msg) then break end
			batch[#batch + 1] = msg .. "\n"
			batchLen = batchLen + #msg + 1
			count = count + 1
			if (batchLen >= TCP_BATCH_BYTES) then
				C4:SendToNetwork(NET_BINDING, Cfg.port, table.concat(batch))
				batch, batchLen = {}, 0
			end
		end
		if (#batch > 0) then
			C4:SendToNetwork(NET_BINDING, Cfg.port, table.concat(batch))
		end
	else
		while (count < MAX_SEND_PER_FLUSH) do
			local msg = dequeue()
			if (not msg) then break end
			C4:SendToNetwork(NET_BINDING, Cfg.port, msg)
			count = count + 1
		end
	end
	State.sent = State.sent + count
end

---------------------------------------------------------------------------
-- Log file tailing
---------------------------------------------------------------------------

function globToPattern(glob)
	local p = string.gsub(glob, "[%^%$%(%)%%%.%[%]%+%-%?]", "%%%0")
	p = string.gsub(p, "%*", ".*")
	return "^" .. p .. "$"
end

function isRotatedName(name)
	for _, pat in ipairs(ROTATED_PATTERNS) do
		if (string.find(name, pat)) then return true end
	end
	return false
end

-- Turns the Log Files entries into a concrete list of file names.
--   name.log      explicit file (reported as missing if absent)
--   *             every *.log file
--   *.txt, c4*    wildcard match (rotated/compressed copies skipped)
--   !name / !glob exclude
function resolveFiles()
	local includes, excludes, needList = {}, {}, false
	for _, spec in ipairs(Cfg.fileSpecs) do
		if (string.sub(spec, 1, 1) == "!") then
			excludes[#excludes + 1] = globToPattern(string.sub(spec, 2))
		else
			if (spec == "*") then spec = "*.log" end
			if (string.find(spec, "*", 1, true)) then needList = true end
			includes[#includes + 1] = spec
		end
	end

	local listing = {}
	if (needList) then
		C4:FileSetDir(LOG_ALIAS)
		local ok, list = pcall(function() return C4:FileList() end)
		if (ok and type(list) == "table") then
			for _, v in pairs(list) do listing[#listing + 1] = tostring(v) end
		end
	end

	local seen, out = {}, {}
	local function add(name)
		if (seen[name]) then return end
		for _, ex in ipairs(excludes) do
			if (string.find(name, ex)) then return end
		end
		seen[name] = true
		out[#out + 1] = name
	end

	for _, spec in ipairs(includes) do
		if (string.find(spec, "*", 1, true)) then
			local pat = globToPattern(spec)
			for _, name in ipairs(listing) do
				if (string.find(name, pat) and not isRotatedName(name)) then add(name) end
			end
		else
			add(spec)
		end
	end
	table.sort(out)
	return out
end

-- Brings State.files in line with the resolved list. Files discovered after
-- forwarding started are read from the beginning so nothing is missed.
function syncFileStates(initial)
	local names = resolveFiles()
	local newFiles = {}
	for _, name in ipairs(names) do
		if (not State.files[name]) then
			State.files[name] = { offset = nil, sig = nil, partial = "", status = "pending",
				fromStart = (not initial) }
			if (not initial) then dbg("New log file discovered:", name) end
		end
		newFiles[name] = true
	end
	for name in pairs(State.files) do
		if (not newFiles[name]) then State.files[name] = nil end
	end
	State.activeFiles = names
	State.msSinceScan = 0
	C4:UpdateProperty("Files Being Forwarded", (#names > 0 and
		string.sub(table.concat(names, ", "), 1, 1000)) or "(none)")
end

function resetFileStates()
	State.files = {}
	syncFileStates(true)
end

function readSignature(fh, size)
	local n = math.min(SIG_LEN, size)
	if (n <= 0) then return "" end
	C4:FileSetPos(fh, 0)
	return C4:FileRead(fh, n) or ""
end

function processChunk(name, fs, data)
	local appName = appNameFor(name)
	local text = fs.partial .. data
	local startPos = 1
	while true do
		local nl = string.find(text, "\n", startPos, true)
		if (not nl) then break end
		local line = string.sub(text, startPos, nl - 1)
		startPos = nl + 1
		line = string.gsub(line, "\r$", "")
		if (line ~= "") then
			local sev = detectSeverity(line)
			if (shouldSend(line, sev)) then
				enqueue(formatMessage(appName, sev, line))
			end
		end
	end
	fs.partial = string.sub(text, startPos)
	-- Guard against a runaway line with no newline.
	if (#fs.partial > Cfg.maxLen * 4) then
		local line = fs.partial
		fs.partial = ""
		local sev = detectSeverity(line)
		if (shouldSend(line, sev)) then enqueue(formatMessage(appName, sev, line)) end
	end
end

function pollFile(name, fs)
	-- C4:FileOpen creates missing files; never create anything in /var/log/debug.
	if (not C4:FileExists(name)) then
		fs.status = "missing"
		return
	end

	local fh = C4:FileOpen(name)
	if (fh == nil or fh == -1) then
		fs.status = "open failed"
		return
	end

	local ok, err = pcall(function()
		local size = C4:FileGetSize(fh) or 0
		local sig = readSignature(fh, size)

		if (fs.offset == nil) then
			fs.offset = ((Cfg.startAtEnd and not fs.fromStart) and size) or 0
			fs.sig = sig
			fs.partial = ""
			dbg("Tailing", name, "from offset", fs.offset, "of", size)
		else
			-- Rotated/replaced? Old signature must still be a prefix of the file.
			local replaced = (fs.sig ~= nil and fs.sig ~= "" and string.sub(sig, 1, #fs.sig) ~= fs.sig)
			if (size < fs.offset or replaced) then
				dbg("Rotation detected on", name, "size", size, "offset", fs.offset)
				fs.offset = 0
				fs.partial = ""
			end
			fs.sig = sig
		end

		if (size > fs.offset) then
			local toRead = math.min(size - fs.offset, Cfg.maxBytes)
			C4:FileSetPos(fh, fs.offset)
			local data = C4:FileRead(fh, toRead) or ""
			fs.offset = fs.offset + #data
			if (#data > 0) then processChunk(name, fs, data) end
		end
		fs.status = "ok"
	end)

	C4:FileClose(fh)

	if (not ok) then
		fs.status = "read error"
		dbg("Error reading", name, err)
	end
end

function pollAll()
	if (State.inPoll) then return end
	State.inPoll = true
	local ok, err = pcall(function()
		State.msSinceScan = State.msSinceScan + Cfg.pollMs
		if (State.msSinceScan >= RESCAN_MS) then syncFileStates(false) end
		C4:FileSetDir(LOG_ALIAS)
		for _, name in ipairs(State.activeFiles) do
			local fs = State.files[name]
			if (fs) then pollFile(name, fs) end
		end
		flushQueue()
		updateCounters()
		refreshStatus()
	end)
	State.inPoll = false
	if (not ok) then
		setStatus("Error: " .. tostring(err))
	end
end

function refreshStatus()
	if (not State.running) then return end
	local problems = {}
	for _, name in ipairs(State.activeFiles) do
		local fs = State.files[name]
		if (fs and fs.status ~= "ok" and fs.status ~= "pending") then
			problems[#problems + 1] = name .. " " .. fs.status
		end
	end
	if (#problems > 3) then
		local n = #problems
		problems = { problems[1], problems[2], problems[3], "+" .. (n - 3) .. " more" }
	end
	local base
	if (State.connected) then
		base = "Forwarding " .. #State.activeFiles .. " file(s) to " .. Cfg.server .. ":" .. Cfg.port .. "/" .. Cfg.protocol
	else
		base = "Waiting for connection to " .. Cfg.server .. ":" .. Cfg.port .. "/" .. Cfg.protocol
	end
	if (#problems > 0) then base = base .. " (" .. table.concat(problems, ", ") .. ")" end
	setStatus(base)
end

---------------------------------------------------------------------------
-- Network
---------------------------------------------------------------------------

function cancelReconnect()
	if (State.reconnectTimer) then
		State.reconnectTimer:Cancel()
		State.reconnectTimer = nil
	end
end

function disconnect()
	cancelReconnect()
	if (State.netTarget) then
		pcall(function() C4:NetDisconnect(NET_BINDING, State.netPort) end)
	end
	State.netTarget = nil
	State.netPort = nil
	State.connected = false
end

function connect()
	disconnect()
	if (Cfg.server == "") then return end
	C4:CreateNetworkConnection(NET_BINDING, Cfg.server)
	C4:NetConnect(NET_BINDING, Cfg.port, Cfg.protocol)
	State.netTarget = Cfg.server .. ":" .. Cfg.port .. ":" .. Cfg.protocol
	State.netPort = Cfg.port
	-- UDP is connectionless; treat it as ready immediately. OFFLINE events
	-- from Director still mark it down and trigger a reconnect.
	State.connected = (Cfg.protocol == "UDP")
	dbg("Connecting", State.netTarget)
end

function scheduleReconnect()
	if (State.reconnectTimer or not State.running) then return end
	State.reconnectTimer = C4:SetTimer(RECONNECT_MS, function()
		State.reconnectTimer = nil
		if (State.running and not State.connected) then connect() end
	end)
end

function OnConnectionStatusChanged(idBinding, nPort, strStatus)
	if (idBinding ~= NET_BINDING) then return end
	dbg("Connection", idBinding, nPort, strStatus)
	if (strStatus == "ONLINE") then
		State.connected = true
		cancelReconnect()
		flushQueue()
	else
		State.connected = false
		scheduleReconnect()
	end
	if (State.running) then refreshStatus() end
end

function ReceivedFromNetwork(idBinding, nPort, strData)
	-- Syslog servers do not reply; ignore anything received.
end

---------------------------------------------------------------------------
-- Start / stop
---------------------------------------------------------------------------

function stopForwarding(reason)
	State.running = false
	if (State.pollTimer) then
		State.pollTimer:Cancel()
		State.pollTimer = nil
	end
	disconnect()
	clearQueue()
	setStatus(reason or "Stopped")
end

function startForwarding()
	stopForwarding("Starting")
	if (not Cfg.enabled) then
		setStatus("Disabled")
		return
	end
	if (Cfg.server == "") then
		setStatus("Set Syslog Server to enable forwarding")
		return
	end
	if (#Cfg.fileSpecs == 0) then
		setStatus("No log files configured")
		return
	end
	resetFileStates()
	if (#State.activeFiles == 0) then
		-- Keep running: wildcard matches may appear later.
		dbg("No log files match yet; will rescan every", RESCAN_MS, "ms")
	end
	State.running = true
	connect()
	State.pollTimer = C4:SetTimer(Cfg.pollMs, function() pollAll() end, true)
	pollAll()
end

---------------------------------------------------------------------------
-- Properties
---------------------------------------------------------------------------

-- Properties whose change requires a restart of forwarding.
RESTART_PROPS = {
	["Forwarding Enabled"] = true, ["Syslog Server"] = true, ["Syslog Port"] = true,
	["Protocol"] = true, ["Log Files"] = true, ["Start Position"] = true,
	["Poll Interval (ms)"] = true,
}

function applyProperty(name, value)
	value = value or ""
	if (name == "Forwarding Enabled") then Cfg.enabled = (value == "Yes")
	elseif (name == "Syslog Server") then Cfg.server = trim(value)
	elseif (name == "Syslog Port") then Cfg.port = tonumber(value) or 514
	elseif (name == "Protocol") then Cfg.protocol = (value == "TCP") and "TCP" or "UDP"
	elseif (name == "Message Format") then Cfg.format = (string.find(value, "3164") and "3164") or "5424"
	elseif (name == "Facility") then Cfg.facility = FACILITIES[value] or 16
	elseif (name == "Hostname") then Cfg.hostname = trim(value)
	elseif (name == "App Name Prefix") then Cfg.appPrefix = trim(value)
	elseif (name == "Log Files") then
		local specs = {}
		for _, f in ipairs(splitList(value, ",")) do
			-- File names / globs only; no path traversal out of /var/log/debug.
			if (not string.find(f, "/", 1, true) and not string.find(f, "..", 1, true)) then
				specs[#specs + 1] = f
			end
		end
		Cfg.fileSpecs = specs
	elseif (name == "Start Position") then Cfg.startAtEnd = not string.find(value, "Beginning", 1, true)
	elseif (name == "Minimum Severity") then Cfg.minSeverity = SEVERITY_BY_NAME[value] or 7
	elseif (name == "Include Filter") then Cfg.include = lowerList(splitList(value, "|"))
	elseif (name == "Exclude Filter") then Cfg.exclude = lowerList(splitList(value, "|"))
	elseif (name == "Poll Interval (ms)") then Cfg.pollMs = math.max(250, tonumber(value) or 1000)
	elseif (name == "Max KB Per Poll") then Cfg.maxBytes = math.max(4, tonumber(value) or 64) * 1024
	elseif (name == "Max Message Length") then Cfg.maxLen = math.max(256, tonumber(value) or 2048)
	elseif (name == "Debug Mode") then Cfg.debug = (value == "Print")
	end
end

function loadAllProperties()
	for name, value in pairs(Properties) do applyProperty(name, value) end
end

function OnPropertyChanged(strProperty)
	if (strProperty == "Browse Log Files") then
		onBrowseSelected(Properties[strProperty])
		return
	elseif (strProperty == "Remove Log File") then
		onRemoveSelected(Properties[strProperty])
		return
	end
	applyProperty(strProperty, Properties[strProperty])
	if (strProperty == "Log Files" and State.initialized) then refreshRemoveList() end
	if (State.initialized and RESTART_PROPS[strProperty]) then
		startForwarding()
	end
end

-- Programmatically change Log Files (C4:UpdateProperty does not fire
-- OnPropertyChanged, so apply and restart here).
function setLogFiles(specs)
	local value = table.concat(specs, ",")
	C4:UpdateProperty("Log Files", value)
	applyProperty("Log Files", value)
	refreshRemoveList()
	startForwarding()
end

function onBrowseSelected(value)
	if (State.updatingLists or value == nil or value == "" or value == BROWSE_PLACEHOLDER) then return end
	local entry = (value == ALL_LOGS_ITEM) and "*" or value
	local specs = {}
	local exists = false
	for _, s in ipairs(Cfg.fileSpecs) do
		specs[#specs + 1] = s
		if (s == entry) then exists = true end
	end
	if (not exists) then
		specs[#specs + 1] = entry
		setLogFiles(specs)
	end
	resetDropdown("Browse Log Files", State.browseItems or BROWSE_PLACEHOLDER, BROWSE_PLACEHOLDER)
end

function onRemoveSelected(value)
	if (State.updatingLists or value == nil or value == "" or value == REMOVE_PLACEHOLDER) then return end
	local specs = {}
	for _, s in ipairs(Cfg.fileSpecs) do
		if (s ~= value) then specs[#specs + 1] = s end
	end
	setLogFiles(specs)
end

function resetDropdown(name, items, default)
	State.updatingLists = true
	pcall(function() C4:UpdatePropertyList(name, items, default) end)
	pcall(function() C4:UpdateProperty(name, default) end)
	State.updatingLists = false
end

function refreshRemoveList()
	local items = { REMOVE_PLACEHOLDER }
	for _, s in ipairs(Cfg.fileSpecs) do
		if (not string.find(s, ",", 1, true)) then items[#items + 1] = s end
	end
	resetDropdown("Remove Log File", table.concat(items, ","), REMOVE_PLACEHOLDER)
end

---------------------------------------------------------------------------
-- Controller uptime
---------------------------------------------------------------------------

-- Seconds since the controller booted. C4:GetUptime() (undocumented, but
-- present on OS 4.3 and equal to /proc/uptime) is tried first, then
-- /proc/uptime directly. Returns nil if neither is available.
function readUptimeSeconds()
	local ok, v = pcall(function() return C4:GetUptime() end)
	v = ok and tonumber(v)
	if (v and v >= 0) then return v end
	local ok2, line = pcall(function()
		local f = io.open("/proc/uptime", "r")
		if (not f) then return nil end
		local l = f:read("*l")
		f:close()
		return l
	end)
	v = ok2 and line and tonumber(string.match(line, "^%s*([%d%.]+)"))
	if (v and v >= 0) then return v end
	return nil
end

-- e.g. "27 days, 23 hours, 20 minutes". Seconds are shown only under a minute.
function formatUptime(seconds)
	seconds = math.floor(seconds)
	local d = math.floor(seconds / 86400)
	local h = math.floor((seconds % 86400) / 3600)
	local m = math.floor((seconds % 3600) / 60)
	local s = seconds % 60
	local parts = {}
	local function add(n, unit)
		if (n > 0) then parts[#parts + 1] = n .. " " .. unit .. ((n == 1) and "" or "s") end
	end
	add(d, "day"); add(h, "hour"); add(m, "minute")
	if (#parts == 0) then add(s, "second") end
	if (#parts == 0) then return "0 seconds" end
	return table.concat(parts, ", ")
end

UPTIME_VARS = {
	{ "CONTROLLER_UPTIME", "", "STRING" },
	{ "UPTIME_SECONDS", 0, "NUMBER" },
	{ "LAST_BOOT", "", "STRING" },
}

function addUptimeVariables()
	for _, v in ipairs(UPTIME_VARS) do
		if (not (Variables and Variables[v[1]])) then
			pcall(function() C4:AddVariable(v[1], v[2], v[3], true, false) end)
		end
	end
end

-- Refreshes the variables and the Controller Uptime property. Returns the
-- human-readable text. fireEvent: fire "Uptime Updated" for programming.
function updateUptime(fireEvent)
	local secs = readUptimeSeconds()
	local text, n, boot = "Unavailable", 0, ""
	if (secs) then
		n = math.floor(secs)
		text = formatUptime(n)
		boot = os.date("%Y-%m-%d %H:%M", os.time() - n)
	end
	pcall(function() C4:SetVariable("CONTROLLER_UPTIME", text) end)
	pcall(function() C4:SetVariable("UPTIME_SECONDS", n) end)
	pcall(function() C4:SetVariable("LAST_BOOT", boot) end)
	C4:UpdateProperty("Controller Uptime", (boot ~= "" and (text .. " (booted " .. boot .. ")")) or text)
	dbg("Uptime:", text, "boot:", boot)
	if (fireEvent) then pcall(function() C4:FireEvent("Uptime Updated") end) end
	return text
end

---------------------------------------------------------------------------
-- Actions
---------------------------------------------------------------------------

function formatSize(bytes)
	if (bytes == nil) then return "?" end
	if (bytes >= 1048576) then return string.format("%.1f MB", bytes / 1048576) end
	if (bytes >= 1024) then return string.format("%.1f KB", bytes / 1024) end
	return bytes .. " B"
end

-- printList: also print every file (with size) to the Lua Output window,
-- one per line. Only done when the user runs the action.
function refreshFileList(printList)
	local ok, list = pcall(function()
		C4:FileSetDir(LOG_ALIAS)
		return C4:FileList()
	end)
	local names = {}
	if (ok and type(list) == "table") then
		for _, v in pairs(list) do names[#names + 1] = tostring(v) end
		table.sort(names)
	end

	local summary
	if (not ok) then
		summary = "Error: " .. tostring(list)
	elseif (#names == 0) then
		summary = "(none found / not readable)"
	else
		local logs = 0
		for _, n in ipairs(names) do
			if (string.find(n, "%.log$")) then logs = logs + 1 end
		end
		summary = #names .. " files (" .. logs .. " .log). Use the Browse Log Files list; full list with sizes is printed in Lua Output."
	end
	C4:UpdateProperty("Available Log Files", summary)

	-- Dropdown: placeholder, "all", then every file except rotated copies
	-- and names containing commas (the list is comma-delimited).
	local items = { BROWSE_PLACEHOLDER, ALL_LOGS_ITEM }
	for _, n in ipairs(names) do
		if (not isRotatedName(n) and not string.find(n, ",", 1, true)) then items[#items + 1] = n end
	end
	State.browseItems = table.concat(items, ",")
	resetDropdown("Browse Log Files", State.browseItems, BROWSE_PLACEHOLDER)

	if (printList) then
		local lines = { LOG_MARKER .. " Files in /var/log/debug (" .. #names .. "):" }
		for _, n in ipairs(names) do
			local size
			if (C4:FileExists(n)) then
				local fh = C4:FileOpen(n)
				if (fh ~= nil and fh ~= -1) then
					size = C4:FileGetSize(fh)
					C4:FileClose(fh)
				end
			end
			local tag = isRotatedName(n) and "  (rotated copy, skipped by wildcards)" or ""
			lines[#lines + 1] = string.format("%s   %-40s %10s%s", LOG_MARKER, n, formatSize(size), tag)
		end
		print(table.concat(lines, "\n"))
	end
	return names
end

function sendTestMessage()
	if (Cfg.server == "") then
		setStatus("Set Syslog Server first")
		return
	end
	local temporary = false
	if (not State.netTarget) then
		connect()
		temporary = true
	end
	local msg = formatMessage(sanitizeToken(Cfg.appPrefix ~= "" and Cfg.appPrefix or "c4", 48), 5,
		"Control4 Syslog Forwarder test message (driver " .. DRIVER_VERSION .. ", device " ..
		tostring(C4:GetDeviceID()) .. ")")
	enqueue(msg)
	if (State.connected) then
		flushQueue()
		updateCounters()
	else
		dbg("Test message queued until connection is ONLINE")
	end
	if (temporary and not State.running) then
		-- Give TCP a moment to connect and flush, then close.
		C4:SetTimer(5000, function()
			flushQueue()
			updateCounters()
			if (not State.running) then disconnect(); clearQueue() end
		end)
	end
end

function ExecuteCommand(strCommand, tParams)
	tParams = tParams or {}
	if (strCommand == "LUA_ACTION" and tParams.ACTION) then
		strCommand = tParams.ACTION
	end
	if (strCommand == "SendTestMessage") then sendTestMessage()
	elseif (strCommand == "RefreshFileList") then refreshFileList(true)
	elseif (strCommand == "RestartForwarding") then startForwarding()
	elseif (strCommand == "UPDATE_UPTIME") then updateUptime(true)
	elseif (strCommand == "ResetCounters") then
		State.sent, State.dropped = 0, 0
		State.lastCounters = nil
		updateCounters()
	end
end

---------------------------------------------------------------------------
-- Lifecycle
---------------------------------------------------------------------------

function OnDriverInit()
	-- Nothing network/timer related is allowed here.
end

function OnDriverLateInit()
	C4:UpdateProperty("Driver Version", DRIVER_VERSION)
	addUptimeVariables()
	updateUptime(false)
	loadAllProperties()
	State.initialized = true
	refreshFileList(false)
	refreshRemoveList()
	updateCounters()
	startForwarding()
end

function OnDriverDestroyed()
	stopForwarding("Removed")
end
