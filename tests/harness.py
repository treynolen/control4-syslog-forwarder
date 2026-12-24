import sys, os, socket, tempfile, shutil
# Requires the "lupa" package (pip install lupa), which embeds Lua 5.1.
# Set LUPA_PATH to use a lupa install outside the normal Python path.
if os.environ.get("LUPA_PATH"):
    sys.path.insert(0, os.environ["LUPA_PATH"])
import lupa.lua51 as lupa51

DRIVER = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "driver.lua")
logdir = tempfile.mkdtemp(prefix="c4log-")

# --- real listeners
udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); udp.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8*1024*1024); udp.bind(("127.0.0.1", 0)); udp.settimeout(0.3)
UDP_PORT = udp.getsockname()[1]
tcp_srv = socket.socket(); tcp_srv.bind(("127.0.0.1", 0)); tcp_srv.listen(1)
TCP_PORT = tcp_srv.getsockname()[1]

def drain_udp():
    out = []
    while True:
        try: out.append(udp.recv(65535).decode())
        except socket.timeout: return out

lua = lupa51.LuaRuntime(unpack_returned_tuples=True)
G = lua.globals()

class Timer:
    def __init__(self, ms, fn, rep): self.ms, self.fn, self.rep, self.cancelled = ms, fn, rep, False
    def Cancel(self, *_): self.cancelled = True
timers = []
handles = {}
next_h = [1]
props = {}
lists = {}
conn = {"addr": None, "sock": None, "proto": None, "port": None}
events = []
uptime = {"value": 2416801.25}   # real value captured from Trey's controller
c4vars, c4vartypes, fired = {}, {}, []

class C4:
    def UpdateProperty(self, k, v): props[k] = v; PropsTbl[k] = v
    def UpdatePropertyList(self, k, items, default=None):
        lists[k] = items.split(",")
        if default is not None: props[k] = default
    def FileSetDir(self, alias, *a): assert alias == "LOGGING"
    def FileExists(self, name): return os.path.exists(os.path.join(logdir, name))
    def FileOpen(self, name):
        p = os.path.join(logdir, name)
        f = open(p, "ab+"); f.seek(0, 2)  # mimic append/at-EOF semantics
        h = next_h[0]; next_h[0] += 1; handles[h] = f; return h
    def FileGetSize(self, h): f = handles[h]; return os.fstat(f.fileno()).st_size
    def FileSetPos(self, h, pos): handles[h].seek(int(pos))
    def FileRead(self, h, n): return handles[h].read(int(n)).decode("latin-1")
    def FileClose(self, h): handles.pop(h).close()
    def FileList(self): return lua.table_from(sorted(os.listdir(logdir)))
    def SetTimer(self, ms, fn, rep=False):
        t = Timer(ms, fn, rep); timers.append(t); return t
    def CreateNetworkConnection(self, b, addr, *a): conn["addr"] = addr
    def NetConnect(self, b, port, proto="TCP", *a):
        conn["proto"], conn["port"] = proto, int(port)
        if proto == "TCP":
            try:
                s = socket.create_connection((conn["addr"], int(port)))
                conn["sock"] = s
                events.append(("ONLINE", b, port))
            except OSError:
                events.append(("OFFLINE", b, port))
    def NetDisconnect(self, b, port):
        if conn["sock"]: conn["sock"].close(); conn["sock"] = None
    def SendToNetwork(self, b, port, data):
        data = data.encode("latin-1")
        if conn["proto"] == "UDP":
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(data, (conn["addr"], int(port)))
        else:
            conn["sock"].sendall(data)
    def GetControllerNetworkAddress(self): return "192.168.1.50"
    def GetDeviceID(self): return 123
    def GetUptime(self):
        if uptime["value"] is None: raise RuntimeError("GetUptime not available")
        return uptime["value"]
    def AddVariable(self, name, value, vtype, ro=False, hidden=False):
        c4vars[name] = value; c4vartypes[name] = vtype
    def SetVariable(self, name, value):
        assert name in c4vars, "SetVariable before AddVariable: " + name
        c4vars[name] = value
    def FireEvent(self, name): fired.append(name)

c4 = C4()
# Lua method call C4:Foo(...) passes self first; wrap so Python methods ignore Lua's self arg.
wrap = lua.eval("""function(py)
  local t = {}
  setmetatable(t, {__index = function(_, k)
    return function(self, ...) return py[k](...) end
  end})
  return t
end""")
G.C4 = wrap(lua.eval("function(o) return setmetatable({}, {__index=function(_,k) return python.as_attrgetter(o)[k] end}) end")(c4)) if False else None

# simpler: build a Lua table of closures
c4tbl = lua.table()
for name in [n for n in dir(C4) if not n.startswith("_")]:
    fn = getattr(c4, name)
    c4tbl[name] = lua.eval("function(f) return function(self, ...) return f(...) end end")(fn)
G.C4 = c4tbl

PropsTbl = lua.table()
G.Properties = PropsTbl
defaults = {
    "Forwarding Enabled": "Yes", "Syslog Server": "127.0.0.1", "Syslog Port": str(UDP_PORT),
    "Protocol": "UDP", "Message Format": "RFC 5424", "Facility": "local0", "Hostname": "",
    "App Name Prefix": "c4", "Log Files": "director.log,driver_log.log",
    "Start Position": "End of File (new lines only)", "Minimum Severity": "Debug",
    "Include Filter": "", "Exclude Filter": "", "Poll Interval (ms)": "1000",
    "Max KB Per Poll": "64", "Max Message Length": "2048", "Debug Mode": "Off",
}
for k, v in defaults.items(): PropsTbl[k] = v

G.print = lambda *a: print("\t".join(str(x) for x in a))
lua.execute(open(DRIVER).read())

def tick(n=1):
    for _ in range(n):
        for t in list(timers):
            if t.cancelled: continue
            if not t.rep: timers.remove(t)
            t.fn(t, 0) if t.rep else t.fn(t)
        while events:
            st, b, p = events.pop(0); G.OnConnectionStatusChanged(b, p, st)

def setprop(k, v):
    PropsTbl[k] = v; G.OnPropertyChanged(k); tick(0)
    while events:
        st, b, p = events.pop(0); G.OnConnectionStatusChanged(b, p, st)

def append(name, text, mode="a"):
    with open(os.path.join(logdir, name), mode) as f: f.write(text)

fails = []
def check(cond, msg):
    print(("PASS " if cond else "FAIL ") + msg)
    if not cond: fails.append(msg)

# ---------- tests
append("director.log", "2026-12-19 10:00:00 OLD history line ERROR should not send\n")
append("driver_log.log", "")
append("other.log", "x\n")

G.OnDriverInit(); G.OnDriverLateInit()
check(props.get("Available Log Files","").startswith("3 files (3 .log)"), "summary: " + props.get("Available Log Files", ""))
check(lists["Browse Log Files"] == ["-- select a file to add --", "* (all .log files)", "director.log", "driver_log.log", "other.log"], "browse dropdown: %s" % lists.get("Browse Log Files"))
check(lists["Remove Log File"] == ["-- select an entry to remove --", "director.log", "driver_log.log"], "remove dropdown: %s" % lists.get("Remove Log File"))
check(props["Status"].startswith("Forwarding 2 file(s) to 127.0.0.1"), "status: " + props["Status"])
check(drain_udp() == [], "start-at-end skips history")

append("director.log", "2026-12-19 10:00:01 -0700 ea5[1]: ERROR|Director|Something broke\n2026-12-19 10:00:02 INFO ok line\n")
append("driver_log.log", "partial line with no newline WARN")
tick()
msgs = drain_udp()
print("\n".join("   >> " + m for m in msgs))
check(len(msgs) == 2, "two complete lines sent (partial held)")
check(msgs and msgs[0].startswith("<131>1 ") and " 192.168.1.50 c4-director - - - " in msgs[0], "RFC5424 header + PRI local0.err=131")
check(len(msgs) > 1 and msgs[1].startswith("<134>1 "), "INFO -> PRI 134")

append("driver_log.log", " continues\n")
tick(); msgs = drain_udp(); print("\n".join("   >> " + m for m in msgs))
check(len(msgs) == 1 and "c4-driver_log" in msgs[0] and msgs[0].startswith("<132>") and msgs[0].endswith("WARN continues"), "partial line joined, WARN -> 132")

# rotation by truncation
append("director.log", "rotated fresh line DEBUG one\n", mode="w")
tick(); msgs = drain_udp(); print("\n".join("   >> " + m for m in msgs))
check(len(msgs) == 1 and "rotated fresh line" in msgs[0] and msgs[0].startswith("<135>"), "rotation (shrink) detected, DEBUG -> 135")

# rotation by replacement with a larger file
big = "REPLACED file header line that differs xxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n" + "\n".join("line %d INFO" % i for i in range(5)) + "\n"
append("director.log", big, mode="w")
tick(); msgs = drain_udp()
check(len(msgs) == 6, "rotation (replace, larger) detected: got %d" % len(msgs))

# filters
setprop("Minimum Severity", "Warning")
append("director.log", "a INFO skip\nb ERROR keep\nc WARN keep\n")
tick(); msgs = drain_udp()
check(len(msgs) == 2, "min severity Warning filters INFO (%d)" % len(msgs))
setprop("Minimum Severity", "Debug")
setprop("Exclude Filter", "noisy|chatty")
setprop("Include Filter", "keep")
append("director.log", "keep this\nkeep NOISY thing\nskip me\n")
tick(); msgs = drain_udp()
check(len(msgs) == 1 and "keep this" in msgs[0], "include/exclude filters (%d)" % len(msgs))
setprop("Exclude Filter", ""); setprop("Include Filter", "")

# self-marker excluded
append("director.log", "Lua print [SyslogFwd] Status: blah\n")
tick(); check(drain_udp() == [], "own marker lines never forwarded")

# RFC3164 + facility + hostname
setprop("Message Format", "RFC 3164 (BSD)"); setprop("Facility", "local7"); setprop("Hostname", "Smith Home")
append("director.log", "hello ERROR\n")
tick(); msgs = drain_udp(); print("\n".join("   >> " + m for m in msgs))
import re
check(len(msgs) == 1 and re.match(r"^<187>[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d Smith_Home c4-director: hello ERROR$", msgs[0]) is not None, "RFC3164 format, local7.err=187, hostname sanitized")

# max KB per poll throttling
setprop("Message Format", "RFC 5424"); setprop("Max KB Per Poll", "4")
append("director.log", "".join("bulk line %04d INFO padding padding padding\n" % i for i in range(400)))
tick(); n1 = len(drain_udp()); tick(10); n2 = len(drain_udp())
check(n1 < 400 and n1 + n2 == 400, "per-poll cap: first poll %d, total %d" % (n1, n1 + n2))

# test message action
G.ExecuteCommand("LUA_ACTION", lua.table_from({"ACTION": "SendTestMessage"}))
msgs = drain_udp(); check(len(msgs) == 1 and "test message" in msgs[0], "Send Test Message action")

# missing file status
setprop("Log Files", "director.log,nope.log,../etc/passwd")
tick()
check("nope.log missing" in props["Status"], "missing file reported: " + props["Status"])
check(not os.path.exists(os.path.join(logdir, "nope.log")), "missing file NOT created")

# TCP mode
setprop("Protocol", "TCP"); setprop("Syslog Port", str(TCP_PORT))
cs, _ = tcp_srv.accept(); cs.settimeout(0.5)
append("director.log", "tcp line one ERROR\ntcp line two\n")
tick()
data = b""
try:
    while data.count(b"\n") < 2: data += cs.recv(65535)
except socket.timeout: pass
lines = data.decode().splitlines()
print("\n".join("   >> " + m for m in lines))
check(len(lines) == 2 and "tcp line one" in lines[0], "TCP newline-framed delivery")
check(props["Status"].startswith("Forwarding 2 file(s) to 127.0.0.1:%d/TCP" % TCP_PORT), "TCP status: " + props["Status"])

# ---------- wildcard / all-files
setprop("Protocol", "UDP"); setprop("Syslog Port", str(UDP_PORT)); drain_udp()
for n in ["audio.log", "network.log", "director.log.1", "director.log.2.gz", "notes.txt", "zigbee.log"]:
    append(n, "")
setprop("Log Files", "*, !zigbee.log")
fwd = props.get("Files Being Forwarded", "")
print("   files:", fwd)
check(fwd == "audio.log, director.log, driver_log.log, network.log, other.log", "* = all .log, rotated skipped, ! exclude works")
check("Forwarding 5 file(s)" in props["Status"], "status counts files: " + props["Status"])
append("audio.log", "audio ERROR one\n"); append("network.log", "net WARN two\n"); append("zigbee.log", "zig ERROR excluded\n")
append("director.log.1", "rotated copy ERROR\n")
tick(); msgs = drain_udp(); print("\n".join("   >> " + m for m in msgs))
check(len(msgs) == 2 and any("c4-audio" in m for m in msgs) and any("c4-network" in m for m in msgs), "lines from wildcard files sent, excluded/rotated not")

# new file appears mid-run: picked up on rescan, read from start
append("newsvc.log", "first line already in new file INFO\n")
tick(5); check(not any("newsvc" in m for m in drain_udp()), "new file not seen before rescan")
tick(30); msgs = drain_udp()
check(any("c4-newsvc" in m and "first line already" in m for m in msgs), "new file discovered on rescan and read from beginning")
os.remove(os.path.join(logdir, "network.log")); tick(31)
check("network.log" not in props["Files Being Forwarded"], "deleted file dropped on rescan")

# mixed explicit + glob
setprop("Log Files", "*.txt, director.log")
check(props["Files Being Forwarded"] == "director.log, notes.txt", "glob *.txt + explicit name: " + props["Files Being Forwarded"])

# ---------- browse / remove dropdowns
setprop("Log Files", "director.log")
import io, contextlib
buf = io.StringIO()
with contextlib.redirect_stdout(buf):
    G.ExecuteCommand("LUA_ACTION", lua.table_from({"ACTION": "RefreshFileList"}))
out = buf.getvalue(); print("   lua output:\n" + "\n".join("     " + l for l in out.splitlines()[:6]))
check("audio.log" in out and "KB" in out or " B" in out, "Refresh prints one-file-per-line list with sizes")
check("director.log.1" in out and "rotated copy" in out, "rotated copies flagged in printout")
check("director.log.1" not in lists["Browse Log Files"] and "audio.log" in lists["Browse Log Files"], "browse list excludes rotated copies")
setprop("Browse Log Files", "audio.log")
check(PropsTbl["Log Files"] == "director.log,audio.log", "selecting adds to Log Files: " + str(PropsTbl["Log Files"]))
check(props["Browse Log Files"] == "-- select a file to add --", "browse dropdown resets to placeholder")
check("audio.log" in props["Files Being Forwarded"], "added file is being forwarded")
check("audio.log" in lists["Remove Log File"], "remove list updated")
setprop("Browse Log Files", "audio.log")
check(PropsTbl["Log Files"] == "director.log,audio.log", "no duplicate when added twice")
setprop("Browse Log Files", "* (all .log files)")
check(PropsTbl["Log Files"] == "director.log,audio.log,*", "all-logs item adds *")
setprop("Remove Log File", "director.log")
check(PropsTbl["Log Files"] == "audio.log,*", "remove works: " + str(PropsTbl["Log Files"]))
check(props["Remove Log File"] == "-- select an entry to remove --", "remove dropdown resets")
setprop("Browse Log Files", "-- select a file to add --")
check(PropsTbl["Log Files"] == "audio.log,*", "placeholder selection ignored")

# controller uptime
check(c4vartypes.get("CONTROLLER_UPTIME") == "STRING" and c4vartypes.get("UPTIME_SECONDS") == "NUMBER"
      and c4vartypes.get("LAST_BOOT") == "STRING", "uptime variables created at init")
check(c4vars["CONTROLLER_UPTIME"] == "27 days, 23 hours, 20 minutes", "uptime text at init: " + str(c4vars["CONTROLLER_UPTIME"]))
check(c4vars["UPTIME_SECONDS"] == 2416801, "uptime seconds = " + str(c4vars["UPTIME_SECONDS"]))
check(len(c4vars["LAST_BOOT"]) == 16, "last boot set: " + str(c4vars["LAST_BOOT"]))
check(props["Controller Uptime"].startswith("27 days, 23 hours, 20 minutes (booted "), "uptime property: " + props["Controller Uptime"])
check(fired == [], "no event fired at init")
uptime["value"] = 2416801.25 + 3600
G.ExecuteCommand("UPDATE_UPTIME", lua.table())
check(c4vars["CONTROLLER_UPTIME"] == "28 days, 20 minutes", "programming command updates text (zero hours omitted): " + c4vars["CONTROLLER_UPTIME"])
check(fired == ["Uptime Updated"], "programming command fires Uptime Updated")
G.ExecuteCommand("LUA_ACTION", lua.table_from({"ACTION": "UPDATE_UPTIME"}))
check(len(fired) == 2, "property-page action works too")
fmt = G.formatUptime
for secs, want in [(0, "0 seconds"), (1, "1 second"), (59, "59 seconds"), (60, "1 minute"), (3661, "1 hour, 1 minute"),
                   (86400, "1 day"), (90061, "1 day, 1 hour, 1 minute"), (2*86400 + 120, "2 days, 2 minutes")]:
    check(fmt(secs) == want, "format %d -> %s (got %s)" % (secs, want, fmt(secs)))
uptime["value"] = None   # GetUptime missing -> falls back to /proc/uptime on this Linux test host
G.ExecuteCommand("UPDATE_UPTIME", lua.table())
with open("/proc/uptime") as f: real = int(float(f.read().split()[0]))
check(abs(c4vars["UPTIME_SECONDS"] - real) <= 2, "falls back to /proc/uptime: %s vs %s" % (c4vars["UPTIME_SECONDS"], real))

# disable
setprop("Forwarding Enabled", "No")
check(props["Status"] == "Disabled" and all(t.cancelled or not t.rep for t in timers), "disable stops timers")
check(int(props["Lines Sent"]) > 0, "Lines Sent counter = " + props["Lines Sent"])

shutil.rmtree(logdir)
print("\nRESULT:", "ALL PASS" if not fails else "%d FAILURES" % len(fails))
sys.exit(1 if fails else 0)
