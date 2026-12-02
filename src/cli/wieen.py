#!/usr/bin/env python3
"""Wieen — host side injector for Sober (VinegarHQ Roblox runtime).

Talks to the agent that lives inside the Sober client process over a UNIX
socket, executes Luau inside the game's own VM and prints the results.

    wieen install              install the agent and preload it in the runtime
    wieen launch [url]         start Sober with the agent preloaded
    wieen status               check whether the agent is reachable
    wieen exec "return 1+1"    run a snippet
    wieen run script.lua       run a file
    wieen repl                 interactive session
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import struct
import subprocess
import tempfile
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

APP_ID = "org.vinegarhq.Sober"
REPO = Path(__file__).resolve().parents[2]
AGENT_BUILD = REPO / "build" / "wieen_agent.so"
COMPILER = REPO / "build" / "wieen-compile"


def app_dir() -> Path:
    return Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local/share")) / "flatpak" / APP_ID


def data_dir() -> Path:
    return Path.home() / ".var" / "app" / APP_ID / "data"


def wieen_dir() -> Path:
    d = data_dir() / "wieen"
    d.mkdir(parents=True, exist_ok=True)
    return d


def socket_path() -> Path:
    env = os.environ.get("WIEEN_SOCKET")
    return Path(env) if env else wieen_dir() / "wieen.sock"


def agent_path() -> Path:
    return wieen_dir() / "wieen_agent.so"


# ---------------------------------------------------------------- preload


def runtime_ref() -> str | None:
    """The runtime Sober runs on, as flatpak composes it: app/arch/branch."""
    try:
        out = subprocess.run(
            ["flatpak", "list", "--app", "--columns=application,runtime"],
            capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) >= 2 and parts[0].strip() == APP_ID:
            return parts[1].strip()
    return None


def preload_file() -> Path | None:
    """The ld.so.preload of the runtime deploy Sober is using right now.

    A runtime update replaces the deploy directory wholesale, and the
    preload goes with it - which is why the agent silently stops loading
    after `flatpak update`.
    """
    ref = runtime_ref()
    if not ref:
        return None
    roots = [Path("/var/lib/flatpak/runtime"),
             Path.home() / ".local/share/flatpak/runtime"]
    for root in roots:
        active = root / ref / "active"
        if active.exists():
            return active.resolve() / "files" / "etc" / "ld.so.preload"
    return None


def preload_ok() -> bool | None:
    """True when the agent is registered, False when it is not, None when
    the runtime cannot be inspected (no flatpak, no read access)."""
    path = preload_file()
    if path is None:
        return None
    try:
        return path.read_text().strip() == str(agent_path())
    except FileNotFoundError:
        return False
    except OSError:
        return None


def preload_hint() -> str:
    path = preload_file()
    where = str(path) if path else "the flatpak runtime"
    return (f"the preload is not registered in the current runtime deploy:\n"
            f"  {where}\n"
            f"flatpak updates the runtime by replacing that directory, and the\n"
            f"preload is lost with it. register it again:\n"
            f"  sudo {REPO / 'tools' / 'install_preload.sh'}\n"
            f"or just run: wieen launch (it fixes it before starting Sober)")


# ---------------------------------------------------------------- protocol


BOOTSTRAP = """\
-- the client has no working loadstring: it refuses the call because the
-- thread has no context of a script.  This one hands the source to the
-- host, which compiles it, and the agent loads the result.
--
-- The local shadows the global one, so the scripts of the game keep
-- seeing the stub of the client and are not touched.
--
-- A yield is refused inside a pcall in the thread of the game, and a
-- script that loads its code there must not go on with a wrong answer:
-- the flag tells the agent to run the whole chunk where a yield is
-- allowed.
local loadstring = function(src)
    if not coroutine.isyieldable() then __wieen_ny = true; error("wieen-needs-yield") end
    return coroutine.yield(src)
end
"""


# a loadstring source may be a link: it is downloaded here, because the
# client has no http client of its own
FETCH_LIMIT = 8 * 1024 * 1024
_fetch_cache: dict[str, bytes] = {}


def fetch_link(url: str) -> bytes:
    """Download the source of a loadstring from a link."""
    if url in _fetch_cache:
        return _fetch_cache[url]
    request = urllib.request.Request(url, headers={"User-Agent": "wieen"})
    with urllib.request.urlopen(request, timeout=20) as response:
        data = response.read(FETCH_LIMIT + 1)
    if len(data) > FETCH_LIMIT:
        raise RuntimeError(f"the link is bigger than {FETCH_LIMIT} bytes")
    if not data.strip():
        raise RuntimeError("the link is empty")
    _fetch_cache[url] = data
    return data


def content_dir() -> Path:
    """The folder rbxasset:// is read from."""
    return data_dir() / "sober" / "assets" / "content"


def make_asset(name: str, data: bytes) -> str:
    """Put the bytes into the content folder of the client."""
    clean = name.replace("\\", "/").lstrip("/")
    if not clean or ".." in clean.split("/"):
        raise ValueError(f"bad asset name: {name}")
    path = content_dir() / "wieen" / clean
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return "rbxasset://wieen/" + clean


def set_clipboard(text: str) -> bool:
    """Give the text to a process that keeps it for the session."""
    helper = REPO / "tools" / "wieen_clip.py"
    if not helper.exists():
        raise FileNotFoundError(f"clipboard helper missing: {helper}")
    subprocess.Popen([sys.executable, str(helper), text, "300"],
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     stdin=subprocess.DEVNULL, start_new_session=True,
                     env=dict(os.environ))
    return True


# the key codes of a US layout: the scripts name keys by the codes of
# windows, the tool that presses them speaks the codes of the kernel
VK_TO_KEYCODE = {
    0x08: 14, 0x09: 15, 0x0D: 28, 0x10: 42, 0x11: 29, 0x12: 56, 0x13: 58,
    0x14: 58, 0x1B: 1, 0x20: 57, 0x21: 104, 0x22: 109, 0x23: 107,
    0x24: 102, 0x25: 105, 0x26: 103, 0x27: 106, 0x28: 108, 0x2D: 110,
    0x2E: 111, 0x5B: 125, 0x5C: 126, 0x5D: 127, 0x90: 69, 0x91: 70,
    0xA0: 42, 0xA1: 54, 0xA2: 29, 0xA3: 97, 0xA4: 56, 0xA5: 100,
    0xBA: 39, 0xBB: 13, 0xBC: 51, 0xBD: 12, 0xBE: 52, 0xBF: 53,
    0xC0: 41, 0xDB: 26, 0xDC: 43, 0xDD: 27, 0xDE: 40,
}
for _i in range(10):
    VK_TO_KEYCODE[0x30 + _i] = 2 + _i
for _i in range(26):
    VK_TO_KEYCODE[0x41 + _i] = 30 + _i if _i < 15 else 30 + _i
# the letters after L are shifted by the layout: a..l, then ; .. m
VK_TO_KEYCODE.update({0x4D: 50, 0x4E: 49, 0x4F: 24, 0x50: 25, 0x51: 16,
                      0x52: 19, 0x53: 31, 0x54: 20, 0x55: 22, 0x56: 47,
                      0x57: 17, 0x58: 45, 0x59: 21, 0x5A: 44})
for _i in range(12):
    VK_TO_KEYCODE[0x70 + _i] = [59, 60, 61, 62, 63, 64, 65, 66, 67, 68,
                                87, 88][_i]


def press_key(down: bool, vk: int) -> bool:
    code = VK_TO_KEYCODE.get(vk)
    if code is None:
        raise ValueError(f"no key code for {vk}")
    subprocess.run(["ydotool", "key", f"{code}:{'1' if down else '0'}"],
                   check=True, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, timeout=10)
    return True


def move_mouse(kind: str, x: int, y: int) -> bool:
    if kind == "abs":
        argv = ["ydotool", "mousemove", "--absolute",
                "--xpos", str(x), "--ypos", str(y)]
    elif kind == "rel":
        argv = ["ydotool", "mousemove", "--xpos", str(x), "--ypos", str(y)]
    elif kind == "wheel":
        argv = ["ydotool", "mousemove", "--wheel", "--xpos", str(x),
                "--ypos", str(y)]
    else:
        raise ValueError(f"bad move: {kind}")
    subprocess.run(argv, check=True, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, timeout=10)
    return True


def press_button(button: str, down: bool) -> bool:
    # 0x00 is the left button, 0x40 marks the press alone
    index = {"1": 0x00, "2": 0x01, "3": 0x02}.get(button)
    if index is None:
        raise ValueError(f"bad button: {button}")
    argv = ["ydotool", "click", f"0x{index | (0x40 if down else 0x80):02x}"]
    subprocess.run(argv, check=True, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, timeout=10)
    return True


def http_request(options: dict) -> dict:
    """The request of a script: the network lives on this side."""
    url = str(options.get("Url") or "")
    if not url:
        raise ValueError("the Url is empty")
    method = str(options.get("Method") or "GET").upper()
    headers = {str(k): str(v)
               for k, v in (options.get("Headers") or {}).items()}
    body = options.get("Body")
    if body is not None and not isinstance(body, (bytes, bytearray)):
        body = str(body).encode("utf-8", "surrogateescape")
    if method in ("GET", "HEAD"):
        body = None
    request = urllib.request.Request(url, data=body, headers=headers,
                                     method=method)
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            data = response.read()
            return {
                "Success": True,
                "StatusCode": response.status,
                "StatusMessage": response.reason or "",
                "Headers": {str(k): str(v)
                            for k, v in response.headers.items()},
                "Body": data.decode("utf-8", "replace"),
            }
    except urllib.error.HTTPError as error:
        data = error.read()
        return {
            "Success": False,
            "StatusCode": error.code,
            "StatusMessage": str(error.reason or ""),
            "Headers": {str(k): str(v)
                        for k, v in (error.headers or {}).items()},
            "Body": data.decode("utf-8", "replace"),
        }


def lua_quote(text: str) -> str:
    """A Lua short string literal for the message."""
    out = ['"']
    for ch in text:
        if ch in '"\\':
            out.append("\\" + ch)
        elif ch == "\n":
            out.append("\\n")
        elif ord(ch) < 32 or ord(ch) == 127:
            out.append("\\%d" % ord(ch))
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def lua_text_chunk(data: bytes) -> str:
    """A Lua source whose chunk returns the given bytes as a string."""
    level = 0
    while (b"]" + b"=" * level + b"]") in data:
        level += 1
    eq = "=" * level
    return "return [" + eq + "[\n" + data.decode("utf-8", "surrogateescape") + "]" + eq + "]"


def is_text(data: bytes) -> bool:
    """Whether the bytes can be written into a Luau source as they are."""
    if b"\x00" in data:
        return False
    try:
        data.decode("utf-8")
        return True
    except UnicodeDecodeError:
        return False


def lua_literal(data: bytes) -> str:
    """The bytes as a Lua string literal, escaped for everything else."""
    out = ['"']
    for byte in data:
        if byte == 0x22:
            out.append('\\"')
        elif byte == 0x5C:
            out.append("\\\\")
        elif byte == 0x0A:
            out.append("\\n")
        elif 32 <= byte < 127:
            out.append(chr(byte))
        else:
            out.append("\\%03d" % byte)
    out.append('"')
    return "".join(out)


def lua_bytes_chunk(data: bytes) -> str:
    """A Lua source that returns the bytes, escapes for everything else.

    An asset of a script is a picture, not a source: it has no text form,
    so every byte outside the printable range goes as a decimal escape.
    """
    return "return " + lua_literal(data)


# the files a script reads and writes live here, next to the agent; the
# sandbox of the client has no filesystem of its own
def workspace() -> Path:
    root = wieen_dir() / "workspace"
    root.mkdir(parents=True, exist_ok=True)
    return root.resolve()


def workspace_path(raw: str) -> Path:
    """Resolve a script's path inside the workspace, never above it."""
    root = workspace()
    cleaned = raw.replace("\\", "/").lstrip("/")
    path = (root / cleaned).resolve()
    if path != root and root not in path.parents:
        raise ValueError("the path leaves the workspace")
    return path


def lua_value(value) -> str:
    if value is None:
        return "nil"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, (list, tuple)):
        return "{" + ",".join(lua_quote(str(v)) for v in value) + "}"
    return lua_quote(str(value))


# a snapshot of the workspace is embedded into every chunk: the file
# functions of a script read it, and the writes are collected in a table
# that is flushed to the host by the next chunk.  Nothing of it yields in
# the middle of a script, so `wait` and the scheduler of the game keep
# working after a writefile.
SNAPSHOT_FILE_LIMIT = 2 * 1024 * 1024
SNAPSHOT_TOTAL_LIMIT = 8 * 1024 * 1024

FILES_PRELUDE_BODY = r"""
local __fs = _G.__wieen_fs
if type(__fs) ~= "table" then
    __fs = { files = {}, writes = {}, del = {}, mk = {}, rm = {}, dirs = {} }
    _G.__wieen_fs = __fs
end
__fs.root = %ROOT%
__fs.files = {%FILES%}
__fs.dirs = {%DIRS%}
if next(__fs.writes) or next(__fs.del) or next(__fs.mk) or next(__fs.rm) then
    local parts = {}
    for p, d in pairs(__fs.writes) do
        parts[#parts + 1] = "w\31" .. #p .. "\31" .. p .. #d .. "\31" .. d
    end
    for p in pairs(__fs.del) do
        parts[#parts + 1] = "d\31" .. #p .. "\31" .. p .. "0\31"
    end
    for p in pairs(__fs.mk) do
        parts[#parts + 1] = "m\31" .. #p .. "\31" .. p .. "0\31"
    end
    for p in pairs(__fs.rm) do
        parts[#parts + 1] = "r\31" .. #p .. "\31" .. p .. "0\31"
    end
    local __f = coroutine.yield("\1f:flush\31\31" .. table.concat(parts))
    if __f then __f() end
    __fs.writes = {}
    __fs.del = {}
    __fs.mk = {}
    __fs.rm = {}
end
local function __norm(p)
    p = tostring(p):gsub("\\", "/")
    p = p:gsub("^/+", "")
    return (p:gsub("/+$", ""))
end
local function __prefix(p)
    if p == "" then return "" end
    return p .. "/"
end
writefile = function(p, d)
    p = __norm(p)
    d = tostring(d)
    __fs.files[p] = d
    __fs.writes[p] = d
    __fs.del[p] = nil
end
appendfile = function(p, d)
    p = __norm(p)
    local old = __fs.files[p] or ""
    __fs.files[p] = old .. tostring(d)
    __fs.writes[p] = __fs.files[p]
    __fs.del[p] = nil
end
readfile = function(p)
    p = __norm(p)
    local v = __fs.files[p]
    if v == nil then error("wieen: no such file: " .. p, 2) end
    return v
end
isfile = function(p)
    return __fs.files[__norm(p)] ~= nil
end
isfolder = function(p)
    p = __norm(p)
    if __fs.dirs[p] then return true end
    local pre = __prefix(p)
    for k in pairs(__fs.files) do
        if k:sub(1, #pre) == pre then return true end
    end
    return false
end
makefolder = function(p)
    p = __norm(p)
    __fs.dirs[p] = true
    __fs.mk[p] = true
end
delfile = function(p)
    p = __norm(p)
    __fs.files[p] = nil
    __fs.writes[p] = nil
    __fs.del[p] = true
end
delfolder = function(p)
    p = __norm(p)
    local pre = __prefix(p)
    for k in pairs(__fs.files) do
        if k:sub(1, #pre) == pre then
            __fs.files[k] = nil
            __fs.writes[k] = nil
            __fs.del[k] = true
        end
    end
    for k in pairs(__fs.dirs) do
        if k == p or k:sub(1, #pre) == pre then
            __fs.dirs[k] = nil
            __fs.rm[k] = true
        end
    end
end
listfiles = function(p)
    p = __norm(p)
    local pre = __prefix(p)
    local seen, out = {}, {}
    local function add(k)
        if k:sub(1, #pre) ~= pre then return end
        local name = k:sub(#pre + 1):match("^[^/]+")
        if not name or seen[name] then return end
        seen[name] = true
        out[#out + 1] = __fs.root .. pre .. name
    end
    for k in pairs(__fs.files) do add(k) end
    for k in pairs(__fs.dirs) do add(k) end
    return out
end
-- The environment of a script is the table its own globals live in.
-- The _G of the client is a scratch table of a few keys, not it, and an
-- executor script that looks its functions up in getgenv() would see
-- nothing there.
local __wieen_env = _G
if type(getfenv) == "function" then
    -- the sandbox of the game thread refuses getfenv on a function that
    -- came from another one, and a chunk that runs there must not die on
    -- it: the env falls back to _G, and the run of the script outside the
    -- game thread computes it again.
    local __ok, __e = pcall(getfenv, 1)
    if __ok and type(__e) == "table" then __wieen_env = __e end
end
getgenv = function() return __wieen_env end

-- The loadstring of the client is disabled: the agent compiles the
-- source itself.  The global gives the text to it and takes the function
-- back, the same way a loadstring chunk of the compiler does.
loadstring = function(src)
    if not coroutine.isyieldable() then
        __wieen_ny = true
        error("wieen-needs-yield")
    end
    return coroutine.yield(tostring(src))
end

-- A container for the guis of a script: the client keeps its own out of
-- reach, so the PlayerGui is the one that is there.
gethui = function()
    local pl = game:GetService("Players").LocalPlayer
    return (pl and pl:FindFirstChild("PlayerGui")) or game:GetService("Players")
end

-- A wait of the client puts the thread into the wait list of its
-- scheduler, and that scheduler is not the one resuming a thread of ours:
-- the thread is resumed twice, and the second resume fails with
-- "cannot resume non-suspended coroutine".  The agent takes a wait of its
-- own instead: the thread yields the time it wants and comes back with
-- the time that passed.
local function __wieen_wait(t)
    if not coroutine.isyieldable() then
        __wieen_ny = true
        error("wieen-needs-yield")
    end
    local dt = coroutine.yield("\1w:" .. tostring(tonumber(t) or 0))
    return tonumber(dt) or 0
end
wait = __wieen_wait
local __task_orig = task
local __task_mt = type(__task_orig) == "table" and getmetatable(__task_orig)
if type(__task_orig) == "table" and
   not (type(__task_mt) == "table" and rawget(__task_mt, "__wieen_task")) then
    task = setmetatable({ wait = __wieen_wait },
                        { __index = __task_orig, __wieen_task = true })
end
-- ---------------------------------------------------------------- the api
-- The part of the executor that is plain Lua: the agent is not touched.

identifyexecutor = function() return "Wieen", "2.748" end

-- a call of our own code; the game never calls these by itself
checkcaller = function() return true end

isrbxactive = function() return true end
do
    local focused = true
    pcall(function()
        local input = game:GetService("UserInputService")
        if input == nil then return end
        input.WindowFocused:Connect(function() focused = true end)
        input.WindowFocusReleased:Connect(function() focused = false end)
    end)
    isrbxactive = function() return focused end
end

isreadonly = function(t)
    return type(t) == "table" and table.isfrozen ~= nil and table.isfrozen(t)
end

local function __is_c_function(f)
    if type(f) ~= "function" then return nil end
    local ok, source = pcall(debug.info, f, "s")
    if not ok then return nil end
    return source == "[C]"
end
local __c_closures = setmetatable({}, {__mode = "k"})
iscclosure = function(f)
    if __c_closures[f] then return true end
    return __is_c_function(f) == true
end
islclosure = function(f)
    if __c_closures[f] then return false end
    return __is_c_function(f) == false
end
-- the body stays Lua; the marker beside it is what iscclosure() reads
newcclosure = function(f)
    if type(f) ~= "function" then return f end
    local wrapped = function(...)
        return f(...)
    end
    __c_closures[wrapped] = true
    return wrapped
end
clonefunction = function(f)
    if type(f) ~= "function" then return f end
    return function(...)
        return f(...)
    end
end

loadfile = function(p)
    local data = readfile(p)
    if data == nil then
        return nil, "wieen: cannot read " .. tostring(p)
    end
    return loadstring(data)
end

-- crypt: base64 and lz4 follow the formats, the cipher is our own, so a
-- script that talks to a server with its own format will not match it
crypt = crypt or {}
crypt.generatebytes = function(n)
    n = tonumber(n) or 16
    local out = {}
    for i = 1, n do
        out[i] = string.char(math.random(0, 255))
    end
    return table.concat(out)
end
crypt.generatekey = function()
    return crypt.generatebytes(32)
end
local __b64chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
local __b64index = {}
for i = 1, 64 do
    __b64index[__b64chars:sub(i, i)] = i - 1
end
local function __b64char(n)
    return __b64chars:sub(n + 1, n + 1)
end
crypt.base64encode = function(data)
    data = tostring(data)
    local out = {}
    for i = 1, #data, 3 do
        local a, b, c = data:byte(i, i + 2)
        local x = a * 65536 + (b or 0) * 256 + (c or 0)
        local piece = __b64char(math.floor(x / 262144) % 64) ..
                      __b64char(math.floor(x / 4096) % 64) ..
                      __b64char(math.floor(x / 64) % 64) ..
                      __b64char(x % 64)
        if b == nil then
            piece = piece:sub(1, 2) .. "=="
        elseif c == nil then
            piece = piece:sub(1, 3) .. "="
        end
        out[#out + 1] = piece
    end
    return table.concat(out)
end
crypt.base64decode = function(data)
    data = tostring(data):gsub("[^%w%+/%=]", "")
    local out = {}
    for i = 1, #data, 4 do
        local v1 = __b64index[data:sub(i, i)] or 0
        local v2 = __b64index[data:sub(i + 1, i + 1)] or 0
        local v3 = __b64index[data:sub(i + 2, i + 2)]
        local v4 = __b64index[data:sub(i + 3, i + 3)]
        local x = v1 * 262144 + v2 * 4096 + (v3 or 0) * 64 + (v4 or 0)
        out[#out + 1] = string.char(math.floor(x / 65536) % 256)
        if v3 ~= nil then
            out[#out + 1] = string.char(math.floor(x / 256) % 256)
        end
        if v4 ~= nil then
            out[#out + 1] = string.char(x % 256)
        end
    end
    return table.concat(out)
end
local function __wieen_seed(key, iv)
    local seed = tostring(key or "") .. tostring(iv or "")
    if seed == "" then seed = "\0" end
    return seed
end
local function __wieen_mix(state, byte)
    return bit32.band(bit32.bxor(bit32.lshift(state, 5) + state, byte), 0xFF)
end
crypt.encrypt = function(data, key, iv, mode)
    data = tostring(data)
    local seed = __wieen_seed(key, iv)
    local out = {}
    local state = 0
    for i = 1, #data do
        local k = seed:byte((i - 1) % #seed + 1)
        local c = bit32.bxor(data:byte(i), bit32.bxor(k, state))
        out[i] = string.char(c)
        state = __wieen_mix(state, c)
    end
    return table.concat(out)
end
crypt.decrypt = function(data, key, iv, mode)
    data = tostring(data)
    local seed = __wieen_seed(key, iv)
    local out = {}
    local state = 0
    for i = 1, #data do
        local k = seed:byte((i - 1) % #seed + 1)
        local c = data:byte(i)
        out[i] = string.char(bit32.bxor(c, bit32.bxor(k, state)))
        state = __wieen_mix(state, c)
    end
    return table.concat(out)
end

-- lz4: a block of literals is a valid block, and the decoder follows the
-- real format, so what is made here reads back to the same bytes
lz4compress = function(data)
    data = tostring(data)
    local n = #data
    local parts = {string.char(math.min(n, 15) * 16)}
    if n >= 15 then
        local rest = n - 15
        while rest >= 255 do
            parts[#parts + 1] = string.char(255)
            rest = rest - 255
        end
        parts[#parts + 1] = string.char(rest)
    end
    parts[#parts + 1] = data
    return table.concat(parts)
end
lz4decompress = function(block, size)
    block = tostring(block)
    size = tonumber(size) or 0
    local buf = ""
    local i, n = 1, #block
    while i <= n do
        local token = block:byte(i)
        i = i + 1
        local literals = math.floor(token / 16)
        if literals == 15 then
            local b
            repeat
                b = block:byte(i)
                i = i + 1
                literals = literals + b
            until b ~= 255
        end
        if literals > 0 then
            buf = buf .. block:sub(i, i + literals - 1)
            i = i + literals
        end
        if i > n or (size > 0 and #buf >= size) then break end
        local offset = block:byte(i) + block:byte(i + 1) * 256
        i = i + 2
        if offset == 0 then break end
        local match = token % 16
        if match == 15 then
            local b
            repeat
                b = block:byte(i)
                i = i + 1
                match = match + b
            until b ~= 255
        end
        match = match + 4
        local pos = #buf - offset + 1
        if pos < 1 then break end
        local left = match
        while left > 0 do
            local take = math.min(left, #buf - pos + 1)
            buf = buf .. buf:sub(pos, pos + take - 1)
            pos = pos + take
            left = left - take
        end
    end
    if size > 0 and #buf > size then
        buf = buf:sub(1, size)
    end
    return buf
end

-- the console of the executor: the text goes to the console of the game
rconsolecreate = function() return true end
rconsolename = function() return true end
rconsoleprint = function(text) print(tostring(text)) return true end
rconsoleclear = function() return true end
rconsolewarn = function(text) warn(tostring(text)) return true end
rconsoleinfo = function(text) print(tostring(text)) return true end
rconsoleerr = function(text) warn(tostring(text)) return true end

-- a call that needs the host: it goes over the socket, and the answer comes
-- back as the value of the yield
local function __wieen_host(marker, payload)
    if not coroutine.isyieldable() then
        __wieen_ny = true
        error("wieen-needs-yield")
    end
    return coroutine.yield(marker .. tostring(payload))
end

local function __wieen_host_value(marker, payload)
    local reply = __wieen_host(marker, payload)
    -- the host answers with a compiled chunk: its value is the answer
    if type(reply) == "function" then reply = reply() end
    return reply
end

request = function(options)
    local service = game:GetService("HttpService")
    local ok, payload = pcall(function()
        return service:JSONEncode(options or {})
    end)
    if not ok then
        error("request: cannot encode the table: " .. tostring(payload), 2)
    end
    local reply = __wieen_host_value("\1r:", payload)
    if type(reply) == "table" then
        return reply
    end
    local decoded, data = pcall(function()
        return service:JSONDecode(tostring(reply))
    end)
    if decoded and type(data) == "table" then
        return data
    end
    return {Success = false, StatusCode = 0, StatusMessage = tostring(reply),
            Headers = {}, Body = ""}
end
http_request = request

-- Drawing: the client has no drawing api, so an object is a userdata with a
-- metatable of our own and a gui element under a ScreenGui in the PlayerGui
Drawing = {}
Drawing.Fonts = {UI = 0, System = 1, Plex = 2, Monospace = 3}
local __draw_objects = setmetatable({}, {__mode = "k"})
local __draw_gui = nil

local function __draw_parent()
    if __draw_gui ~= nil and __draw_gui.Parent ~= nil then
        return __draw_gui
    end
    local player = game:GetService("Players").LocalPlayer
    local gui = player and player:FindFirstChild("PlayerGui")
    if gui == nil then return nil end
    local screen = Instance.new("ScreenGui")
    screen.Name = "WieenDrawings"
    screen.ResetOnSpawn = false
    screen.IgnoreGuiInset = true
    screen.DisplayOrder = 9999
    screen.Parent = gui
    __draw_gui = screen
    return screen
end

local function __draw_font(font)
    if font == 2 then return Enum.Font.GothamMedium end
    if font == 3 then return Enum.Font.Code end
    return Enum.Font.Gotham
end

local function __draw_render(st)
    local gui = st.gui
    if gui == nil or st.removed then return end
    local p = st.props
    local color = p.Color or Color3.new(1, 1, 1)
    local transparency = p.Transparency or 0
    gui.Visible = p.Visible ~= false
    gui.ZIndex = p.ZIndex or 2
    if st.kind == "Text" then
        gui.Text = tostring(p.Text or "")
        gui.TextColor3 = color
        gui.TextTransparency = transparency
        gui.TextSize = p.Size or 14
        gui.Font = __draw_font(p.Font)
        gui.TextStrokeTransparency = (p.Outline == true) and transparency or 1
        gui.TextStrokeColor3 = p.OutlineColor or Color3.new(0, 0, 0)
        gui.TextXAlignment = p.Center and Enum.TextXAlignment.Center
                                   or Enum.TextXAlignment.Left
        if p.Position then
            gui.Position = UDim2.fromOffset(p.Position.X, p.Position.Y)
        end
        return
    end
    if st.kind == "Image" then
        gui.Image = tostring(p.Data or "")
        gui.ImageColor3 = color
        gui.ImageTransparency = transparency
        if p.Position then
            gui.Position = UDim2.fromOffset(p.Position.X, p.Position.Y)
        end
        if p.Size then
            gui.Size = UDim2.fromOffset(p.Size.X or 0, p.Size.Y or 0)
        end
        return
    end
    if st.kind == "Line" then
        local from, to = p.From, p.To
        if from and to then
            local dx, dy = to.X - from.X, to.Y - from.Y
            local length = math.sqrt(dx * dx + dy * dy)
            gui.AnchorPoint = Vector2.new(0.5, 0.5)
            gui.Position = UDim2.fromOffset(from.X + dx / 2, from.Y + dy / 2)
            gui.Size = UDim2.fromOffset(math.max(length, 0.1), p.Thickness or 1)
            gui.Rotation = math.deg(math.atan2(dy, dx))
        end
        gui.BackgroundColor3 = color
        gui.BackgroundTransparency = transparency
        return
    end
    -- Square, Rectangle, Circle, Quad, Triangle, Polygon: a frame
    local from, to = p.From, p.To
    local pos, size = p.Position, p.Size
    if from and to then
        pos = Vector2.new(math.min(from.X, to.X), math.min(from.Y, to.Y))
        size = Vector2.new(math.abs(to.X - from.X), math.abs(to.Y - from.Y))
    end
    if pos then gui.Position = UDim2.fromOffset(pos.X, pos.Y) end
    if size then gui.Size = UDim2.fromOffset(size.X, size.Y) end
    local filled = p.Filled ~= false
    gui.BackgroundColor3 = color
    gui.BackgroundTransparency = filled and transparency or 1
    if st.stroke then
        st.stroke.Color = color
        st.stroke.Thickness = p.Thickness or 1
        st.stroke.Transparency = filled and 1 or transparency
    end
end

local function __draw_remove(self)
    local st = __draw_objects[self]
    if st == nil then return end
    st.removed = true
    if st.gui then
        st.gui:Destroy()
        st.gui = nil
    end
    __draw_objects[self] = nil
end

Drawing.new = function(kind)
    local known = {
        Line = true, Text = true, Image = true, Square = true,
        Rectangle = true, Circle = true, Quad = true, Triangle = true,
        Polygon = true,
    }
    if not known[kind] then return nil end
    local parent = __draw_parent()
    if parent == nil then return nil end
    local st = {kind = kind, props = {}, removed = false}
    local gui
    if kind == "Text" then
        gui = Instance.new("TextLabel")
        gui.BackgroundTransparency = 1
        gui.BorderSizePixel = 0
        gui.Text = ""
        gui.TextSize = 14
        gui.Size = UDim2.fromOffset(0, 0)
        gui.AutomaticSize = Enum.AutomaticSize.XY
        gui.TextWrapped = false
    elseif kind == "Image" then
        gui = Instance.new("ImageLabel")
        gui.BackgroundTransparency = 1
        gui.BorderSizePixel = 0
        gui.Size = UDim2.fromOffset(64, 64)
    else
        gui = Instance.new("Frame")
        gui.BorderSizePixel = 0
        gui.BackgroundColor3 = Color3.new(1, 1, 1)
        gui.Size = UDim2.fromOffset(0, 0)
        if kind == "Circle" then
            local corner = Instance.new("UICorner")
            corner.CornerRadius = UDim.new(1, 0)
            corner.Parent = gui
        end
        local stroke = Instance.new("UIStroke")
        stroke.Color = Color3.new(1, 1, 1)
        stroke.Thickness = 1
        stroke.Transparency = 1
        stroke.ApplyStrokeMode = Enum.ApplyStrokeMode.Border
        stroke.Parent = gui
        st.stroke = stroke
    end
    gui.Name = "WieenDrawing"
    gui.ZIndex = 2
    gui.Parent = parent
    st.gui = gui
    local object = newproxy(true)
    local metatable = getmetatable(object)
    __draw_objects[object] = st
    metatable.__index = function(self, key)
        if key == "Remove" or key == "Destroy" then
            return __draw_remove
        end
        if key == "Kind" then return st.kind end
        local value = st.props[key]
        if value ~= nil then return value end
        if key == "Visible" then return true end
        if key == "Transparency" then return 0 end
        if key == "ZIndex" then return 2 end
        if key == "Thickness" then return 1 end
        return nil
    end
    metatable.__newindex = function(self, key, value)
        if st.removed then return end
        st.props[key] = value
        __draw_render(st)
    end
    metatable.__tostring = function()
        return "Drawing(" .. st.kind .. ")"
    end
    return object
end

isrenderobj = function(object)
    return __draw_objects[object] ~= nil
end
getrenderproperty = function(object, key)
    return object[key]
end
cleardrawcache = function()
    local objects = {}
    for object in pairs(__draw_objects) do
        objects[#objects + 1] = object
    end
    for _, object in ipairs(objects) do
        __draw_remove(object)
    end
    return true
end

-- the clipboard belongs to a process, so a helper of the host holds the
-- text: a paste in another window still finds it
setclipboard = function(text)
    return __wieen_host_value("\1c:", tostring(text)) == true
end

-- an asset the client will load by its name: the bytes go into the
-- content folder of the client, and the uri points there
getcustomasset = function(path)
    path = tostring(path)
    local data = readfile(path)
    if data == nil then
        error("getcustomasset: no such file: " .. path, 2)
    end
    local uri = __wieen_host_value("\1a:", path .. "\31" .. data)
    if type(uri) ~= "string" then
        error("getcustomasset: the host did not take " .. path, 2)
    end
    return uri
end

-- the keys and the mouse of the game are the keys and the mouse of the
-- session: the host presses them for real, so the engine sees its own input
local function __wieen_key(down, vk)
    return __wieen_host_value("\1k:", (down and "1" or "0") .. "\31"
                              .. tostring(math.floor(tonumber(vk) or 0))) == true
end
keypress = function(vk) return __wieen_key(true, vk) end
keyrelease = function(vk) return __wieen_key(false, vk) end
keyclick = function(vk) __wieen_key(true, vk) return __wieen_key(false, vk) end

local function __wieen_mouse(kind, a, b)
    return __wieen_host_value("\1m:", kind .. "\31" .. tostring(a or "")
                              .. "\31" .. tostring(b or "")) == true
end
mouse1click = function() __wieen_mouse("1", true) return __wieen_mouse("1", false) end
mouse1press = function() return __wieen_mouse("1", true) end
mouse1release = function() return __wieen_mouse("1", false) end
mouse2click = function() __wieen_mouse("2", true) return __wieen_mouse("2", false) end
mouse2press = function() return __wieen_mouse("2", true) end
mouse2release = function() return __wieen_mouse("2", false) end
mouse3click = function() __wieen_mouse("3", true) return __wieen_mouse("3", false) end
mouse3press = function() return __wieen_mouse("3", true) end
mouse3release = function() return __wieen_mouse("3", false) end
mousemoveabs = function(x, y) return __wieen_mouse("abs", x, y) end
mousemoverel = function(x, y) return __wieen_mouse("rel", x, y) end
mousescroll = function(n) return __wieen_mouse("wheel", n, 0) end

-- the environment of the game is out of reach of a script, so this is the
-- table the executor itself lives in, with the game in it
getrenv = function()
    local env = getgenv()
    if type(env) ~= "table" then return _G end
    if env.game == game then return env end
    return setmetatable({game = game, workspace = workspace, script = script},
                        {__index = env})
end

-- the identity of a thread is a property of the client; a script gets a
-- number and the number holds for the calls it makes
local __wieen_identity = _G.__wieen_identity or 8
_G.__wieen_identity = __wieen_identity
getthreadidentity = function() return __wieen_identity end
getidentity = getthreadidentity
setthreadidentity = function(n)
    local old = __wieen_identity
    n = tonumber(n)
    if n ~= nil then
        __wieen_identity = n
        _G.__wieen_identity = n
    end
    return old
end
setidentity = setthreadidentity

-- the client does not hand its frame limit to a script; the value is kept
-- here, so a script that sets and reads it back sees its own number
_G.__wieen_fpscap = _G.__wieen_fpscap or 60
getfpscap = function() return _G.__wieen_fpscap end
setfpscap = function(n)
    local old = _G.__wieen_fpscap
    n = tonumber(n)
    if n ~= nil then _G.__wieen_fpscap = n end
    return old
end

-- a queued source waits for the place to change: every chunk of a new
-- place sees a different id and runs it first
queue_on_teleport = function(source)
    _G.__wieen_teleport = {source = tostring(source), place = game.PlaceId}
    return true
end
do
    local queued = _G.__wieen_teleport
    if type(queued) == "table" and type(queued.source) == "string" and
       tonumber(queued.place) ~= game.PlaceId then
        _G.__wieen_teleport = nil
        local ok, err = pcall(function()
            local fn = loadstring(queued.source)
            if fn then fn() end
        end)
        if not ok and warn then warn("queued source: " .. tostring(err)) end
    end
end

-- the scripts that run now: the client keeps them in its ScriptContext,
-- and the local ones under the PlayerScripts of the player
getrunningscripts = function()
    local list = {}
    local seen = {}
    local function take(object)
        if typeof(object) == "Instance" and object:IsA("LuaSourceContainer")
           and not seen[object] then
            seen[object] = true
            list[#list + 1] = object
        end
    end
    local ok, context = pcall(function()
        return game:GetService("ScriptContext")
    end)
    if ok and context then
        local kids = context:GetChildren()
        for i = 1, #kids do take(kids[i]) end
    end
    local players = game:GetService("Players")
    local player = players and players.LocalPlayer
    local holder = player and player:FindFirstChild("PlayerScripts")
    if holder then
        local kids = holder:GetDescendants()
        for i = 1, #kids do take(kids[i]) end
    end
    return list
end
getscripts = getrunningscripts

-- the environment of a script: the client does not give it out, so the
-- executor takes what it has and keeps the script in it
getsenv = function(target)
    local ok, env = pcall(getfenv, target)
    if ok and type(env) == "table" then
        if env.script == nil then env.script = target end
        return env
    end
    local base = getgenv()
    local made = {script = target}
    if type(base) == "table" then
        for key, value in pairs(base) do
            if made[key] == nil then made[key] = value end
        end
    end
    made.script = target
    return made
end

-- Dex takes a saveinstance of the executor when it is there, and otherwise
-- loads one from a link that no longer exists: the stub keeps the explorer
-- itself working and says plainly that saving is not there.
saveinstance = saveinstance or function()
    error("saveinstance is not a part of this executor", 2)
end
"""


def snapshot() -> tuple[Path, list[tuple[str, bytes]], set[str]]:
    """The files of the workspace a script may see."""
    root = workspace()
    files: list[tuple[str, bytes]] = []
    dirs: set[str] = set()
    total = 0
    for base, subdirs, names in os.walk(root, followlinks=False):
        rel_base = os.path.relpath(base, root)
        rel_base = "" if rel_base == "." else rel_base.replace(os.sep, "/")
        if rel_base:
            dirs.add(rel_base)
        for name in sorted(names):
            path = Path(base) / name
            if path.is_symlink() or not path.is_file():
                continue
            try:
                data = path.read_bytes()
            except OSError:
                continue
            if len(data) > SNAPSHOT_FILE_LIMIT or total + len(data) > SNAPSHOT_TOTAL_LIMIT:
                continue
            rel = f"{rel_base}/{name}" if rel_base else name
            files.append((rel, data))
            total += len(data)
    return root, files, dirs


def files_table_lua() -> str:
    """The workspace as a Lua table literal, for the answer to a flush."""
    _, files, _ = snapshot()
    return "{" + ",".join(
        f"[{lua_literal(rel.encode())}]={lua_literal(data)}"
        for rel, data in files) + "}"


def files_prelude() -> str:
    """The file functions of a script, with a snapshot of the workspace."""
    root, files, dirs = snapshot()
    body = FILES_PRELUDE_BODY
    body = body.replace("%ROOT%", lua_literal((str(root) + "/").encode()))
    body = body.replace("%FILES%", ",".join(
        f"[{lua_literal(rel.encode())}]={lua_literal(data)}" for rel, data in files))
    body = body.replace("%DIRS%", ",".join(
        f"[{lua_literal(d.encode())}]=true" for d in sorted(dirs)))
    return body


def flush_op(payload: bytes) -> None:
    """Apply the writes a script collected, in the order it made them."""
    index = 0
    while index < len(payload):
        kind = payload[index:index + 1]
        index += 1
        if payload[index:index + 1] != b"\x1f":
            raise ValueError("the flush payload is broken")
        index += 1

        def number() -> int:
            nonlocal index
            start = index
            while index < len(payload) and payload[index:index + 1].isdigit():
                index += 1
            if start == index or payload[index:index + 1] != b"\x1f":
                raise ValueError("the flush payload is broken")
            value = int(payload[start:index])
            index += 1
            return value

        name_len = number()
        name = payload[index:index + name_len].decode("utf-8", "surrogateescape")
        index += name_len
        data_len = number()
        data = payload[index:index + data_len]
        index += data_len
        if kind == b"w":
            path = workspace_path(name)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        elif kind == b"d":
            file_op("delfile", name, "")
        elif kind == b"m":
            file_op("makefolder", name, "")
        elif kind == b"r":
            file_op("delfolder", name, "")
        else:
            raise ValueError(f"unknown flush entry: {kind!r}")


def file_op(op: str, raw_path: str, data: str):
    """One call of the file functions of a script, done on this side."""
    path = workspace_path(raw_path)
    payload = data.encode("utf-8", "surrogateescape")
    if op == "write":
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(payload)
        return None
    if op == "append":
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("ab") as handle:
            handle.write(payload)
        return None
    if op == "read":
        if not path.is_file():
            raise FileNotFoundError(f"no such file: {raw_path}")
        return path.read_bytes().decode("utf-8", "surrogateescape")
    if op == "isfile":
        return path.is_file()
    if op == "isfolder":
        return path.is_dir()
    if op == "makefolder":
        path.mkdir(parents=True, exist_ok=True)
        return None
    if op == "delfile":
        path.unlink(missing_ok=True)
        return None
    if op == "delfolder":
        shutil.rmtree(path, ignore_errors=True)
        return None
    if op == "listfiles":
        if not path.is_dir():
            return []
        return [str(p) for p in sorted(path.iterdir())]
    raise ValueError(f"unknown file operation: {op}")


class Agent:
    """Client for the agent's socket protocol: [u32 len][payload]."""

    def __init__(self, path: Path | None = None, timeout: float = 150.0):
        self.path = path or socket_path()
        self.timeout = timeout
        self.sock: socket.socket | None = None

    def connect(self) -> bool:
        try:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(self.timeout)
            s.connect(str(self.path))
            self.sock = s
            return True
        except OSError:
            return False

    def close(self) -> None:
        if self.sock:
            try:
                self.sock.close()
            finally:
                self.sock = None

    def _recv_exact(self, n: int) -> bytes:
        assert self.sock is not None
        buf = b""
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("agent closed the connection")
            buf += chunk
        return buf

    def compile(self, source: str, loadstring: bool = False,
                prelude: str | None = None) -> bytes:
        """Compile the snippet into Luau bytecode.

        The client only ships the Luau VM, not the compiler, so the
        bytecode is produced here and the agent loads it with the
        client's own luau_load.  A loadstring source is a function of its
        own: it is compiled raw, and when it does not fit into one chunk
        the compiler returns a dispatcher over the parts.

        The file functions of a script come with a snapshot of the
        workspace; a chunk that only carries an answer gets none, or the
        flush of the pending writes would start over in it.
        """
        if not COMPILER.exists():
            raise FileNotFoundError(f"compiler not built: {COMPILER} (run: make compile)")
        argv = [str(COMPILER), "-"]
        if loadstring:
            argv.append("--loadstring")
        text = files_prelude() if prelude is None else prelude
        handle = tempfile.NamedTemporaryFile("wb", suffix=".luau",
                                             prefix="wieen-files-",
                                             dir="/tmp/opencode", delete=False)
        try:
            handle.write(text.encode("utf-8", "surrogateescape"))
            handle.close()
            argv += ["--files", handle.name]
            proc = subprocess.run(argv,
                                  input=source.encode("utf-8", "surrogateescape"),
                                  capture_output=True)
        finally:
            try:
                os.unlink(handle.name)
            except OSError:
                pass
        if proc.returncode != 0 or not proc.stdout:
            raise RuntimeError(proc.stderr.decode(errors="replace").strip()
                               or "compilation failed")
        return proc.stdout

    def error_chunk(self, message: str) -> bytes:
        """A chunk that raises the message where the script waits for it."""
        message = message[:160]
        try:
            return self.compile("error(" + lua_quote(message) + ")",
                                loadstring=True, prelude="")
        except Exception:
            return b""

    def exec(self, source: str) -> str:
        if self.sock is None and not self.connect():
            raise ConnectionError(f"no agent at {self.path}")
        # the client has no working loadstring, so the script gets one that
        # asks this side to compile the source
        result = self._run(self.compile(BOOTSTRAP + source))
        # the writes of a script are flushed by the next chunk, and this is
        # the smallest one: it puts them on the disk right away
        try:
            self._run(self.compile("return 1"))
        except (ConnectionError, OSError):
            pass
        return result

    def _run(self, payload: bytes) -> str:
        assert self.sock is not None
        self.sock.sendall(struct.pack("<I", len(payload)) + payload)
        while True:
            (length,) = struct.unpack("<I", self._recv_exact(4))
            data = self._recv_exact(length)
            if data.startswith(b"\x00http:"):
                # game:HttpGet was rewritten: the host downloads the text
                # and sends back a chunk that returns it
                url = data[len(b"\x00http:"):].decode(errors="replace")
                try:
                    data = fetch_link(url)
                    source = lua_text_chunk(data) if is_text(data) \
                        else lua_bytes_chunk(data)
                    code = self.compile(source, loadstring=True)
                except Exception as error:
                    print(f"wieen: cannot get {url}: {error}", file=sys.stderr)
                    code = self.error_chunk(f"wieen: cannot get {url}")
            elif data.startswith(b"\x00fetch:"):
                # the loadstring was given a link: the source is downloaded
                # here, then compiled the same way as any other one
                url = data[len(b"\x00fetch:"):].decode(errors="replace")
                try:
                    source_text = fetch_link(url).decode(errors="replace")
                    code = self.compile(source_text, loadstring=True)
                except Exception as error:  # the script sees the error
                    print(f"wieen: cannot load {url}: {error}",
                          file=sys.stderr)
                    code = self.error_chunk(f"wieen: cannot load {url}")
            elif data.startswith(b"\x00file:"):
                # a file function of the script: the IO is done here, and
                # the answer is a chunk that returns the value
                payload = data[len(b"\x00file:"):]
                parts = payload.split(b"\x1f", 2)
                op = parts[0].decode(errors="replace")
                raw_path = parts[1].decode("utf-8", "surrogateescape") \
                    if len(parts) > 1 else ""
                body = parts[2] if len(parts) > 2 else b""
                try:
                    if op == "flush":
                        flush_op(body)
                        code = self.compile(
                            "_G.__wieen_fs.files = " + files_table_lua()
                            + "\nreturn true", loadstring=True, prelude="")
                    else:
                        code = self.compile(
                            "return " + lua_value(
                                file_op(op, raw_path,
                                        body.decode("utf-8", "surrogateescape"))),
                            loadstring=True)
                except Exception as error:  # the script sees the error
                    print(f"wieen: file {op} {raw_path}: {error}",
                          file=sys.stderr)
                    code = self.error_chunk(f"wieen: file {op} {raw_path}: {error}")
            elif data.startswith(b"\x00request:"):
                # a request of a script: the host is the side with a network
                try:
                    options = json.loads(
                        data[len(b"\x00request:"):].decode("utf-8",
                                                           "surrogateescape"))
                    answer = http_request(options if isinstance(options, dict)
                                          else {})
                except Exception as error:
                    answer = {"Success": False, "StatusCode": 0,
                              "StatusMessage": str(error), "Headers": {},
                              "Body": ""}
                try:
                    code = self.compile(
                        "return " + lua_quote(json.dumps(answer)),
                        loadstring=True)
                except Exception:
                    code = b""
            elif data.startswith(b"\x00clipboard:"):
                text = data[len(b"\x00clipboard:"):].decode("utf-8",
                                                            "surrogateescape")
                try:
                    answer = set_clipboard(text)
                except Exception as error:
                    print(f"wieen: clipboard: {error}", file=sys.stderr)
                    answer = False
                code = self.compile("return " + lua_value(answer),
                                    loadstring=True, prelude="")
            elif data.startswith(b"\x00asset:"):
                payload = data[len(b"\x00asset:"):]
                parts = payload.split(b"\x1f", 1)
                name = parts[0].decode("utf-8", "surrogateescape")
                blob = parts[1] if len(parts) > 1 else b""
                try:
                    code = self.compile(
                        "return " + lua_value(make_asset(name, blob)),
                        loadstring=True, prelude="")
                except Exception as error:
                    print(f"wieen: asset {name}: {error}", file=sys.stderr)
                    code = self.error_chunk(f"wieen: asset {name}: {error}")
            elif data.startswith(b"\x00key:"):
                payload = data[len(b"\x00key:"):].decode(errors="replace")
                down, _, vk = payload.partition("\x1f")
                try:
                    press_key(down == "1", int(vk or 0))
                    code = self.compile("return true", loadstring=True,
                                        prelude="")
                except Exception as error:
                    print(f"wieen: key {vk}: {error}", file=sys.stderr)
                    code = self.error_chunk(f"wieen: key {vk}: {error}")
            elif data.startswith(b"\x00mouse:"):
                payload = data[len(b"\x00mouse:"):].decode(errors="replace")
                kind, _, rest = payload.partition("\x1f")
                first, _, second = rest.partition("\x1f")
                try:
                    if kind in ("abs", "rel", "wheel"):
                        move_mouse(kind, int(first or 0), int(second or 0))
                    else:
                        press_button(kind, first == "1")
                    code = self.compile("return true", loadstring=True,
                                        prelude="")
                except Exception as error:
                    print(f"wieen: mouse {kind}: {error}", file=sys.stderr)
                    code = self.error_chunk(f"wieen: mouse {kind}: {error}")
            elif data.startswith(b"\x00compile:"):
                # the agent wants a chunk compiled; this one is the source
                # of a loadstring, so it becomes a function of its own
                source_text = data[len(b"\x00compile:"):].decode(errors="replace")
                try:
                    code = self.compile(source_text, loadstring=True)
                except Exception as error:  # the script sees the error
                    code = b""
            else:
                return data.decode(errors="replace")
            reply = b"\x00compiled:" + code
            self.sock.sendall(struct.pack("<I", len(reply)) + reply)


# ---------------------------------------------------------------- commands


def cmd_install(args: argparse.Namespace) -> int:
    """Install the agent and make the flatpak runtime preload it."""
    if not AGENT_BUILD.exists():
        print(f"agent not built: {AGENT_BUILD} (run: make agent)", file=sys.stderr)
        return 1

    target = agent_path()
    shutil.copy2(AGENT_BUILD, target)
    print(f"agent installed: {target}")

    script = REPO / "tools" / "install_preload.sh"
    if not script.exists():
        print(f"installer missing: {script}", file=sys.stderr)
        return 1
    if subprocess.call([str(script)]) != 0:
        print("could not install the preload", file=sys.stderr)
        return 1

    print(f"socket: {socket_path()}")
    print("start Sober with: wieen launch")
    return 0


def cmd_launch(args: argparse.Namespace) -> int:
    if not agent_path().exists():
        print("agent not installed, run: wieen install", file=sys.stderr)
        return 1
    if preload_ok() is False and not getattr(args, "no_preload_fix", False):
        print("the flatpak runtime forgot the preload (it was updated),"
              " registering it again", file=sys.stderr)
        if subprocess.call(["sudo", "bash", str(REPO / "tools" / "install_preload.sh")]) != 0:
            print("could not register the preload", file=sys.stderr)
            return 1
    cmd = ["flatpak", "run"]
    # Flags for the agent inside the sandbox go through the host
    # environment, so there is no second set of switches to remember:
    #   WIEEN_FAULTLOG=1 wieen launch
    for name, value in os.environ.items():
        if name.startswith("WIEEN_") and name not in ("WIEEN_SOCKET",):
            cmd.append(f"--env={name}={value}")
    cmd += [APP_ID]
    if args.url:
        cmd.append(args.url)
    print("launching:", " ".join(cmd))
    return subprocess.call(cmd)


def cmd_gui(args: argparse.Namespace) -> int:
    """Start the interface of the injector."""
    script = REPO / "src" / "gui" / "wieen_gui.py"
    if not script.exists():
        print(f"interface missing: {script}", file=sys.stderr)
        return 1
    return subprocess.call([sys.executable, str(script)])


def cmd_status(args: argparse.Namespace) -> int:
    a = Agent()
    if not a.connect():
        print(f"no agent listening on {a.path}")
        if preload_ok() is False:
            print(preload_hint())
            return 1
        print("hint: wieen install && wieen launch")
        return 1
    try:
        out = a.exec("return typeof(game)")
    except (OSError, ConnectionError) as e:
        print(f"agent unreachable: {e}")
        return 1
    finally:
        a.close()
    print(f"agent: {a.path}")
    print(f"typeof(game) = {out}")
    return 0


def cmd_exec(args: argparse.Namespace) -> int:
    a = Agent()
    if not a.connect():
        print(f"no agent listening on {a.path}", file=sys.stderr)
        if preload_ok() is False:
            print(preload_hint(), file=sys.stderr)
        return 1
    try:
        print(a.exec(args.source))
    except (OSError, ConnectionError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    finally:
        a.close()
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    source = Path(args.file).read_text()
    return cmd_exec(argparse.Namespace(source=source))


def cmd_repl(args: argparse.Namespace) -> int:
    a = Agent()
    if not a.connect():
        print(f"no agent listening on {a.path}", file=sys.stderr)
        return 1
    print(f"wieen repl — {a.path}")
    print("multi-line input: end with a blank line, \\! to quit")
    buffer: list[str] = []
    try:
        while True:
            prompt = "... " if buffer else "wieen> "
            try:
                line = input(prompt)
            except (EOFError, KeyboardInterrupt):
                print()
                break
            if not buffer and line.strip() in ("\\!", "quit", "exit"):
                break
            buffer.append(line)
            if line.strip() == "":
                source = "\n".join(buffer)
                buffer.clear()
                if not source.strip():
                    continue
                try:
                    print(a.exec(source))
                except (OSError, ConnectionError) as e:
                    print(f"error: {e}")
    finally:
        a.close()
    return 0


def main() -> int:
    p = argparse.ArgumentParser(prog="wieen", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("install", help="install the agent and preload it in the runtime")
    sp.set_defaults(func=cmd_install)

    sp = sub.add_parser("launch", help="start Sober with the agent preloaded")
    sp.add_argument("url", nargs="?", help="experience to open")
    sp.add_argument("--no-preload-fix", action="store_true",
                    help="start Sober without touching the runtime preload")
    sp.set_defaults(func=cmd_launch)

    sp = sub.add_parser("status", help="check whether the agent is reachable")
    sp.set_defaults(func=cmd_status)

    sp = sub.add_parser("exec", help="run a Luau snippet")
    sp.add_argument("source")
    sp.set_defaults(func=cmd_exec)

    sp = sub.add_parser("run", help="run a Luau file")
    sp.add_argument("file")
    sp.set_defaults(func=cmd_run)

    sp = sub.add_parser("repl", help="interactive session")
    sp.set_defaults(func=cmd_repl)

    sp = sub.add_parser("gui", help="the interface: install, launch, attach")
    sp.set_defaults(func=cmd_gui)

    args = p.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
