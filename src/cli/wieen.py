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

-- task.wait of the client puts the thread into the wait list of its
-- scheduler, and the scheduler is not the one resuming a thread of ours:
-- the next call fails with "already 'waiting'".  wait() is a plain yield
-- that the agent takes itself, so task.wait goes through it.
local __task_orig = task
local __wait_orig = wait
local __task_mt = type(__task_orig) == "table" and getmetatable(__task_orig)
if type(__task_orig) == "table" and type(__wait_orig) == "function" and
   not (type(__task_mt) == "table" and rawget(__task_mt, "__wieen_task")) then
    task = setmetatable({
        wait = function(t)
            return __wait_orig(t)
        end,
    }, { __index = __task_orig, __wieen_task = true })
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
