"""Compare rendered PTY frames, history and terminal restoration on disposable stores."""

import argparse
import errno
import fcntl
import os
from pathlib import Path
import pty
import re
import select
import struct
import subprocess
import sys
import tempfile
import termios
import threading
import time

from cli_parity import assert_private, compare, fresh_store, invoke, isolated, seed_values, verify_audit
from parity import invocation


END = b"\x1b[?7h"
START = b"\x1b[?7l"
PASTE = b"\x1b[200~"
CLOSE = b"\x1b[201~"
PENDIN = 0x20000000 if sys.platform == "darwin" else 0


def paste(s):
    return PASTE + s.encode() + CLOSE


def terminal_flags(fd):
    """macOS sets PENDIN itself when a program leaves raw mode, until the next read."""
    flags = termios.tcgetattr(fd)
    flags[3] &= ~PENDIN
    return flags


def size(fd, columns, rows):
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, columns, 0, 0))


def parser_output(exe, home, args, terminal, settings):
    """Attach just one stream to a terminal. Keep stdin closed for public grammar checks."""
    master, slave = pty.openpty()
    data = bytearray()
    finished = threading.Event()

    def drain():
        while True:
            last = finished.is_set()
            if select.select([master], [], [], .05)[0]:
                data.extend(os.read(master, 65536))
            elif last:
                return

    # macOS buffers little terminal output, so read while the program writes.
    reader = threading.Thread(target=drain)
    reader.start()
    try:
        env = isolated(home)
        del env["NO_COLOR"]
        env.update(settings)
        run = subprocess.run([*invocation(exe), *args.split()], cwd=home, env=env, input=b"", timeout=30,
                             stdout=slave if terminal == 1 else subprocess.PIPE,
                             stderr=slave if terminal == 2 else subprocess.PIPE)
        finished.set()
        reader.join()
        stdout = bytes(data) if terminal == 1 else run.stdout
        stderr = bytes(data) if terminal == 2 else run.stderr
        assert not list(home.iterdir())
        return run.returncode, stdout, stderr
    finally:
        finished.set()
        reader.join()
        os.close(master)
        os.close(slave)


def parser_colors(rust, blood):
    """Clap picks colors on the destination stream before applying application flags."""
    cases = [
        ("list --help", 1, {}, 0, True),
        ("list --help", 2, {}, 0, False),
        ("list --jsn", 2, {}, 2, True),
        ("list --jsn", 1, {}, 2, False),
        ("trash", 2, {}, 2, True),
        ("trash", 1, {}, 2, False),
        ("--no-color help list", 1, {}, 0, True),
        ("help help", 1, {"TERM": "dumb"}, 0, False),
        ("help help", 1, {"TERM": "dumb", "CLICOLOR": "1"}, 0, True),
        ("history --json", 2, {"TERM": "dumb", "CI": "true"}, 2, True),
        ("list -h", 1, {"CLICOLOR": "0"}, 0, False),
        ("list -h", 1, {"NO_COLOR": ""}, 0, True),
        ("list -h", 1, {"NO_COLOR": "1"}, 0, False),
        ("list -h", 0, {"CLICOLOR_FORCE": "1"}, 0, True),
        ("receipts --state", 0, {"CLICOLOR_FORCE": "1"}, 2, True),
        ("receipts --state", 2, {"CLICOLOR_FORCE": "1", "NO_COLOR": "1"}, 2, False),
        ("capabilities", 1, {}, 0, True),
        ("capabilities --quiet", 1, {"CLICOLOR": "0"}, 0, False),
        ("capabilities --no-color", 1, {"CLICOLOR_FORCE": "1"}, 0, False),
        ("capabilities", 0, {"CLICOLOR_FORCE": "1"}, 0, True),
        ("capabilities", 1, {"NO_COLOR": ""}, 0, False),
        ("capabilities --verify " + "0" * 64, 1, {}, 1, True),
        ("capabilities --verify missing.json", 1, {}, 2, True),
        ("capabilities --verify missing.json", 2, {}, 2, False),
    ]
    results = [[], []]
    with tempfile.TemporaryDirectory(prefix="vaultly-usage-") as tmp:
        for args, stream, settings, code, color in cases:
            for exe, rows in zip((rust, blood), results, strict=True):
                row = parser_output(exe, Path(tmp), args, stream, {"TERM": "xterm-256color", **settings})
                status, out, err = row
                assert status == code and bool(out) == (code != 2) and bool(err) == (code == 2), args
                assert (b"\x1b[" in out + err) == color, (args, stream, settings)
                rows.append(row)
    compare(*results, "CLI colors and output streams")


class Terminal:
    def __init__(self, exe, env, private, args):
        assert not set(env) & {"VAULTLY_HUMAN_MODE", "VAULTLY_AGENT_MODE", "VAULTLY_ALLOW_KEYCHAIN"}
        assert env["VAULTLY_DIR"] == str(Path(env["HOME"]) / "store")
        self.private = [*private, env.get("VAULTLY_MASTER_PASSWORD", "")]
        self.master, self.slave = pty.openpty()
        size(self.slave, 96, 20)
        self.original = terminal_flags(self.slave)
        self.output = bytearray()
        self.proc = subprocess.Popen([*invocation(exe), *args], stdin=self.slave, stdout=self.slave, stderr=self.slave,
                                     cwd=env["HOME"], env=env, start_new_session=True)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(timeout=5)
        os.close(self.master)
        os.close(self.slave)
        assert_private(self.output, self.private)

    def capture(self, stop=END):
        start = len(self.output)
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline:
            if stop in self.output[start:]:
                return bytes(self.output[start:])
            if not select.select([self.master], [], [], .15)[0]:
                if self.proc.poll() is not None:
                    break
                continue
            try:
                data = os.read(self.master, 65536)
            except OSError as e:
                if e.errno == errno.EIO:
                    break
                raise
            if not data:
                break
            self.output.extend(data)
        raise AssertionError(f"incomplete terminal update after {start} bytes, exit {self.proc.poll()}")

    def frame(self, data=b"", stop=END):
        if data:
            os.write(self.master, data)
        block = self.capture(stop)
        assert_private(block, self.private)
        text = block.rsplit(START, 1)[-1].split(END, 1)[0].decode()
        text = re.sub(r"\d{4}-\d\d-\d\d \d\d:\d\d", "<time>", text)
        return text.split("\r\n")

    def exit(self, data):
        os.write(self.master, data)
        self.capture(b"\x1b[?25h")
        assert self.proc.wait(timeout=5) == 0
        flags = terminal_flags(self.slave)
        assert flags == self.original, f"raw terminal flags leaked after exit: {self.original} became {flags}"
        assert self.output.count(b"\x1b[?2004h") == self.output.count(b"\x1b[?2004l")
        assert self.output.count(b"\x1b[?1049h") == self.output.count(b"\x1b[?1049l")
        assert self.output.count(b"\x1b[?25h") == self.output.count(b"\x1b[?25l")


def exercise(exe, mcp, *, colors=False):
    frames = {}
    with tempfile.TemporaryDirectory(prefix="vaultly-terminal-") as d:
        home = Path(d) / "workspace"
        home.mkdir()
        env = fresh_store(home)
        private = seed_values(mcp, env)
        if colors:
            env.pop("NO_COLOR", None)
            env["TERM"] = "xterm-256color"
        with Terminal(exe, env, private, ["tui"] if colors else []) as tty:
            frames["initial"] = tty.frame()
            assert b"workspace " in tty.output and b"agent mode" in tty.output
            assert (b"\x1b[1;36m" in tty.output) == colors
            def send(name, keys):
                frames[name] = tty.frame(keys)

            for name, keys in [
                ("menu", b"/"), ("down", b"\x1b[B"), ("tab", b"\t"), ("cancel", b"\x1b"),
                ("flag", paste("/audit --ver")), ("complete", b"\t"), ("clear line", b"\x15"),
                ("wide", paste("Hello\t終わり\né")), ("utf8 left", b"\x1b[D"), ("utf8 erase", b"\x7f"),
                ("clear paste", b"\x03"), ("typo", paste("/nonesuch")), ("unknown", b"\r"),
                ("clear typo", b"\x1b"), ("valid", paste("/version")), ("command", b"\r"),
                ("recall", b"\x1b[A"), ("erase", b"\x15"), ("browse", paste("/vaults")),
                ("vaults", b"\r"), ("next", b"j"), ("first", b"g"), ("last", b"G"), ("previous", b"k"),
                ("filter", b"f"), ("search", paste("App")), ("select", b"\r"), ("keys", b"\r"),
                ("return", b"\x1b"), ("approvals", b"a"), ("activity", b"l"), ("health", b"h"),
                ("targets", b"t"), ("platform", b"p"), ("refresh", b"r"), ("back", b"\x7f"),
                ("filter again", b"f"), ("no hit", paste("absent")), ("clear filter", b"\x1b"),
            ]:
                send(name, keys)
            assert b"/version" in tty.output, "The command palette did not show /version"
            assert b"Could not start Vaultly." not in tty.output, "The terminal could not start its child"
            assert b"Vaultly command finished" not in tty.output, "The /version child reported an error"
            assert any("ALPHA" in line for line in frames["keys"])
            assert any("Nothing matches" in line for line in frames["no hit"])
            # Rust's wait_for_key samples the starting dimensions after it
            # flushes the frame. Give it time to enter its input poll before
            # resizing the PTY. Neither resize sends a key to force a redraw.
            time.sleep(0.1)
            size(tty.slave, 34, 8)
            send("resize", b"")
            assert len(frames["resize"]) == 8
            send("palette", b"/")
            size(tty.slave, 12, 2)
            send("small", b"")
            assert len(frames["small"]) == 2
            tty.exit(b"\x04")
        verify_audit(env)
    return frames


def practice(exe):
    prompt = b"1 or 2, q to stop > "
    with tempfile.TemporaryDirectory(prefix="vaultly-practice-") as d:
        home = Path(d)
        env = isolated(home)
        # Refuse before reading even when just one stream is redirected.
        master, slave = pty.openpty()
        try:
            for redirected in range(3):
                streams = [slave, slave, slave]
                streams[redirected] = subprocess.PIPE
                result = subprocess.run([*invocation(exe), "demo", "--practice"], cwd=home, env=env,
                                        stdin=streams[0], stdout=streams[1], stderr=streams[2], timeout=5)
                assert result.returncode == 2
                assert not result.stdout
                if redirected == 2:
                    assert b"terminal" in result.stderr
                else:
                    assert b"terminal" in os.read(master, 1024)
        finally:
            os.close(master)
            os.close(slave)
        for columns in (40, 80):
            with Terminal(exe, env, [], ["demo", "--practice"]) as tty:
                size(tty.slave, columns, 20)
                assert b"vercel:shop (production)" in tty.capture(prompt)
                for answer, expected in [
                    (b"12", b"Use only"), (b"1", b"Try again."), (b"2", b"vercel:shop (preview)"),
                    (b"1", b"One use: spent"), (b"2", b"check its current state"),
                ]:
                    os.write(tty.master, answer + b"\r")
                    assert expected in tty.capture(prompt)
                os.write(tty.master, b"1\r")
                assert b"Practice complete" in tty.capture(b"Practice complete")
                assert tty.proc.wait(timeout=5) == 0
                assert tty.output.count(b"Correct.") == 4
                assert b"after reconnect" in tty.output
        for previous, stop in [(b"", b"q\r"), (b"2", b"\r"), (b"21", b"Q\r"), (b"212", b"\x04")]:
            with Terminal(exe, env, [], ["demo", "--practice"]) as tty:
                tty.capture(prompt)
                for answer in previous:
                    os.write(tty.master, bytes([answer]) + b"\r")
                    tty.capture(prompt)
                os.write(tty.master, stop)
                tty.capture(b"Practice stopped")
                assert tty.proc.wait(timeout=5) == 0
                assert b"Practice complete" not in tty.output
        with Terminal(exe, env, [], ["tui"]) as tty:
            tty.frame()
            os.write(tty.master, paste("/demo --practice") + b"\r")
            tty.capture(prompt)
            tty.frame(b"q\r")
            assert b"Practice stopped" in tty.output
            assert b"Vaultly command finished with" not in tty.output
            tty.exit(b"\x04")
        assert not list(home.iterdir()), "Practice left files in the temporary home"
    print("Offline practice, early exits and command palette return passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rust", type=Path)
    parser.add_argument("blood", type=Path)
    args = parser.parse_args()
    rust, blood = (p.resolve(strict=True) for p in (args.rust, args.blood))
    parser_colors(rust, blood)
    practice(blood)
    with tempfile.TemporaryDirectory() as d:
        env = isolated(Path(d))
        results = [invoke(exe, env, "tui") for exe in (rust, blood)]
        assert results[0]["exit"] == 1
        compare(*results, "noninteractive TUI")
    for colors in (False, True):
        outputs = []
        for label, exe in (("Rust", rust), ("Blood", blood)):
            try:
                outputs.append(exercise(exe, rust.with_name("vaultly-mcp"), colors=colors))
            except Exception as error:
                error.add_note(f"{label} terminal session, colors={colors}")
                raise
        compare(*outputs, f"interactive TUI colors={colors}")


if __name__ == "__main__":
    main()
