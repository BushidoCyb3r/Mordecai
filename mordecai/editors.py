"""Open case files (hunt plans, hunt results, Navigator layers) in a desktop app, from the dashboard.

"Open" hands the file to the system, which asks which app to use (desktop portal / Windows "Open with"; macOS and
desktops without a portal use the default app). The app appears on the host's screen, so the dashboard offers this
only to a browser running on the host itself; elsewhere "Open" downloads the file.

Opening takes a file path the caller has already confined to the plans folder. Nothing is run through a shell.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

_DESKTOP_VAR = re.compile(r"^(HOME|USER|LOGNAME|SHELL|PATH|LANG|LANGUAGE|LC_[A-Z]+|TZ|TMPDIR|DISPLAY|WAYLAND_DISPLAY|"
                          r"XAUTHORITY|XDG_[A-Z_]+|DBUS_SESSION_BUS_ADDRESS|DESKTOP_SESSION|GDMSESSION|SYSTEMROOT|"
                          r"WINDIR|USERPROFILE|APPDATA|LOCALAPPDATA)$")


# ---- desktop session --------------------------------------------------------------------------
def graphical_env() -> dict[str, str] | None:
    """Environment for launching a GUI app on this host's desktop, or None when no desktop session is reachable.

    A dashboard started from SSH or a service has no DISPLAY/WAYLAND_DISPLAY; the user's systemd manager knows the
    graphical session's variables (GNOME and KDE import them), so they are borrowed from there.
    """
    # Only what a desktop app needs: the harness's environment also holds API keys from config/.env, and an editor
    # (or its extensions) must not inherit them.
    env = {k: v for k, v in os.environ.items() if _DESKTOP_VAR.match(k)}
    if sys.platform == "darwin" or os.name == "nt":
        return env
    if env.get("DISPLAY") or env.get("WAYLAND_DISPLAY"):
        return env
    try:
        out = subprocess.run(["systemctl", "--user", "show-environment"], capture_output=True, text=True, timeout=3).stdout
    except (OSError, subprocess.SubprocessError):
        out = ""
    keep = ("DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS",
            "XDG_CURRENT_DESKTOP", "XDG_SESSION_TYPE", "XDG_DATA_DIRS")
    for line in out.splitlines():
        k, _, v = line.partition("=")
        if k in keep and v:
            env[k] = v
    if env.get("DISPLAY") or env.get("WAYLAND_DISPLAY"):
        return env
    run = Path(env.get("XDG_RUNTIME_DIR") or f"/run/user/{os.getuid()}")
    if (run / "wayland-0").exists():
        env.setdefault("XDG_RUNTIME_DIR", str(run))
        env["WAYLAND_DISPLAY"] = "wayland-0"
        return env
    return None


# ---- launch ----------------------------------------------------------------------------------------
def _portal_argv(fd: int) -> list[str] | None:
    """busctl call to the desktop portal's OpenFile with ask=true: the desktop shows its "Open with" chooser."""
    busctl = shutil.which("busctl")
    return [busctl, "--user", "call", "org.freedesktop.portal.Desktop", "/org/freedesktop/portal/desktop",
            "org.freedesktop.portal.OpenURI", "OpenFile", "sha{sv}", "", str(fd), "1", "ask", "b", "true"] if busctl else None


def open_ask(path: Path, env: dict[str, str] | None = None) -> str:
    """Have the system open `path` and ask which app to use. The caller has confined `path` already."""
    if os.name == "nt":  # Windows' own "How do you want to open this file?" dialog
        subprocess.Popen(["rundll32.exe", "shell32.dll,OpenAs_RunDLL", str(path)], stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return f"asked which app should open {path.name}"
    env = env if env is not None else graphical_env()
    if env is None:
        raise ValueError("no desktop session on this host to open the file in (nobody is logged in graphically)")
    if sys.platform != "darwin":
        fd = os.open(path, os.O_RDONLY)
        try:
            argv = _portal_argv(fd)
            r = subprocess.run(argv, env=env, pass_fds=(fd,), capture_output=True, timeout=10) if argv else None
        except (OSError, subprocess.SubprocessError):
            r = None
        finally:
            os.close(fd)
        if r and r.returncode == 0:
            return f"asked which app should open {path.name}"
    # macOS, or no portal: the system's default app for the file
    argv = ["open"] if sys.platform == "darwin" else [shutil.which("gio"), "open"] if shutil.which("gio") else ["xdg-open"]
    r = subprocess.run(argv + [str(path)], env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=10)
    if r.returncode != 0:
        lines = r.stderr.decode(errors="replace").strip().splitlines()
        raise ValueError(f"the system could not open the file: {lines[-1] if lines else f'exit {r.returncode}'}")
    return f"opened {path.name} with the default app"
