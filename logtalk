#!/usr/bin/env python3
"""logtalk — translate log lines into plain English.

Understands AppArmor, SELinux, and seccomp audit lines, plus common
kernel/systemd/auth/crash/network log patterns. Lines it doesn't
recognize are passed through unchanged.

Usage:
    logtalk [FILE ...]     explain log lines in files (or stdin)
    logtalk --journal      explain lines from this boot's journal
    logtalk --dmesg        explain lines from dmesg (kernel ring buffer)
    logtalk --audit        explain lines from /var/log/audit/audit.log
    logtalk                auto-detect: journal, then dmesg, then audit.log

Piping works too:
    dmesg | logtalk
    grep DENIED /var/log/audit/audit.log | logtalk

Options:
    --raw         only the translations, no summary
    --summary     only the summary
    --no-source   don't print the raw log line before each translation
    --color       force colored output even when piping (use with `less -R`)
    --paste       paste mode: type/paste log lines, blank line to finish
    --ai          let an AI rewrite every line into plain English
                  (rule translations stay as backup)
                  backends: local Ollama (auto-detected) or set
                  LOGTALK_AI_URL / LOGTALK_AI_KEY / LOGTALK_AI_MODEL
                  for any OpenAI-compatible API
    --setup-ai    install Ollama + download a model so --ai works
    -h, --help    this text
"""

# Copyright (C) 2026 Michael McClure <0hex01@primarymail.org>
#
# This program is free software: you can redistribute it and/or modify it
# under the terms of the GNU General Public License as published by the
# Free Software Foundation, either version 3 of the License, or (at your
# option) any later version.
#
# This program is distributed in the hope that it will be useful, but
# WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
# General Public License for more details: <https://www.gnu.org/licenses/>.

import os
import re
import signal
import subprocess
import sys
from collections import Counter

VERSION = "2.0"

FIELD_RE = re.compile(r'(\w+)=("[^"]*"|\S+)')

# file-mask letters -> plain verb
MASK_WORDS = {
    "r": "read the file",
    "w": "write to the file",
    "a": "add to the end of the file",
    "x": "run as a program",
    "m": "load into memory as code",
    "k": "lock",
    "l": "link",
}

CAP_WORDS = {
    "chown": "change file ownership",
    "dac_override": "bypass file permission checks",
    "dac_read_search": "bypass file read permission checks",
    "fowner": "act as a file's owner",
    "fsetid": "set file setuid/setgid bits",
    "kill": "send signals to other users' processes",
    "setgid": "change group IDs",
    "setuid": "change user IDs",
    "setpcap": "grant capabilities to other processes",
    "net_bind_service": "bind to a privileged port (<1024)",
    "net_raw": "use raw/packet sockets",
    "net_admin": "change network configuration",
    "sys_chroot": "use chroot",
    "sys_admin": "perform admin operations (mount, namespaces, ...)",
    "sys_boot": "reboot the system",
    "sys_module": "load kernel modules",
    "sys_ptrace": "trace/debug other processes",
    "sys_rawio": "access raw hardware I/O",
    "sys_time": "change the system clock",
    "syslog": "read kernel logs",
    "wake_alarm": "wake the system",
    "bpf": "use BPF",
    "perfmon": "use performance monitoring",
    "mac_admin": "administer MAC policy (SELinux/AppArmor)",
    "mac_override": "override MAC policy",
    "audit_write": "write audit records",
    "audit_control": "control the audit subsystem",
    "checkpoint_restore": "checkpoint/restore processes",
    "ipc_lock": "lock memory",
    "ipc_owner": "bypass SysV IPC checks",
    "lease": "take file leases",
    "linux_immutable": "set the immutable flag",
    "mknod": "create device files",
    "net_broadcast": "send broadcast packets",
    "setfcap": "set file capabilities",
    "sys_nice": "raise process priority",
    "sys_pacct": "control process accounting",
    "sys_resource": "override resource limits",
    "sys_tty_config": "configure TTYs",
}

SIG_NAMES = {
    "term": "SIGTERM", "kill": "SIGKILL", "hup": "SIGHUP", "int": "SIGINT",
    "usr1": "SIGUSR1", "usr2": "SIGUSR2", "stop": "SIGSTOP", "cont": "SIGCONT",
    "chld": "SIGCHLD", "alarm": "SIGALRM", "quit": "SIGQUIT", "trap": "SIGTRAP",
}


def fields(line):
    return {k: v.strip('"') for k, v in FIELD_RE.findall(line)}


def mask_words(mask):
    if not mask:
        return "access"
    words = [MASK_WORDS.get(c) for c in mask]
    words = [w for w in words if w]
    if not words:
        return f"access ({mask})"
    if len(words) == 1:
        return words[0]
    return ", ".join(words[:-1]) + " or " + words[-1]


def who(f):
    prog = f.get("comm") or f.get("name") or "a program"
    prof = f.get("profile") or f.get("label")
    label = f"**{prog}**"
    if prof and prof != "unconfined":
        label += f" (rule set `{prof}`)"
    elif prof == "unconfined":
        label += " (no rule set)"
    return label


def action(f):
    """Plain-English description of what the program tried to do."""
    op = f.get("operation", "")
    name = f.get("name", "")
    mask = mask_words(f.get("denied_mask") or f.get("requested_mask"))
    peer = f.get("peer")

    if op in ("open", "truncate", "getattr", "setattr", "file_lock"):
        verb = {"getattr": "look at the details (size, permissions) of",
                "setattr": "change the settings (permissions, times) of",
                "truncate": "erase the contents of",
                "file_lock": "lock"}.get(op, mask)
        return f"{verb} `{name}`" if name else f"{verb} a file"
    if op == "exec" or (op == "file_mmap" and "x" in (f.get("denied_mask") or "")):
        if name:
            g = gloss_full(name)
            return (f"run the command `{name}`" + (f" ({g})" if g else ""))
        return "run a program"
    if op in ("mkdir",):
        return f"create the folder `{name}`"
    if op in ("rmdir",):
        return f"remove the folder `{name}`"
    if op in ("unlink",):
        return f"delete the file `{name}`"
    if op == "link":
        tgt = f.get('name2') or f.get('target') or "a new name"
        return f"make `{name}` a hard-link (second name) for `{tgt}`"
    if op == "rename" or op.startswith("rename_"):
        other = f.get('name2') or f.get('target')
        if op == "rename_dest":
            s = f"rename something to `{name}`"
            return s + f" (overwriting `{other}`)" if other else s
        return f"rename `{name}` to `{other or 'a new name'}`"
    if op == "mknod":
        return f"create the device file `{name}`"
    if op == "file_mmap":
        return f"load `{name}` into memory"
    if op in ("mount",):
        return f"attach (mount) the filesystem `{name}`" + (f" as {f.get('fstype')}" if f.get("fstype") else "")
    if op in ("umount", "unmount"):
        return f"detach (unmount) `{name}`"
    if op in ("remount",):
        return f"remount `{name}`"
    if op == "capable":
        cap = f.get("capname", "")
        desc = CAP_WORDS.get(cap, "do privileged things")
        return f"use administrator powers (`{cap}`: {desc})"
    if op == "ptrace":
        tgt = peer or f.get("target") or "another process"
        return (f"look inside the running program `{tgt}` — that's ptrace, the mechanism debuggers use to inspect other programs' memory")
    if op == "signal":
        sig = SIG_NAMES.get(f.get("signal", ""), f.get("signal", "a"))
        tgt = peer or "another process"
        sig_what = {"SIGTERM": "a polite request to shut down", "SIGKILL": "an instant kill — no warning", "SIGSTOP": "a freeze order", "SIGCONT": "an unfreeze", "SIGHUP": "a hang-up — usually means 'reload your settings'", "SIGINT": "the Ctrl+C interrupt"}.get(sig, "a signal — a control message programs send each other")
        return f"send {sig} ({sig_what}) to the program `{tgt}`"
    if op in ("create", "connect", "bind", "listen", "accept", "sendmsg", "recvmsg", "getsockname", "getpeername", "setsockopt", "getsockopt"):
        fam = f.get("family", "")
        proto = f.get("protocol", "")
        sock = f.get("sock_type", "")
        # unix-socket records often omit family= and just carry a path
        if fam == "unix" or name.startswith(("/", "@")):
            net = f"another program through the local channel `{name}`" if name else "another program through a local channel"
        else:
            proto = {"6": "tcp", "17": "udp", "1": "icmp",
                     "58": "icmpv6"}.get(proto, proto)
            kind = {"tcp": "a TCP internet connection", "udp": "a UDP connection",
                    "raw": "a raw network connection"}.get(
                proto, f"a network socket ({sock or proto or fam or 'unknown type'})")
            net = kind
        verb = {"create": "open", "connect": "open",
                "bind": "claim an address on", "listen": "listen for connections on",
                "accept": "accept a connection on",
                "sendmsg": "send data over", "recvmsg": "receive data over"}.get(op, "use")
        peer_s = f" to `{peer}`" if op == "connect" and peer else ""
        if op == "connect":
            return f"connect to {net}{peer_s}"
        return f"{verb} {net}{peer_s}"
    if op.startswith("dbus"):
        member = f.get("member", "")
        what = {"dbus_send": "send a message",
                "dbus_method_call": f"call `{member}`" if member else "make a request",
                "dbus_receive": "receive messages",
                "dbus_bind": "register a name",
                "dbus_acquire": f"claim the service name `{name}` on the message board" if name else "claim a service name on the message board",
                "dbus_eavesdrop": "eavesdrop"}.get(op, "talk")
        bus = f.get("bus", "")
        nm = f.get("path") or f.get("interface") or ("" if op in ("dbus_method_call", "dbus_acquire") else f.get("name"))
        tgt = peer or f.get("label") or ""
        s = what
        if nm:
            s += f" on `{nm}`"
        s += f" over the {bus or 'system'} message bus (D-Bus)"
        s += f" with `{tgt}`" if tgt else ""
        return s
    if op in ("profile_replace", "profile_load"):
        return f"load the rule set `{name}`"
    if op == "profile_remove":
        return f"unload the rule set `{name}`"
    if op == "change_profile":
        return f"swap which rule set governs it, to `{name}` — a way to escape its current restrictions"
    if op == "change_hat":
        return f"switch into the sub-rule `{name}` — a smaller set of permissions inside its rule set"
    if op == "change_onexec":
        return f"switch rule set on the next program launch (`{name}`)"
    if op == "sysctl":
        return f"change the kernel setting `{name}` — a switch that controls how the system behaves"
    if op in ("quotactl", "quotactl_fs", "quotaon", "quotaoff", "getquota", "setquota"):
        return "manage disk quotas"
    if op == "pivot_root":
        return f"swap the entire filesystem root to `{name}` — makes a different directory tree look like the whole disk (containers do this)"
    if op == "userns_create":
        return "create a user namespace — a private sandbox where a program gets its own fake view of the system (containers use this)"
    if op == "userns_restrict":
        return "create a user namespace — a private sandbox; the system's userns_restrict rule controls who may do that (a common escape hatch for attacks, so it's watched)"
    if op == "io_uring" or op.startswith("io_uring"):
        return "use io_uring — a very fast kernel feature for disk and network work, so powerful that security policy often forbids it"
    if op == "rlimit":
        return f"raise its own resource limit ({name or 'limit'}) — how much CPU, memory, or open files it's allowed to use"
    if op in ("setxattr", "getxattr", "listxattr", "removexattr", "xattr"):
        verb = {"setxattr": "write", "getxattr": "read", "listxattr": "list",
                "removexattr": "remove"}.get(op, "use")
        return f"{verb} hidden metadata tags (extended attributes) attached to the file `{name}`"
    if op.startswith("posix_mqueue") or op.startswith("mqueue"):
        return f"use the message queue `{name}` — a mailbox where programs leave messages for each other"
    if op == "file_inherit" or op == "file_receive":
        return f"take over the already-open file `{name}` from another program — a hand-off between programs"
    if op == "bdev":
        return f"{mask} the raw disk device `{name}` — direct access to the drive, bypassing the filesystem"
    if op == "sock_shutdown":
        return f"hang up the connection `{name}` — close a channel between programs" if name else "hang up a connection between programs"
    if op == "chown":
        return f"change who owns `{name}`"
    if op == "chmod":
        return f"change the permissions of `{name}`"
    if op:
        return f"{mask} `{name}`" if name else f"perform `{op}` {mask}"
    return f"{mask} `{name}`" if name else "do something"


def outcome(f):
    result = f.get("apparmor", "").upper()
    if result == "DENIED":
        return ("but **AppArmor** — a built-in security feature that watches "
                "what programs are allowed to do — **stopped it**"), False
    if result == "AUDIT":
        return "and AppArmor wrote it down for auditing", True
    if result == "ALLOWED":
        return ("but AppArmor only **watched and wrote it down** — that rule set "
                "is in watch-only mode, so nothing was actually blocked"), True
    if result in ("STATUS", "HINT"):
        return None, True
    return "and AppArmor recorded it", True


# what common targets/programs actually are, for the layman
# what common commands/programs do
COMMAND_GLOSS = {
    "dpkg": "the Debian package installer — it installs/removes .deb packages",
    "apt": "the package manager — it installs and updates software",
    "apt-get": "the package manager — it installs and updates software",
    "systemctl": "the service controller — it starts, stops, and checks background services",
    "journalctl": "the log viewer — it reads the system's journal of messages",
    "rm": "the delete command — it removes files",
    "chmod": "the permission changer — it controls who can read/write/run a file",
    "chown": "the ownership changer — it controls which user owns a file",
    "mount": "the disk attacher — it connects a filesystem to a folder",
    "dd": "the raw copier — it copies data block by block (dangerous if aimed wrong)",
    "reboot": "the restart command", "shutdown": "the power-off command",
    "visudo": "the safe editor for the file that controls who may use admin powers",
    "docker": "the container manager", "podman": "the container manager",
    "git": "the version-control tool", "curl": "the download/web-request tool",
    "wget": "the download tool", "nano": "a simple text editor",
    "vim": "a text editor", "vi": "a text editor", "nano ": "a simple text editor",
    "aa-logprof": "the AppArmor helper — it loosens a program's rule set based on real denials",
    "aa-genprof": "the AppArmor helper — it builds a rule set by watching a program run",
    "smartctl": "the disk-health checker — it reports whether a drive is dying",
    "dig": "the DNS lookup tool — it asks name servers for records",
    "ping": "the network tester — it checks whether a machine answers",
    "ssh": "the remote-login tool", "bash": "a shell", "sh": "a shell",
    "true": "a do-nothing command (used to test whether admin powers work)",
    "grep": "the text searcher", "cat": "the file printer", "ls": "the file lister",
    "kill": "the process killer", "killall": "the process killer",
    "useradd": "the account creator", "passwd": "the password changer",
    "sudo": "the run-as-admin tool",
}


SUBCOMMAND_GLOSS = {
    ("apt", "upgrade"): "which upgrades all the installed system packages",
    ("apt-get", "upgrade"): "which upgrades all the installed system packages",
    ("apt", "install"): "which installs software packages",
    ("apt-get", "install"): "which installs software packages",
    ("apt", "update"): "which refreshes the list of available packages",
    ("dpkg", "-i"): "which installs a .deb package file",
    ("systemctl", "restart"): "which restarts a background service",
    ("systemctl", "start"): "which starts a background service",
    ("systemctl", "stop"): "which stops a background service",
    ("systemctl", "status"): "which checks on a background service",
    ("systemctl", "enable"): "which makes a service start at boot",
    ("journalctl", "-u"): "which shows the logs of one service",
    ("rm", "-rf"): "which force-deletes files and folders recursively — dangerous",
    ("rm", "-r"): "which deletes files and folders recursively",
    ("chmod", "+x"): "which makes a file runnable as a program",
    ("aa-logprof", ""): "which loosens a program's security rule set",
    ("apt", "remove"): "which uninstalls a package",
    ("apt", "purge"): "which uninstalls a package and deletes its settings",
    ("git", "clone"): "which downloads a code repository",
    ("git", "push"): "which uploads commits to the remote repository",
    ("git", "pull"): "which downloads changes from the remote repository",
}


def gloss_full(cmd):
    toks = cmd.strip().split()
    base = toks[0].rsplit("/", 1)[-1] if toks else ""
    sub = toks[1] if len(toks) > 1 else ""
    sg = SUBCOMMAND_GLOSS.get((base, sub)) or SUBCOMMAND_GLOSS.get((base, ""))
    if sg:
        return sg
    g = COMMAND_GLOSS.get(base)
    return f"which is {g}" if g else None


def gloss_command(cmd):
    tok = cmd.strip().split()[0] if cmd.strip() else ""
    return COMMAND_GLOSS.get(tok.rsplit("/", 1)[-1])


TARGET_GLOSS = [
    ("/etc/shadow", "the file holding everyone's password hashes — very sensitive"),
    ("/etc/passwd", "the list of user accounts on this system"),
    ("*/.ssh/id_rsa*", "an SSH private key — basically a master password for remote logins"),
    ("*/.ssh/*", "an SSH credential/config file — sensitive"),
    ("/var/log/syslog", "the main system log"),
    ("/var/log/auth.log", "the log of who logged in and when"),
    ("/etc/sudoers*", "the file that controls who may use admin powers"),
    ("/run/user/*/bus", "the user's message-bus socket — how programs talk to each other (D-Bus)"),
    ("/etc/cups/*", "printer-service settings"),
    ("/dev/sd*", "a physical disk device"),
    ("/proc/*", "a live view into the kernel's internals"),
    ("/sys/*", "a live view into hardware/kernel settings"),
    ("/tmp/*", "temporary scratch space"),
    ("/boot/*", "files needed to start the machine"),
    ("*/shadow", "a password file — sensitive"),
]
PROGRAM_GLOSS = {
    "firefox": "the web browser", "man": "the manual-page reader",
    "ping": "the network tester", "tcpdump": "the packet sniffer",
    "discord": "the chat app", "evince": "the document viewer",
    "whoopsie": "the crash/error reporter", "cupsd": "the print service",
    "rsyslogd": "the log-writing service", "sshd": "the SSH login server",
    "sudo": "the run-as-admin tool", "systemd": "the service manager",
    "sh": "a shell", "bash": "a shell", "python3": "a Python program",
    "apparmor_parser": "the tool that loads AppArmor rules",
    "docker-default": "a container", "snapd": "the snap package service",
    "node": "a Node.js program", "postgresql": "the database server",
    "nginx": "the web server", "httpd": "the web server",
    "cloudflared": "the Cloudflare tunnel client",
}


_prog_cache = {}
_unit_cache = {}
_prof_cache = {}


def describe_profile(prof):
    """Where an AppArmor rule set lives and roughly what it says."""
    if prof in _prof_cache:
        return _prof_cache[prof]
    desc = None
    cands = [f"/etc/apparmor.d/{prof.lstrip('/').replace('/', '.')}",
             f"/etc/apparmor.d/{prof}",
             f"/var/lib/snapd/apparmor/profiles/{prof}"]
    for p in cands:
        try:
            with open(p) as fh:
                body = fh.read()
        except OSError:
            continue
        rules = sum(1 for ln in body.splitlines()
                    if ln.strip().endswith(',') and not ln.strip().startswith('#'))
        incs = re.findall(r'\binclude\s+<([^>]+)>', body)
        flags = re.search(r'flags=\(([^)]+)\)', body)
        parts = [f"defined in `{p}`, {rules} rules"]
        if incs:
            parts.append("uses shared rule-sets: " + ", ".join(incs[:3]))
        if flags:
            parts.append(f"mode: {flags.group(1)}")
        desc = " — ".join(parts)
        break
    _prof_cache[prof] = desc
    return desc


def describe_unit(unit):
    """What a systemd unit is, via its Description field."""
    if unit in _unit_cache:
        return _unit_cache[unit]
    desc = None
    try:
        d = subprocess.run(["systemctl", "show", unit, "-p", "Description",
                            "--value"], capture_output=True, text=True,
                           timeout=3).stdout.strip()
        if d:
            desc = d
    except Exception:
        pass
    _unit_cache[unit] = desc
    return desc


def svc_desc(unit):
    d = describe_unit(unit)
    return f" ({d})" if d and d != unit and ".service" not in d else ""


def describe_program(prog):
    """What a program is: curated gloss -> man-page one-liner -> package description."""
    if prog in _prog_cache:
        return _prog_cache[prog]
    desc = PROGRAM_GLOSS.get(prog)
    if not desc:
        base = prog.rsplit("/", 1)[-1]
        try:
            out = subprocess.run(["whatis", base], capture_output=True,
                                 text=True, timeout=3).stdout
            mm = re.search(r'-\s*(.+)', out)
            if mm:
                desc = mm.group(1).strip().rstrip('.')
        except Exception:
            pass
        if not desc:
            try:
                import shutil
                path = shutil.which(base) or ""
                if path:
                    pkg = subprocess.run(["dpkg", "-S", path],
                                         capture_output=True, text=True,
                                         timeout=3).stdout.split(":")[0]
                    if pkg:
                        d = subprocess.run(["dpkg-query", "-W",
                                            "-f=${Description}", pkg],
                                           capture_output=True, text=True,
                                           timeout=3).stdout.strip().splitlines()
                        if d:
                            desc = d[0].rstrip('.')
            except Exception:
                pass
    _prog_cache[prog] = desc
    return desc


def gloss_target(name):
    import fnmatch
    for pat, g in TARGET_GLOSS:
        if fnmatch.fnmatch(name, pat):
            return g
    return None


ERRNO = {-1: "EPERM", -2: "ENOENT", -13: "EACCES", -11: "EAGAIN",
         -12: "ENOMEM", -22: "EINVAL", -30: "EROFS", -95: "EOPNOTSUPP"}

# syscall numbers worth naming in seccomp kills (x86_64)
SYSCALLS = {0: "read", 1: "write", 2: "open", 41: "socket", 42: "connect",
            56: "clone", 57: "fork", 59: "execve", 60: "exit", 101: "ptrace",
            165: "mount", 166: "umount2", 217: "getdents64", 250: "keyctl",
            257: "openat", 267: "readlink", 302: "prlimit64", 308: "setns",
            321: "bpf", 322: "execveat", 424: "pidfd_send_signal",
            425: "io_uring_setup", 434: "clone3"}


def explain_seccomp(line):
    f = fields(line)
    comm = f.get("comm", "a process")
    sc = f.get("syscall", "?")
    name = SYSCALLS.get(int(sc), f"#{sc}") if sc.isdigit() else sc
    sig = f.get("sig", "")
    signame = {"31": "SIGSYS", "9": "SIGKILL"}.get(sig, f"signal {sig}" if sig else "")
    subj = f.get("subj", "")
    mode = " (complain/log only)" if "complaining" in subj else ""
    prof = f" under `{subj.strip('=').split(' ')[0]}`" if subj and "unconfined" not in subj else ""
    g = describe_program(comm) if comm != "a process" else None
    pdesc = f"**{comm}**" + (f" ({g})" if g else "")
    sc_gloss = {"execve": "launch another program", "ptrace": "inspect another program's memory",
                "mount": "attach a filesystem", "reboot": "reboot the machine",
                "bpf": "load kernel bytecode", "keyctl": "use the kernel keyring",
                "init_module": "load a kernel module", "kexec_load": "boot a new kernel"}.get(name)
    sc_txt = f"the `{name}` system call" + (f" (a request to {sc_gloss})" if sc_gloss else " (a direct request to the kernel)")
    return (f"The seccomp sandbox **killed** the program {pdesc} outright — it made "
            f"{sc_txt}, which its sandbox forbids. Seccomp is a filter that can "
            f"forbid specific kernel requests, and breaking the rule means instant "
            f"death{mode}." + (f" ({signame})" if signame else ""))


def explain_selinux(line):
    f = fields(line)
    denied = "denied" in line
    perms = ""
    m = re.search(r'\{([^}]*)\}', line)
    if m:
        perms = m.group(1).strip()
    comm = f.get("comm") or f.get("exe") or "a program"
    name = f.get("name") or f.get("path") or f.get("key") or ""
    tclass = f.get("tclass", "")
    sctx = f.get("scontext", "").split(":")[2] if ":" in f.get("scontext", "") else f.get("scontext", "")
    tctx = f.get("tcontext", "").split(":")[2] if ":" in f.get("tcontext", "") else f.get("tcontext", "")
    pg = describe_program(comm) if comm != "a program" else None
    pdesc = f"**{comm}**" + (f" ({pg})" if pg else "")
    tgt = f" the {tclass or 'thing'} `{name}`" if name else " something"
    if denied:
        s = (f"The security feature **SELinux** denied the program {pdesc} "
             f"when it tried to {perms or 'access'}{tgt}.")
    else:
        s = (f"The program {pdesc} tried to {perms or 'access'}{tgt} — SELinux "
             f"only **watched and wrote it down** (permissive mode — it would have "
             f"been stopped if enforcing).")
    if sctx or tctx:
        s += (f" In SELinux terms it ran as domain `{sctx or '?'}` against an "
              f"object of type `{tctx or '?'}` — its policy doesn't pair those two.")
    return s



# ------------------------------------------------------------------ generic
# Ordered (regex, handler) rules for ordinary log lines. Handler gets the
# match object; returning None skips the line (no explanation).

GENERIC_RULES = []


def rule(pattern, flags=0):
    r = re.compile(pattern, flags)
    def deco(fn):
        GENERIC_RULES.append((r, fn))
        return fn
    return deco


@rule(r'segfault at \S+ ip \S+ sp \S+ error \d+ in ([^\s\[]+)')
def _segfault(m):
    return (f"A program **crashed** inside `{m.group(1)}` — a 'segmentation fault' "
            "means it tried to touch memory that doesn't belong to it. "
            "That's a bug in the program or that library, not your fault.")


@rule(r'(?:Out of memory|oom-kill).*[Kk]illed process \d+ \((\S+)\)')
def _oom(m):
    return (f"The system **ran out of memory**, so the kernel's emergency "
            f"OOM killer sacrificed **{m.group(1)}** to keep everything else alive. "
            "Consider closing programs or adding swap/RAM.")


@rule(r'invoked oom-killer')
def _oom2(m):
    return "the system was **running out of memory** and started killing programs"


@rule(r'(?:EXT4|XFS|BTRFS|fs)-?fs?[ -]?error(?: \(device (\S+)\))?|I/O error, dev (\S+)')
def _diskerr(m):
    dev = m.group(1) or m.group(2) or ""
    return (f"The disk reported a **filesystem error**{f' on `{dev}`' if dev else ''}. "
            "This can mean the drive is starting to fail — back up your data "
            "and check its health with `sudo smartctl -a`.")


@rule(r'(?:end_request|blk_update_request): I/O error')
def _blkerr(m):
    return "a **disk I/O error** — reads/writes are failing; the disk may be dying"


@rule(r'watchdog: BUG: (soft|hard) lockup')
def _lockup(m):
    return (f"A CPU **got stuck** ({m.group(1)} lockup) — part of the system "
            "froze long enough for the watchdog to complain. Usually a kernel "
            "bug or flaky hardware.")


@rule(r'(?:thermal|Thermal).*(critical|throttl)')
def _thermal(m):
    return "the machine is **overheating** — thermal throttling or shutdown protection kicked in"


@rule(r'NIC Link is (Up|Down)|link (is )?(up|down)|link becomes ready')
def _link(m):
    st = next((g for g in m.groups() if g), "up")
    return (f"A network connection went **{st.lower()}**" +
            (" — the cable or wifi link connected." if st.lower() == "up"
             else " — the cable or wifi link dropped."))


@rule(r'usb [\d.-]+: .*?(?:error|failed|cannot|timeout)')
def _usb(m):
    return "a **USB device** had an error — a flaky device, cable, or port"


@rule(r'(?:Bluetooth|bluetoothd?).*(?:failed|error|Failed)')
def _bt(m):
    return "a **Bluetooth** error — the adapter or a paired device had trouble"


# ---------- systemd ----------

@rule(r'Failed to start (?!.*\blogin\b)(.+?)\.?$')
def _sysd_fail(m):
    u = m.group(1).rstrip('.')
    if ' - ' in u:
        unit, d = u.split(' - ', 1)
    else:
        unit, d = u, describe_unit(u)
    dd = f" ({d})" if d else ""
    return (f"The service **{unit}**{dd} **failed to start**. "
            f"To see why, run `sudo journalctl -u {unit}`.")


@rule(r'^\s*Profile:\s*(\S+)', re.IGNORECASE)
def _aa_profile(m):
    return f"aa-logprof is asking about the rule set `{m.group(1)}` — the permissions file for that program"


@rule(r'^\s*Path:\s*(\S+)', re.IGNORECASE)
def _aa_path(m):
    g = gloss_target(m.group(1))
    return (f"the file the program tried to touch was `{m.group(1)}`"
            + (f" — {g}" if g else ""))


@rule(r'^\s*New Mode:\s*(\S+)', re.IGNORECASE)
def _aa_mode(m):
    mode = m.group(1)
    what = {"r": "read", "w": "write", "rw": "read and write", "x": "run",
            "ix": "run under this rule set", "px": "run under its own rule set",
            "a": "append"}.get(mode.strip(','), mode)
    return f"the suggested permission is `{mode}` — meaning **{what}**"


@rule(r'^\s*Severity:\s*(\d+)', re.IGNORECASE)
def _aa_sev(m):
    n = int(m.group(1))
    scale = "harmless" if n <= 3 else "worth a look" if n <= 6 else "dangerous — sensitive"
    return f"aa-logprof rates this access **{n}/10** — {scale}"


@rule(r'Complain-mode changes:', re.IGNORECASE)
def _aa_complain(m):
    return "the changes below apply to a rule set that's in watch-only mode"


@rule(r'Reading log entries', re.IGNORECASE)
def _aa_read(m):
    return "it's reading the recorded AppArmor denials from the logs"


@rule(r'Updating AppArmor profiles', re.IGNORECASE)
def _aa_upd(m):
    return "it's writing updated rule sets to `/etc/apparmor.d/`"


@rule(r'Writing updated profile for (\S+)', re.IGNORECASE)
def _aa_write(m):
    return f"it's saving the updated rule set for `{m.group(1).rstrip('.')}`"


@rule(r'Profiling:\s*(\S+)', re.IGNORECASE)
def _aa_profiling(m):
    return f"**aa-genprof** is now watching `{m.group(1)}` run and recording everything it does, to build its rule set"


@rule(r'apparmor module is loaded', re.IGNORECASE)
def _aa_loaded(m):
    return "AppArmor is active on this system"


@rule(r'(\d+) profiles? (?:is|are) loaded', re.IGNORECASE)
def _aa_nprof(m):
    return f"{m.group(1)} rule set(s) are loaded into the kernel right now"


@rule(r'(\d+) profiles? are in (enforce|complain) mode', re.IGNORECASE)
def _aa_modes(m):
    mode = "actually blocking violations" if m.group(2) == "enforce" else "watch-only — logging but not blocking"
    return f"{m.group(1)} rule set(s) are in **{m.group(2)}** mode — {mode}"


@rule(r'^\s*\[(\d+)\s*-\s*(.+?)\]\s*$')
def _aa_choice(m):
    return f"it's offering a choice: allow `{m.group(2).strip()}` — pick the number to allow that access"


@rule(r'Setting (\S+) to complain mode', re.IGNORECASE)
def _aa_setcomplain(m):
    return f"the rule set `{m.group(1)}` is now watch-only — it logs violations but doesn't block them"


@rule(r'Disabling (\S+)\.', re.IGNORECASE)
def _aa_disable(m):
    return f"the rule set `{m.group(1)}` was disabled — `{m.group(1)}` is no longer restricted at all"


@rule(r'AppArmor parser error.*?at line (\d+)(?: of (\S+))?:\s*(.*)', re.IGNORECASE)
def _aa_parser(m):
    where = f" of `{m.group(2)}`" if m.group(2) else ""
    detail = m.group(3) or ""
    return (f"the AppArmor rule-file reader hit a **syntax error** at line {m.group(1)}{where}"
            + (f" — {detail}" if detail else "")
            + ". The rule set can't load until that's fixed")


@rule(r'conversation failed|auth could not identify password')
def _pam_conv(m):
    return "The password prompt **couldn't read a password** — usually that means it was cancelled (Esc/Ctrl+C) or no one was there to type it."


@rule(r'a password is required')
def _pw_required(m):
    return "**sudo** asked for a password but didn't get one, so the command never ran."


@rule(r'incorrect password attempt')
def _pw_wrong(m):
    return "Someone typed a **wrong password** at a sudo prompt."


@rule(r'authentication failure', re.IGNORECASE)
def _auth_fail(m):
    return "A **login or password check failed** — credentials were rejected."


@rule(r'(?:q )?overrun, queuing locally')
def _pa_overrun(m):
    return "The sound system's buffer fell behind — audio may have **stuttered** for a moment."


@rule(r'should not be reached|GFileInfo created without')
def _glib_warn(m):
    return "The program's toolkit (GLib) complained about something unexpected internally — usually harmless noise."


@rule(r'<<>> DiG (\S+) <<>> (\w+\s+\S+)', re.IGNORECASE)
def _dig_header(m):
    return f"this is **dig** (a DNS lookup tool) version {m.group(1)} — it's looking up `{m.group(2)}`"


@rule(r'status: (\w+)', re.IGNORECASE)
def _dig_status(m):
    st = m.group(1).upper()
    meaning = {"NOERROR": "the lookup worked — the name exists",
               "NXDOMAIN": "the name does **not exist**",
               "SERVFAIL": "the DNS server failed to answer",
               "REFUSED": "the DNS server refused to answer"}.get(st, f"the server replied with status {st}")
    return f"DNS answer: {meaning}"


RRTYPE = {"A": "IPv4 address", "AAAA": "IPv6 address", "SRV": "service location",
          "MX": "mail server", "NS": "name server", "PTR": "reverse-lookup name",
          "CNAME": "alias", "TXT": "text record", "SOA": "zone information",
          "CAA": "certificate authority rule"}


@rule(r';(\S+)\s+IN\s+(\w+)')
def _dig_question(m):
    t = RRTYPE.get(m.group(2).upper(), m.group(2))
    return f"it asked: «what is the {t} for **{m.group(1).rstrip('.')}**?»"


@rule(r';; QUESTION SECTION', re.IGNORECASE)
def _dig_q(m):
    return "what it asked the DNS server (the next line)"


@rule(r';; ANSWER SECTION', re.IGNORECASE)
def _dig_a(m):
    return "the answers the DNS server gave back — the actual results"


@rule(r'(\S+)\s+\d+\s+IN\s+SRV\s+\d+\s+\d+\s+(\d+)\s+(\S+)', re.IGNORECASE)
def _srv_rec(m):
    return f"result: the service at `{m.group(1).rstrip('.')}` lives at **{m.group(3).rstrip('.')}** on port **{m.group(2)}**"


@rule(r'(\S+)\s+\d+\s+IN\s+(A|AAAA)\s+(\S+)', re.IGNORECASE)
def _a_rec(m):
    return f"result: `{m.group(1).rstrip('.')}` points at the address **{m.group(3)}**"


@rule(r';; Query time: (\d+) msec', re.IGNORECASE)
def _dig_time(m):
    return f"the DNS lookup took {m.group(1)} milliseconds"


@rule(r'9lab\s+(scan|report|full)\s*[—:-]\s*(\S+)\s*\((\w+),\s*(\d+)\s*lines?\)', re.IGNORECASE)
def _9lab_scan(m):
    return (f"**9lab** (your security scanner) inspected `{m.group(2)}` — "
            f"a {m.group(3)} script, {m.group(4)} lines long")


@rule(r'[Nn]o exact match among ([\d,]+) bundled ESET sample hashes')
def _9lab_eset(m):
    return (f"it compared the file's fingerprint against {m.group(1)} known-malware "
            f"signatures from **ESET** (an antivirus company's sample database) and "
            f"found **no exact match** — but note a changed file gets a different "
            f"fingerprint, so this alone doesn't prove it's safe")


@rule(r'[Mm]odified files can have different hashes')
def _hash_note(m):
    return ("a caveat: if the file was changed even slightly, its fingerprint "
            "changes — so 'no match' doesn't prove it's safe")


@rule(r'\b(\d+)\s+(?:finding|findings)')
def _findings(m):
    return f"it reported **{m.group(1)} finding(s)** — things worth reviewing"


@rule(r';; SERVER: ([^ (]+)', re.IGNORECASE)
def _dig_server(m):
    host, _, port = m.group(1).partition('#')
    return f"it asked the DNS server at {host}" + (f" (port {port})" if port else "")


@rule(r';; MSG SIZE\s+rcvd: (\d+)', re.IGNORECASE)
def _dig_size(m):
    return f"the reply was {m.group(1)} bytes"


@rule(r';; flags: (\S+(?: \S+)*); QUERY: \d+, ANSWER: (\d+), AUTHORITY: (\d+), ADDITIONAL: (\d+)', re.IGNORECASE)
def _dig_flags(m):
    flags, ans = m.group(1), int(m.group(2))
    notes = []
    if "qr" in flags.split(): notes.append("this is a reply")
    if "aa" in flags.split(): notes.append("the server is the authority for this name")
    if "ra" in flags.split(): notes.append("the server chased the answer down for you")
    return f"the reply contained **{ans} answer(s)**" + (" — " + ", ".join(notes) if notes else "")


@rule(r';; ->>HEADER<<-.*opcode: (\w+)', re.IGNORECASE)
def _dig_hdr(m):
    return f"the reply envelope — it was a normal {m.group(1).lower()}"


@rule(r';; Got answer', re.IGNORECASE)
def _dig_got(m):
    return "the DNS server's reply follows"


@rule(r';; OPT PSEUDOSECTION|EDNS: version', re.IGNORECASE)
def _dig_edns(m):
    return "extension settings — the biggest reply it can accept (technical, ignorable)"


@rule(r';; WHEN: (.+)', re.IGNORECASE)
def _dig_when(m):
    return f"the lookup happened at {m.group(1).strip()}"


@rule(r';; global options', re.IGNORECASE)
def _dig_opts(m):
    return "dig's own settings — ignorable"


@rule(r"^(?:;;|;)\s*", 0)
def _dig_comment(m):
    return "part of the dig output above — a comment/note line"


@rule(r"(?:run|try) your system'?s equivalent of:?\s*(.+)", re.IGNORECASE)
def _run_equiv(m):
    cmd = re.sub(r'(\s+\w+=\S+)+\s*$', '', m.group(1)).strip()
    return f"it's suggesting you run this command to diagnose the problem: `{cmd}`"


@rule(r'\bdig\s+(srv|SRV)\s+(\S+)', re.IGNORECASE)
def _dig_srv(m):
    return f"`{m.group(0).split(None,1)[0]}` is a DNS lookup tool — it's being used to check the service record `{m.group(2)}` (the address where the tunnel service lives)"


@rule(r'\d+\.\s+ensure that (.+)', re.IGNORECASE)
def _ensure_step(m):
    step = re.sub(r'(\s+\w+=\S+)+\s*$', '', m.group(1)).rstrip('.')
    return "it's giving you a fix-it step: make sure that " + step


@rule(r'\bensure that\b', re.IGNORECASE)
def _ensure(m):
    return "it's telling you to make sure a condition is true — a troubleshooting step from the program"


@rule(r'\d+\.\s+[A-Z][a-z]+ .+')
def _numbered_step(m):
    return "it's giving you a numbered troubleshooting step — see the message"


@rule(r'\bservice records\b|\bSRV record', re.IGNORECASE)
def _srv(m):
    return "it's checking DNS service records — the names that tell programs where a service lives"


@rule(r'container (\w+) \S+.*\bname=(\S+)')
def _container(m):
    action = {"create": "created", "init": "initialized", "start": "started",
              "die": "exited", "stop": "stopped", "kill": "killed",
              "remove": "removed", "exec": "ran a command inside",
              "exec_died": "finished a command running inside it"}.get(m.group(1), m.group(1))
    return f"A container named **{m.group(2).rstrip(',)')}** {action} — containers are programs boxed in their own mini-environment."


@rule(r'Started (.+?)\.?$')
def _sysd_start(m):
    u = m.group(1).rstrip('.')
    if ' - ' in u:
        n, d = u.split(' - ', 1)
        return f"The service **{n}** ({d}) started normally."
    d = describe_unit(u) if u.endswith('.service') else None
    return f"The service **{u}**" + (f" ({d})" if d else "") + " started normally."


@rule(r'(?:Stopped|Stopping) (.+?)\.?$')
def _sysd_stop(m):
    u = m.group(1).rstrip('.')
    if ' - ' in u:
        n, d = u.split(' - ', 1)
        return f"The service **{n}** ({d}) stopped."
    d = describe_unit(u) if u.endswith('.service') else None
    return f"The service **{u}**" + (f" ({d})" if d else "") + " stopped."


@rule(r'Reached target (.+?)\.?$')
def _sysd_target(m):
    u = m.group(1).rstrip('.')
    n = u.split(' - ')[0]
    return f"Boot progress: the system reached the **{n}** milestone (a checkpoint in startup)."


@rule(r'Listening on (.+?)\.?$')
def _sysd_listen(m):
    u = m.group(1).rstrip('.')
    n = u.split(' - ')[0]
    return f"**{n}** is now listening — other programs can connect to it."


@rule(r'(\S+): Main process exited, code=(\w+), status=(\S+)')
def _sysd_exit(m):
    unit, code, st = m.groups()
    if code == "killed":
        return f"The service **{unit}** was **killed by {st.split('/')[0]}** — an outside signal ended it, not a normal exit."
    ok = st.startswith("0")
    return (f"the service **{unit} exited** — status {st}"
            + ("" if ok else " (a failure status)"))


@rule(r'(\S+): Failed with result \'(\S+)\'\.?')
def _sysd_result(m):
    return f"The service **{m.group(1)}** **failed** (result: {m.group(2)}) — it exited with an error instead of doing its job."


@rule(r'(\S+): Scheduled restart job')
def _sysd_restart(m):
    return f"**{m.group(1)}** is being restarted automatically — the service manager is giving it another try."


@rule(r'(\S+): Start request repeated too quickly')
def _sysd_flap(m):
    return f"**{m.group(1)}** keeps crashing and restarting — systemd **gave up** trying to start it. Something is genuinely broken; check `journalctl -u {m.group(1)}`."


@rule(r'Process \d+ \((\S+)\) of user \d+ dumped core')
def _coredump(m):
    return f"**{m.group(1)}** crashed and left a memory dump — a snapshot of its dying state. Inspect it with `coredumpctl`."


@rule(r'(?:Starting|Started) Daily (?:apt|man-db|logrotate|systemd)')
def _chore(m):
    return "routine system housekeeping"


# ---------- auth ----------

@rule(r'Failed password for (?:invalid user )?(\S+) from (\S+)')
def _ssh_fail(m):
    return (f"An SSH **login failed** — someone at `{m.group(2)}` tried to log in "
            f"as `{m.group(1)}` with a password and got it wrong (or guessed a name "
            "that doesn't exist).")


@rule(r'Accepted (\S+) for (\S+) from (\S+)')
def _ssh_ok(m):
    return f"Someone **logged in** as `{m.group(2)}` from `{m.group(3)}` over {m.group(1)} — the credentials checked out."


@rule(r'Invalid user (\S+) from (\S+)')
def _ssh_inv(m):
    return f"An SSH **login attempt was refused** — `{m.group(1)}` isn't a real account on this machine; `{m.group(2)}` is likely probing for common usernames."


@rule(r'session opened for user (\S+)')
def _sess_open(m):
    return f"**{m.group(1)} started a session** — someone or something logged in as that user."


@rule(r'session closed for user (\S+)')
def _sess_close(m):
    return f"**{m.group(1)}'s session ended** — they logged out or the session closed."


@rule(r'sudo(?:\[\d+\])?:\s*([\w-]+)\s*:.*COMMAND=(.*)')
def _sudo(m):
    user, cmd = m.group(1), m.group(2).strip()
    s = (f"The user **{user}** ran the command `{cmd}` **as root** — meaning with "
         f"full administrator powers over the whole system.")
    g = gloss_full(cmd)
    if g:
        s += f" `{cmd}` is a command {g}."
    return s


@rule(r'authentication failure;.*user=(\S+)')
def _authfail(m):
    return f"**Authentication failed** for `{m.group(1)}` — a password or identity check didn't pass."


@rule(r'possible SYN flooding on port (\d+)')
def _syn(m):
    return f"The kernel saw a possible **connection flood** on port {m.group(1)} — lots of half-open connections, which is what a SYN-flood attack or a hammering client looks like."


# ---------- generic phrase-level ----------

@rule(r'No space left on device')
def _nospace(m):
    return "the disk is **completely full** — free up space"


@rule(r'Permission denied',)
def _perm(m):
    return "**permission denied** — the program wasn't allowed to do that (file permissions or a security policy)"


@rule(r'No such file or directory')
def _nofile(m):
    return "a **file it needed doesn't exist**"


@rule(r'Connection refused')
def _refused(m):
    return "**connection refused** — nothing is listening on that address/port"


@rule(r'Connection timed out|Connection timeout')
def _timeout(m):
    return "**connection timed out** — the other side didn't answer (network or firewall)"


@rule(r'Connection reset by peer')
def _reset(m):
    return "**the other side dropped the connection**"


@rule(r'Traceback \(most recent call last\)')
def _tb(m):
    return "a **Python program crashed** — the lines after this are its error report"


@rule(r'Kernel panic|not syncing|Oops:')
def _panic(m):
    return "the **kernel crashed** — a serious kernel bug or hardware fault"


def explain_generic(line):
    for r, fn in GENERIC_RULES:
        if r is None:
            continue
        m = r.search(line)
        if m:
            try:
                out = fn(m)
            except Exception:
                out = None
            if out:
                # prefix with the source program when the line names one
                src = ""
                mm = re.match(r'(?:\w+ +\d+ [\d:]+ )?\S+ (\S+?)(?:\[\d+\])?: ', line)
                if mm and (line.lstrip().startswith(';') or line.lstrip().startswith(';;')):
                    mm = None
                if mm and mm.group(1) in ("Profile","Path","Mode","Severity","New","QUESTION","ANSWER","flags","WHEN","EDNS","MSG"):
                    mm = None
                if mm and mm.group(1) not in ("kernel:", "audit:"):
                    src = mm.group(1).split('/')[-1].split(':')[0].split('[')[0]
                return (f"{src}: " if src else "") + out
    return None


SYSLOG_PREFIX = re.compile(
    r'^(?:\w{3}\s+\d+\s+\d+:\d+:\d+\s+\S+\s+|\S+T\S+\s+\S+\s+)'
    r'([\w.@-]+)(?:\[\d+\])?:\s')

# ordered (keyword, plain-English gloss) pairs for the fallback translator
GLOSSES = [
    (r'\bautoupdate|checking for updates|update check', "it's checking for updates"),
    (r'\bstarting up|\bstarting\b|\bstarted\b', "it's starting up"),
    (r'\bshutting down|\bshutdown|\bstopping\b|\bstopped\b|\bexiting\b|\bexit', "it's shutting down"),
    (r'\blistening\b', "it's now accepting incoming connections"),
    (r'\bconnected\b|\bconnection established', "it made a connection"),
    (r'connection refused|refused', "the other side refused its connection"),
    (r'\btimed? ?out\b|\btimeout\b|deadline exceeded', "it waited too long for an answer and gave up"),
    (r'\bretry\w*\b|\btry again|retrying', "it failed once and is trying again"),
    (r'\bfailed\b|\bfailure\b|\berr(or)?\b|\bERR\b', "something it tried didn't work"),
    (r'\bdenied\b|permission denied|not permitted|access denied', "it was blocked by a permission check"),
    (r'\bwarn(ing)?\b|\bWRN\b', "it's warning about a possible problem — usually not fatal"),
    (r'\bauthenticat\w+\b|\blogged in\b|\blogin\b', "it's handling a login or identity check"),
    (r'\bversion\b|\bGOVersion\b|\bbuild\b', "it's reporting what version it is"),
    (r'\bsettings\b|\bconfig\b|credentials|cred-file', "it's loading its settings or credentials"),
    (r'\bmetrics\b|\bstatistics\b|\bstats\b', "it's reporting usage statistics"),
    (r'\bmount\w*\b', "it's mounting or unmounting storage"),
    (r'\bcreat\w*\b|\bgenerat\w*\b', "it's creating something (a file, key, or object)"),
    (r'\bregist\w+\b|\bannounc\w+\b', "it's announcing itself to other programs"),
    (r'\bskipping\b|\bskipped\b|\bignor\w+\b', "it's deliberately skipping something"),
    (r'\brecv|received\b|\bgot\b', "it received data or a request"),
    (r'\bsent\b|\bsend\w*\b', "it sent data or a request"),
    (r'\bload\w*\b', "it's loading something it needs"),
    (r'\bspawn\w*\b|\bfork\w*\b|\bexec\w*\b', "it launched another program or process"),
    (r'\bclean\w*\b|\bpurg\w+\b|\bdelet\w+\b|\bremov\w+\b', "it's cleaning up or removing something"),
    (r'\bwatch\w*\b|\bmonitor\w*\b', "it's watching something for changes"),
    (r'\btunnel\b', "it's managing an encrypted network tunnel"),
    (r'\bdns\b|\bresolve\w*\b|\blookup\b', "it's looking up a network name/address"),
    (r'\bcert\w*\b|\btls\b|\bssl\b', "it's handling encryption certificates"),
    (r'\bcach\w+\b', "it's using stored (cached) data"),
    (r'lost connection|disconnected|\bconn.*(drop|lost|closed)', "it lost its network connection"),
    (r'underrun|increasing latency', "the audio buffer ran dry — it's adding delay to compensate (sound may have stuttered)"),
    (r'blob data|\[\d+B blob', "it printed binary/garbage data — usually a terminal escape leak, harmless"),
    (r'\d+\.\d+\s*(?:MiB|KiB|GiB)|\bpackages?\b.*\binstall', "it's installing or reporting software packages"),
    (r'\b INF \b|\binfo\b', "a normal informational note"),
    (r'\bdebug\b|\bDBG\b', "a debug detail for developers — safe to ignore"),
]
GLOSSES = [(re.compile(k, re.IGNORECASE), g) for k, g in GLOSSES]



_AI_PROMPT = """You are logtalk, a log translator for complete beginners.
The user will paste numbered log lines and ask you to explain them.
For each line, write one plain-English paragraph: name the real program or
command that acted, say what it tried to do, what actually happened, and what
any file, device, or technical term actually is. Explain jargon (AppArmor,
SIGTERM, DENIED, cgroup, ...) in a few words each — e.g. "AppArmor, a built-in
security feature, blocked it" not "it tried to DENIED". Past tense for events
that happened. Be accurate and calm; never invent facts not in the line.
Reply with the same numbers, one paragraph each, nothing else."""

_ai_cache = {}

def ai_backend():
    """Return (chat_completions_url, api_key, model) or None."""
    url = (os.environ.get("LOGTALK_AI_URL") or
           os.environ.get("AA_EXPLAIN_AI_URL", "")).rstrip("/")
    key = (os.environ.get("LOGTALK_AI_KEY") or
           os.environ.get("AA_EXPLAIN_AI_KEY", ""))
    model = (os.environ.get("LOGTALK_AI_MODEL") or
             os.environ.get("AA_EXPLAIN_AI_MODEL", ""))
    if url:                                  # explicit OpenAI-compatible API
        if not url.endswith("/chat/completions"):
            url += "/v1/chat/completions" if not url.endswith("/v1") else "/chat/completions"
        return (url, key, model or "gpt-4o-mini")
    # autodetect local Ollama
    try:
        import json, urllib.request
        r = urllib.request.urlopen("http://localhost:11434/api/tags", timeout=2)
        models = json.load(r).get("models", [])
        if models:
            return ("http://localhost:11434/v1/chat/completions", "",
                    model or models[0]["name"])
    except Exception:
        pass
    return None

def _spin(label):
    """Blinking thinking indicator on stderr while the AI works."""
    import itertools, threading, time
    stop = threading.Event()
    if not sys.stderr.isatty():
        return stop
    def run():
        for ch in itertools.cycle("⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"):
            if stop.is_set():
                break
            sys.stderr.write(f"\r\x1b[36m{ch}\x1b[0m {label}   ")
            sys.stderr.flush()
            time.sleep(0.08)
        sys.stderr.write("\r\x1b[K")
        sys.stderr.flush()
    t = threading.Thread(target=run, daemon=True)
    t.start()
    return stop

def ai_explain_batch(lines):
    """Ask the LLM to translate `lines` (list of raw strings).
    Returns {index: translation}. Silent empty dict on any failure."""
    be = ai_backend()
    if not be or not lines:
        return {}
    url, key, model = be
    import json, urllib.request
    numbered = ("Please explain these log lines:\n" +
                "\n".join(f"{i+1}: {l.strip()}" for i, l in enumerate(lines)))
    body = {"model": model, "temperature": 0.2,
            "messages": [{"role": "system", "content": _AI_PROMPT},
                         {"role": "user", "content": numbered}]}
    req = urllib.request.Request(url, json.dumps(body).encode(),
                                 {"Content-Type": "application/json",
                                  **({"Authorization": "Bearer " + key} if key else {})})
    spin = _spin(f"thinking... ({len(lines)} line(s) for the AI)")
    try:
        txt = json.load(urllib.request.urlopen(req, timeout=120))["choices"][0]["message"]["content"]
    except KeyboardInterrupt:
        return {"__interrupted__": True}
    except Exception:
        return {}
    finally:
        spin.set()
    out = {}
    for l in txt.splitlines():
        m = re.match(r"\s*(\d+)[.:)]\s*(.+)", l)
        if m and 1 <= int(m.group(1)) <= len(lines):
            out[int(m.group(1)) - 1] = m.group(2).strip()
    return out


def setup_ai():
    """Install Ollama (official script) and pull a small model."""
    import shutil
    if not shutil.which("ollama"):
        print("Installing Ollama via the official install script "
              "(needs sudo)...")
        r = subprocess.run(
            'curl -fsSL https://ollama.com/install.sh | sh',
            shell=True)
        if r.returncode != 0 or not shutil.which("ollama"):
            print("logtalk: Ollama install failed — see output above.",
                  file=sys.stderr)
            return 1
    else:
        print("Ollama is already installed:", shutil.which("ollama"))
    be = ai_backend()
    if not be:
        print("Ollama installed but not answering on localhost:11434 — "
              "start it with: sudo systemctl enable --now ollama",
              file=sys.stderr)
        return 1
    url, _, model = be
    import json, urllib.request
    try:
        models = json.load(urllib.request.urlopen(
            "http://localhost:11434/api/tags", timeout=3)).get("models", [])
    except Exception:
        models = []
    if not models:
        print("Pulling llama3.2 (~2 GB, one-time download)...")
        r = subprocess.run(["ollama", "pull", "llama3.2"])
        if r.returncode != 0:
            print("logtalk: model pull failed.", file=sys.stderr)
            return 1
    print("AI backend ready:", be[2], "— logtalk --ai is good to go.")
    return 0

def explain_fallback(line):
    m = SYSLOG_PREFIX.search(line)
    if not m:
        m = re.search(r'([\w.@-]+)\[\d+\]:', line)      # prog[pid]: anywhere
    if not m:
        m = re.match(r'\s*([\w.@-]+):', line)           # prog: at line start
    if not m:
        m = re.match(r'\s*([A-Za-z0-9][\w.@-]{2,})\s+[—:\-]', line)  # "9lab — msg"
    who = m.group(1) if m else ("kernel" if re.match(r'^\[\s*\d', line) else "a program")
    if who != "a program":
        d = describe_program(who)
        if d and len(d) < 80:
            who = f"{who} ({d})"
    pm = m or SYSLOG_PREFIX.search(line)
    msg = (line[pm.end():].strip() if pm else line.strip()) or "(empty message)"
    short = msg
    for r, gloss in GLOSSES:
        if r.search(msg):
            return f"**{who}**: {gloss}. (what it logged: «{short}»)"
    return f"**{who}** logged a message: «{short}»"


def safe(it):
    try:
        yield from it
    except KeyboardInterrupt:
        return


def explain(line):
    """-> str or None for lines that aren't explainable."""
    if "avc:" in line:
        return explain_selinux(line)
    if "SECCOMP" in line or "type=1326" in line:
        return explain_seccomp(line)
    if 'apparmor="' not in line:
        return explain_generic(line)
    f = fields(line)
    result = f.get("apparmor", "").upper()

    # policy bookkeeping events, not program behavior
    if result in ("STATUS", "HINT"):
        op = f.get("operation", "")
        if op == "profile_load":
            return f"AppArmor loaded the rule set `{f.get('name','?')}` into the kernel — the program is now confined by it."
        if op == "profile_replace":
            return f"AppArmor **replaced** the rule set `{f.get('name','?')}` with a new version — the rules changed live."
        if op == "profile_remove":
            return f"AppArmor **removed** the rule set `{f.get('name','?')}` — programs under it are no longer confined."
        return f"AppArmor bookkeeping: {op or 'status'} {f.get('name','')}.".rstrip()
    if result == "AUDIT" and f.get("operation") == "capable":
        pass  # falls through to normal handling
    if not result:
        return None

    out, allowed = outcome(f)
    if out is None:
        return None
    act = action(f)
    err = f.get("error")
    info = f.get("info")
    prog = f.get("comm") or f.get("name") or "a program"
    prof = f.get("profile") or f.get("label") or ""
    pg = describe_program(prog) if prog != "a program" else None
    tgt = f.get("name") or ""
    tg = gloss_target(tgt) if tgt else None
    pdesc = f"**{prog}**" + (f" ({pg})" if pg else "")
    if result == "DENIED":
        s = (f"The security feature **AppArmor** denied the program {pdesc} "
             f"when it tried to {act}.")
    else:
        s = f"The program {pdesc} tried to {act} — {out}."
    if tg:
        s += f" `{tgt}` is {tg}."
    if prof and prof != "unconfined":
        pd = describe_profile(prof)
        where = f" ({pd})" if pd else " — a list of things it's allowed to do"
        if result == "DENIED":
            s += (f" {prog} is confined by the rule set `{prof}`{where} "
                  f"— and this wasn't on the list.")
        else:
            s += f" {prog} is confined by the rule set `{prof}`{where}."
    elif prof == "unconfined":
        s += f" {prog} isn't confined by any rule set, so it has free rein."
    if info:
        s += f" ({info})"
    if err and result == "DENIED":
        ename = ERRNO.get(int(err), err) if err.lstrip('-').isdigit() else err
        s += f" (kernel error {ename})"
    return s


ROUTINE_MARKERS = ("logged a message", ": ", "says:")


META = ("the answers the DNS server gave back", "what it asked the DNS server",
        "part of the dig output", "extension settings", "dig's own settings",
        "the DNS server's reply follows", "the reply envelope",
        "technical details", "comment/note")


def is_routine(e):
    return ("logged a message" in e or "what it logged:" in e
            or "nothing unusual" in e or any(x in e for x in META))


def summarize(explained, fsets, kinds, skipped=0):
    c_result = Counter()
    c_kind = Counter(kinds)
    c_prog = Counter()
    c_target = Counter()
    for f in fsets:
        r = f.get("apparmor", "").upper()
        if r:
            c_result[r] += 1
        c_prog[f.get("comm") or f.get("profile") or "?"] += 1
        t = f.get("name") or f.get("peer") or f.get("capname")
        if t:
            c_target[t] += 1
    FAIL_W = ("denied the program", "stopped it", "failed", "didn't work", "refused", "killed",
              "blocked", "couldn't", "gave up", "lost its", "wrong password",
              "does not exist", "doesn't exist", "crashed", "error")
    OK_W = ("worked", "started", "succeeded", "accepted", "lives at",
            "exists", "loaded", "took", "reached", "logged in", "accepting")
    notable, bad, good = Counter(), Counter(), Counter()
    routine = Counter()
    for e in explained:
        if is_routine(e):
            mm = re.match(r"\*\*(.+?)\*\*", e)
            routine[mm.group(1) if mm else "?"] += 1
            continue
        notable[e] += 1
        low = e.lower()
        if any(w in low for w in FAIL_W):
            bad[e] += 1
        elif any(w in low for w in OK_W):
            good[e] += 1
    fixes = []
    def add_fix(c): 
        if c not in fixes: fixes.append(c)
    for e, n in bad.items():
        low = e.lower()
        if "stopped it" in low or "blocked" in low:
            add_fix("AppArmor blocked something — if that program is broken, loosen its rule set with `sudo aa-logprof`")
        if "failed to start" in low or "crashing and restarting" in low:
            um = re.search(r"([^\s*`]+\.(?:service|timer|socket|mount|target))", e)
            unit = um.group(1) if um else "<service>"
            add_fix(f"a service is failing — see why with `sudo journalctl -u {unit}`")
            if um:
                try:
                    out = subprocess.run(
                        ["journalctl", "-u", unit, "-n", "8", "--no-pager", "-q"],
                        capture_output=True, text=True, timeout=10).stdout
                    for ln in out.splitlines():
                        ln = ln.strip()
                        if ln and not ln.startswith("--"):
                            fixes.append("     | " + (explain(ln) or explain_fallback(ln)))
                except Exception:
                    pass
        if "refused" in low:
            add_fix("a connection was refused — the thing it tried to reach is probably off; start it or check its address")
        if "login failed" in low or "wrong password" in low:
            add_fix("a login failed — if you weren't logging in, someone may be guessing passwords; check the source address")
        if "not exist" in low:
            add_fix("a name didn't exist — check for a typo or check your network/DNS")
        if "out of memory" in low:
            add_fix("the system ran out of memory — close programs or add swap/RAM")
        if "disk/filesystem" in low:
            add_fix("disk trouble — back up now and check health with `sudo smartctl -a /dev/sdX`")
        if "segfault" in low or "crashed" in low:
            add_fix("a program crashed — that's a bug; update it or report it")
        if "password" in low and ("required" in low or "prompt failed" in low):
            add_fix("sudo needed a password it didn't get — run it again and type the password")
        if "lost its" in low:
            add_fix("it lost a connection — usually network hiccup; it will retry on its own")
    parts = []
    parts.append(f"{len(explained)} line(s) translated.")
    if bad:
        parts.append("Things that went wrong:")
        for e, n in bad.most_common(15):
            parts.append(f"  * {e}" + (f" (this happened {n} times)" if n > 1 else ""))
    if good:
        parts.append("Things that worked or were normal:")
        for e, n in good.most_common(10):
            parts.append(f"  * {e}" + (f" (this happened {n} times)" if n > 1 else ""))
    other = notable - bad - good
    if other:
        parts.append("Other noteworthy events:")
        for e, n in other.most_common(10):
            parts.append(f"  * {e}" + (f" (this happened {n} times)" if n > 1 else ""))
    if fixes:
        parts.append("What you could do about it:")
        for fx in fixes:
            parts.append(f"  -> {fx}")
    if routine:
        def _pd(p):
            d = describe_program(p)
            return f"{p}" + (f" ({d})" if d and len(d) < 60 else "")
        top = ", ".join(f"{_pd(p)} ({n} messages)" for p, n in routine.most_common(6))
        parts.append(f"Everything else was routine chatter, mostly from: {top}.")
    if skipped:
        parts.append(f"({skipped} line(s) were ignored — unrecognized text or my own output pasted back.)")
    # closing prose wrap-up
    wrap = []
    denied_n = c_result.get("DENIED", 0)
    if denied_n:
        wrap.append(f"{denied_n} security block(s) by AppArmor")
    if bad:
        wrap.append(f"{sum(bad.values())} failure(s)")
    if good:
        wrap.append(f"{sum(good.values())} normal/success event(s)")
    if wrap or routine:
        tail_s = ", ".join(wrap)
        if routine:
            tail_s += (", plus " if tail_s else "") + f"{sum(routine.values())} routine message(s)"
        parts.append(f"In short: {tail_s}.")
    return parts


def audit_line(l):
    # universal mode: every line is a candidate; explain() decides
    return True


def grep_lines(stream):
    for line in stream:
        if audit_line(line):
            yield line


def collect(files):
    """Yield raw lines containing 'apparmor' from files or stdin."""
    if not files:
        yield from grep_lines(sys.stdin)
    else:
        for path in files:
            try:
                with open(path, errors="replace") as fh:
                    yield from grep_lines(fh)
            except OSError as e:
                print(f"logtalk: cannot read {path}: {e}", file=sys.stderr)


def sh_lines(cmd):
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        return out.stdout.splitlines() + out.stderr.splitlines()
    except (OSError, subprocess.TimeoutExpired):
        return []


def auto_sources():
    srcs = [("journalctl -b", ["journalctl", "-b", "-n", "500", "--no-pager", "-o", "short"]),
            ("dmesg", ["dmesg"]),
            ("audit.log", None)]
    for name, cmd in srcs:
        if cmd:
            lines = [l for l in sh_lines(cmd) if audit_line(l)]
        elif os.path.exists("/var/log/audit/audit.log"):
            try:
                lines = [l for l in open("/var/log/audit/audit.log", errors="replace") if audit_line(l)]
            except OSError:
                lines = []
        else:
            lines = []
        if lines:
            return name, lines
    return None, []


def main(argv):
    files, want_summary, only_summary, src_label = [], True, False, None
    show_source, force_color = True, False
    use_ai = False
    args = argv[1:]
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("-h", "--help"):
            print(__doc__)
            return 0
        if a == "--version":
            print(VERSION)
            return 0
        if a == "--raw":
            want_summary = False
        elif a == "--summary":
            only_summary = True
        elif a == "--no-source":
            show_source = False
        elif a == "--color":
            force_color = True
        elif a in ("--ai", "--ai-all"):
            use_ai = True
        elif a == "--setup-ai":
            return setup_ai()
        elif a == "--paste":
            src_label = "paste"
            if sys.stdin.isatty():
                print("paste log lines below — press Enter on an empty line when done:\n",
                      file=sys.stderr)
                raw = []
                for ln in sys.stdin:    # stop at first blank line (or Ctrl+D/Ctrl+C)
                    if not ln.strip():
                        break
                    raw.append(ln)
            else:
                raw = sys.stdin
        elif a == "--journal":
            lines = [l for l in sh_lines(["journalctl", "-b", "-n", "500", "--no-pager", "-o", "short"]) if audit_line(l)]
            src_label, raw = "journalctl -k -b", lines
        elif a == "--dmesg":
            raw = [l for l in sh_lines(["dmesg"]) if audit_line(l)]
            src_label = "dmesg"
        elif a == "--audit":
            files.append("/var/log/audit/audit.log")
        elif a.startswith("--"):
            print(f"logtalk: unknown option {a} (see --help)", file=sys.stderr)
            return 2
        else:
            files.append(a)
        i += 1

    if src_label is None and not files and sys.stdin.isatty():
        src_label, raw = auto_sources()


        if not raw:
            print("No AppArmor/SELinux/seccomp audit messages found in journalctl/dmesg/audit.log.",
                  file=sys.stderr)
            print("Usage: logtalk FILE | logtalk --journal | <cmd> | logtalk",
                  file=sys.stderr)
            return 1
    elif src_label is None:
        raw = list(collect(files))

    if src_label and not only_summary:
        print(f"# source: {src_label}\n")
    explained, fsets, kinds = [], [], []
    raw_list = []
    skipped = 0
    esc = re.compile(r'\x1b\[[0-9;?]*[A-Za-z~]|\x1b.')
    for line in safe(raw):
        line = esc.sub('', line).rstrip('\r\n')
        if not line.strip():
            continue
        if re.match(r'^\s*(##|->|→|\||tip:|# source:)', line):
            skipped += 1
            continue
        raw_list.append(line)
        explained.append(explain(line) or explain_fallback(line))
        fsets.append(fields(line))
        kinds.append("AppArmor" if "apparmor" in line
                     else "SELinux" if "avc:" in line
                     else "seccomp" if "SECCOMP" in line or "type=1326" in line
                     else "log line")

    if use_ai and explained:
        # collect raw candidate lines for the AI pass
        cand = list(range(len(explained)))
        if cand:
            backend = ai_backend()
            if backend:
                CH = 12
                got = 0
                if sys.stderr.isatty():
                    print(f"asking the local AI to explain {len(cand)} line(s)"
                          " — first batch can take a minute while the model wakes up...",
                          file=sys.stderr)
                for off in range(0, len(cand), CH):
                    idxs = cand[off:off + CH]
                    if sys.stderr.isatty() and len(cand) > CH:
                        print(f"  AI batch {off + 1}-{min(off + CH, len(cand))}"
                              f" of {len(cand)}...", file=sys.stderr)
                    res = ai_explain_batch([raw_list[i] for i in idxs])
                    if res.pop("__interrupted__", False):
                        if sys.stderr.isatty():
                            print("  AI interrupted — keeping the rule-based"
                                  " translations for the rest.", file=sys.stderr)
                        break
                    for k, v in res.items():
                        if v:
                            explained[idxs[k]] = v
                            got += 1
            else:
                print("logtalk: --ai but no AI backend found "
                      "(run `logtalk --setup-ai`, or set "
                      "LOGTALK_AI_URL/KEY/MODEL)",
                      file=sys.stderr)

    colored = sys.stdout.isatty() or force_color
    if not only_summary:
        first = True
        for line, e in zip(raw_list, explained):
            if not first and show_source:
                print()
            first = False
            if show_source:
                print((f"\x1b[90m{line.strip()}\x1b[0m" if colored
                       else line.strip()))
            # drop a redundant "prog:" lead-in when it just repeats the
            # program the raw line already named
            pm = SYSLOG_PREFIX.search(line)
            prog = fields(line).get("comm") or (pm.group(1) if pm else "")
            if prog and e.startswith(prog + ": "):
                e = e[len(prog) + 2:]
            arrow = "  → "
            if colored:
                e = re.sub(r"\*\*(.+?)\*\*",
                           lambda m: "\x1b[1;33m" + m.group(1) + "\x1b[0;33m", e)
                print(f"\x1b[33m{arrow}{e}\x1b[0m", flush=True)
            else:
                print(f"{arrow}{e.replace('**', '')}", flush=True)

    if not explained and not skipped:
        print("No log lines found in the input.", file=sys.stderr)
        return 1
    if want_summary and (explained or skipped):
        print()
        for p in summarize(explained, fsets, kinds, skipped):
            if not colored:
                p = p.replace('**', '')
            if p.startswith((" ", "tip:", "(")):
                print(p)
            else:
                print("## " + p)

    return 0


if __name__ == "__main__":
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)  # die quietly on | head
    sys.exit(main(sys.argv))
