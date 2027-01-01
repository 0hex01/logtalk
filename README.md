```text
                                   _       _       
  __ _  __ _        _____  ___ __ | | __ _(_)_ __  
 / _` |/ _` |_____ / _ \ \/ / '_ \| |/ _` | | '_ \ 
| (_| | (_| |_____|  __/>  <| |_) | | (_| | | | | |
 \__,_|\__,_|      \___/_/\_\ .__/|_|\__,_|_|_| |_|
                            |_|                    


 _           __  __ _    _             _   __  __     ___ _              
| |__ _  _  |  \/  (_)__| |_  __ _ ___| | |  \/  |__ / __| |_  _ _ _ ___ 
| '_ \ || | | |\/| | / _| ' \/ _` / -_) | | |\/| / _| (__| | || | '_/ -_)
|_.__/\_, | |_|  |_|_\__|_||_\__,_\___|_| |_|  |_\__|\___|_|\_,_|_| \___|
      |__/                                                               

```


![banner](.github/banner.svg)

# aa-explain

Translates AppArmor kernel log lines into plain English — what program tried to do what, and whether AppArmor blocked it.

## Usage

```bash
aa-explain                      # auto: journalctl -k → dmesg → audit.log
aa-explain --journal            # journalctl -k -b only
aa-explain --dmesg              # dmesg only
aa-explain --audit              # /var/log/audit/audit.log
aa-explain /path/to/some.log    # any file
dmesg | aa-explain              # pipe anything
aa-explain --raw                # translations only, no summary
aa-explain --summary            # summary only
```

## Example

In:

```
apparmor="DENIED" operation="open" profile="/usr/bin/firefox" name="/etc/shadow" comm="firefox" denied_mask="r"
```

Out:

```
**firefox** (running under the `/usr/bin/firefox` profile) tried to read `/etc/shadow` — AppArmor **blocked it**.
```

## What it understands

**AppArmor:** DENIED / AUDIT / ALLOWED (complain-mode) results; file operations (open, exec, mmap, mkdir, unlink, rename, link, locks, mknod, xattrs, chown/chmod, rlimits), mounts, block devices, capabilities (plain-English descriptions of each CAP_*), unix/network sockets, fd passing, POSIX mqueues, D-Bus, ptrace, signals, user namespaces, io_uring, and profile load/replace/remove policy events. The `info=` reason on exec failures is shown, and kernel `error=` codes are named (EACCES, EPERM, ...).

**SELinux:** `avc: denied` lines — what domain tried what on which type/class, and whether it was a real block or permissive-mode logging.

**seccomp:** `type=1326` kills — which syscall killed the process (execve, mount, bpf, ...) with a small syscall-name table.

Finishes with a grouped summary: per-LSM counts, results, programs involved, most-touched targets, and a tip about `aa-logprof`.

Only `python3` is required. Reading the journal/dmesg/audit.log may need sudo depending on your system.

<div align="center">
<pre>
  +-+-+-+-+-+-+-+-+ +-+-+-+-+-+-+
© |M|I|C|H|A|E|L| |M|c|C|L|U|R|E|
  +-+-+-+-+-+-+-+-+ +-+-+-+-+-+-+
</pre>
</div>

![banner](.github/banner.svg)
