![banner](https://raw.githubusercontent.com/0hex01/terminal9/main/.github/banner2.svg)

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

DENIED / AUDIT / ALLOWED (complain-mode) results; file operations (open, exec, mmap, mkdir, unlink, rename, link, locks, mknod), mounts, capabilities (with plain-English descriptions of each CAP_*), unix/network sockets, D-Bus, ptrace, signals, and profile load/replace/remove policy events. Finishes with a grouped summary: result counts, programs involved, most-touched targets, and a tip about `aa-logprof`.

Only `python3` is required. Reading the journal/dmesg/audit.log may need sudo depending on your system.

<div align="center">
<pre>
  +-+-+-+-+-+-+-+-+ +-+-+-+-+-+-+
© |M|I|C|H|A|E|L| |M|c|C|L|U|R|E|
  +-+-+-+-+-+-+-+-+ +-+-+-+-+-+-+
</pre>
</div>

![banner](https://raw.githubusercontent.com/0hex01/terminal9/main/.github/banner2.svg)
