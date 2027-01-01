#!/bin/bash
# aa-explain live demo — load a throwaway AppArmor profile, trigger real
# denials, and explain them. Needs root (profile load + kernel log read).
# Usage: sudo ./demo.sh
set -u

if [ "$(id -u)" -ne 0 ]; then
    echo "needs root: sudo ./demo.sh" >&2
    exit 1
fi

PROFILE=/tmp/aa_demo.profile
AA_EXPLAIN="$(dirname "$0")/aa-explain"
command -v aa-explain >/dev/null && AA_EXPLAIN=aa-explain

# A profile that lets cat/bash start and touch ordinary files
# (abstractions/base) but denies anything outside it — like /etc/shadow.
cat > "$PROFILE" <<'EOF'
#include <tunables/global>
profile aa_demo /usr/bin/{cat,bash} {
  #include <abstractions/base>
}
EOF

echo "== loading demo profile 'aa_demo' (confines cat and bash)"
apparmor_parser -r "$PROFILE"

echo "== triggering real denials under the profile"
echo "   (these commands are EXPECTED to fail — that's the demo)"
aa-exec -p aa_demo -- cat /etc/shadow        2>&1 | sed 's/^/   /'
aa-exec -p aa_demo -- cat /root/.bash_history 2>&1 | sed 's/^/   /'
aa-exec -p aa_demo -- bash -c 'cat /etc/passwd >/dev/null && echo "   /etc/passwd: allowed" ; cat /etc/shadow' 2>&1 | sed 's/^/   /'

sleep 0.5
echo
echo "== fresh kernel AppArmor messages, translated"
dmesg | grep -i 'apparmor="DENIED"' | tail -6 | "$AA_EXPLAIN"

echo
echo "== cleaning up: removing demo profile"
apparmor_parser -R "$PROFILE" && rm -f "$PROFILE" && echo "   done — nothing left loaded"
