#!/bin/sh
# Audit-only shadow demo. It creates a fixture, signs it into atex, tampers
# one file, and opens a connection from a binary under /tmp. It does not
# change sysctl, install a unit, or kill the planted process.
set -eu
cd "$(dirname "$0")/.."
PATH="${HOME}/.local/bin:${PATH}"
TESS="${TESS:-/tmp/tess_watch}"
LOAD="${LOAD:-/tmp/tess-load}"
OBJ="${OBJ:-/tmp/tess_observe.bpf.o}"
DEMO="${DEMO:-/tmp/tess-shadow-demo}"
PORT=4444

rm -rf "$DEMO" /tmp/tess-plant
mkdir -p "$DEMO/fix/kernel" "$DEMO/fix/boot" "$DEMO/fix/bin" "$DEMO/fix/config" "$DEMO/state"

printf 'kernel-image-v1\n' > "$DEMO/fix/kernel/vmlinuz"
printf 'set timeout=1\n' > "$DEMO/fix/boot/grub.cfg"
printf 'echo tool\n' > "$DEMO/fix/bin/tool"
printf 'name=demo\n' > "$DEMO/fix/config/app.conf"

echo "=== baseline ==="
"$TESS" baseline --state "$DEMO/state" --root "$DEMO/fix" --host

echo "=== check before tamper ==="
"$TESS" check --state "$DEMO/state" --root "$DEMO/fix" --host

echo "=== plant an in-place edit ==="
printf 'echo tampered\n' >> "$DEMO/fix/bin/tool"
echo "planted file is still readable:"
cat "$DEMO/fix/bin/tool"

echo "=== check after tamper ==="
"$TESS" check --state "$DEMO/state" --root "$DEMO/fix" --host

echo "=== four-axis audit ==="
cat > "$DEMO/events.txt" << 'EOF'
0 0 3 1 2 0 1 0 0 0
1 1 1 0 0 0 0 0 0 0
1 1 1 0 0 0 0 20 0 0
EOF
"$TESS" audit --events "$DEMO/events.txt"

echo "=== network watch ==="
python3 -c 'import socket; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", 4444)); s.listen(1); c, _ = s.accept(); c.recv(16); c.close()' &
LIST=$!
sleep 0.2
cp -L /usr/bin/python3 /tmp/tess-plant
/tmp/tess-plant -c 'import socket,time; s=socket.create_connection(("127.0.0.1", 4444)); time.sleep(3); s.send(b"x"); s.close()' &
PLANT=$!
sleep 0.4
"$TESS" net
rc=0
wait "$PLANT" || rc=$?
wait "$LIST" || true
echo "planted connector exit=$rc"

if [ -x "$LOAD" ] && [ -f "$OBJ" ]; then
	echo "=== observe-only bpf ==="
	sudo -n "$LOAD" --obj "$OBJ" --inodes "$DEMO/state/inodes.txt" --seconds 2 > "$DEMO/bpf.txt" 2>&1 &
	LP=$!
	sleep 0.4
	/bin/ls "$DEMO" >/dev/null
	/tmp/tess-plant -c 'import socket; s=socket.socket(); s.settimeout(0.2)
try:
    s.connect(("203.0.113.10", 4444))
except Exception:
    pass
' || true
	wait "$LP" || true
	cat "$DEMO/bpf.txt"
fi

echo "=== host knobs unchanged ==="
echo "io_uring_disabled=$(cat /proc/sys/kernel/io_uring_disabled)"
echo "unprivileged_bpf_disabled=$(cat /proc/sys/kernel/unprivileged_bpf_disabled)"
echo "shadow demo finished blocked=0"
