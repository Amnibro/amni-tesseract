#!/bin/sh
# Rebuild and run the Phase 1 tests. Helium's hc is not part of this tree.
#   HC=/path/to/hc HC_LIB=/path/to/helium/hc/lib tools/run-tests.sh
set -eu
cd "$(dirname "$0")/.."
HC="${HC:-hc}"
if [ -z "${HC_LIB:-}" ]; then
	echo "HC_LIB must point at helium's hc/lib" >&2
	exit 2
fi
export HC_LIB
fail=0
for t in tess_base_test tess_axes_test tess_net_test tess_sign_test tess_tamper_test; do
	echo "== $t =="
	"$HC" build "$t.amni" -o "/tmp/$t"
	"/tmp/$t" || fail=1
done
"$HC" build tess_watch.amni -o /tmp/tess_watch
if [ "$fail" -ne 0 ]; then
	echo "tests failed"
	exit 1
fi
echo "tests passed"
