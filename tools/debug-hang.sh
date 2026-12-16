#!/bin/bash
# Usage: debug-hang.sh <pid>. Dumps the uffd handler's state and the hung page's VMA flags.
B=$1
filt() { grep -vE '^\[New LWP|^Reading|^Downloading|^\[Thread debugging|^Using host|^warning:|auto-load|^of file|^Use .info'; }
gdb -p $B -batch -ex 'set print pretty off' -ex 'set print elements 400' \
  -ex 'thread apply all -s -q frame apply all -s -q p deferred' \
  -ex 'thread apply all -s -q frame apply all -s -q p fetcher' \
  -ex 'thread apply all -s -q frame apply all -s -q p *stats.ptr.pointer' \
  -ex 'thread apply all -s -q frame apply all -s -q p/x mem + pg*4096' \
  -ex 'thread apply all -s -q frame apply all -s -q p pg' 2>&1 | filt | cut -c1-5000 | head -150
A=$(gdb -p $B -batch -ex 'thread apply all -s -q frame apply all -s -q p/x mem + pg*4096' 2>/dev/null | grep -oE '= 0x[0-9a-f]+' | head -1 | cut -c3-)
echo "--- hung addr $A; VMAs within 2 MiB"
[ -n "$A" ] && python3 - "$B" "$A" <<'PY'
import sys,re
pid,a=sys.argv[1],int(sys.argv[2],16)
cur=None
for l in open(f"/proc/{pid}/smaps"):
    m=re.match(r"^([0-9a-f]+)-([0-9a-f]+) ",l)
    if m:
        lo,hi=int(m[1],16),int(m[2],16); cur=(hi>a-(2<<20) and lo<a+(2<<20))
        if cur: print(l.strip()[:80], "<-- HUNG PAGE" if lo<=a<hi else "")
    elif cur and l.startswith("VmFlags"): print("   ",l.strip())
PY
