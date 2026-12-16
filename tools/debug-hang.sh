#!/bin/bash
# Usage: debug-hang.sh <pid>. Dumps stacks, the uffd handler's state and the hung page's VMA flags.
B=$1
filt() { grep -vE '^\[New LWP|^Reading|^Downloading|^\[Thread debugging|^Using host'; }
gdb -p $B -batch -ex 'thread apply all bt 6' 2>&1 | filt | head -120
for th in $(gdb -p $B -batch -ex 'thread apply all bt 3' 2>/dev/null | awk '/^Thread /{t=$2} /uffd_internal::run /{print t}' | sort -u); do
  echo "--- handler thread $th"
  gdb -p $B -batch -ex "thread $th" -ex 'frame function vmm::uffd_internal::run' \
    -ex 'p deferred' -ex 'p fetcher' -ex 'p prefetch_cursor' -ex 'p *stats.ptr.pointer' 2>&1 | filt | cut -c1-4000 | head -100
done
A=$(gdb -p $B -batch -ex 'thread apply all bt 1' 2>/dev/null | grep -oE 'read_volatile<u64> \(src=0x[0-9a-f]+' | grep -oE '0x[0-9a-f]+' | head -1)
echo "--- hung addr $A; VMAs within 2 MiB"
python3 - "$B" "$A" <<'PY'
import sys,re
pid,a=sys.argv[1],int(sys.argv[2],16)
cur=None
for l in open(f"/proc/{pid}/smaps"):
    m=re.match(r"^([0-9a-f]+)-([0-9a-f]+) ",l)
    if m:
        lo,hi=int(m[1],16),int(m[2],16); cur=(hi>a-(2<<20) and lo<a+(2<<20)); 
        if cur: print(l.strip()[:80], "<-- HUNG PAGE" if lo<=a<hi else "")
    elif cur and l.startswith("VmFlags"): print("   ",l.strip())
PY
