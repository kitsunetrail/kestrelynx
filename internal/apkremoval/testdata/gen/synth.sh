#!/usr/bin/env bash
# synth.sh — writes the synthetic cases. Each is a small installed database the
# real apk accepts, built to exercise one rule of the selection.
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
gen() { python3 "$here/gen/synth.py" "$here/cases/$1" "${@:2}"; }
gen s-data-other-root 'A,B' 'A|D=V,T|F=usr/bin:a:755' 'V|F=usr/lib:libv.so.1:755' 'B|D=T|F=usr/bin:b:755' 'T|F=usr/share/t:data:644'
gen s-data-chain 'A,B' 'A|D=T|F=usr/bin:a:755' 'T|D=V|F=usr/share/t:data:644' 'V|F=usr/lib:libv.so.1:755' 'B|D=W|F=usr/bin:b:755' 'W|F=usr/lib:libw.so.1:755'
gen s-keep-data 'A' 'A|D=V,T|F=usr/bin:a:755' 'V|F=usr/lib:libv.so.1:755' 'T|F=usr/share/t:data:644'
gen s-in-use-dep 'A' 'A|D=L|F=usr/bin:a:755' 'L|F=usr/lib:libl.so.1:755'
gen s-shared-dep 'A,B,C' 'A|D=L|F=usr/bin:a:755' 'B|D=L|F=usr/bin:b:755' 'C|F=usr/bin:c:755' 'L|F=usr/lib:libl.so.1:755'
gen s-held-root 'A,B' 'A|D=B|F=usr/bin:a:755' 'B|F=usr/bin:b:755'
gen s-install-if 'A,B' 'A|F=usr/bin:a:755' 'B|F=usr/bin:b:755' 'Q|i=A,B|F=usr/bin:q:755'
gen s-install-if-follows 'A,B' 'A|D=V|F=usr/bin:a:755' 'V|F=usr/lib:libv.so.1:755' 'B|F=usr/bin:b:755' 'Q|i=A,B|F=usr/bin:q:755'
gen s-install-if-in-use 'A,B' 'A|D=V|F=usr/bin:a:755' 'V|F=usr/lib:libv.so.1:755' 'B|F=usr/bin:b:755' 'Q|i=A,B|F=usr/bin:q:755'
gen s-multi-provider 'A,V,P' 'A|D=feature|F=usr/bin:a:755' 'V|p=feature|F=usr/bin:v:755' 'P|p=feature|F=usr/bin:p:755'
gen s-virtual '.build-deps,B' '.build-deps|D=X' 'X|F=usr/bin:x:755' 'B|F=usr/bin:b:755'
gen s-pinned 'A=1-r0,B' 'A|D=V|F=usr/bin:a:755' 'V|F=usr/lib:libv.so.1:755' 'B|F=usr/bin:b:755'
gen s-provided-root 'cmd:a,B' 'A|p=cmd:a=1-r0|D=V|F=usr/bin:a:755' 'V|F=usr/lib:libv.so.1:755' 'B|F=usr/bin:b:755'
gen s-kept-by-operator 'A,B' 'A|D=V|F=usr/bin:a:755' 'V|F=usr/lib:libv.so.1:755' 'B|D=W|F=usr/bin:b:755' 'W|F=usr/lib:libw.so.1:755'
gen s-unavailable 'A,B' 'A|D=V|F=usr/bin:a:755' 'V|F=usr/lib:libv.so.1:755' 'B|D=W|F=usr/bin:b:755' 'W|F=usr/lib:libw.so.1:755'
gen s-shell 'sh,A' 'sh|p=cmd:sh=1-r0|D=V|F=bin:sh:755' 'V|F=usr/lib:libv.so.1:755' 'A|D=W|F=usr/bin:a:755' 'W|F=usr/lib:libw.so.1:755'
gen s-data-target 'A' 'A|D=T|F=usr/bin:a:755' 'T|F=usr/share/t:data:644'
gen s-doc-only 'A' 'A|D=D,V|F=usr/bin:a:755' 'V|F=usr/lib:libv.so.1:755' 'D|F=usr/share/doc/d:README.md:755'
gen s-meta 'M,B' 'M|D=A' 'A|D=V|F=usr/bin:a:755' 'V|F=usr/lib:libv.so.1:755' 'B|F=usr/bin:b:755'
gen s-dir-only 'A' 'A|D=V,E|F=usr/bin:a:755' 'V|F=usr/lib:libv.so.1:755' 'E|F=var/empty::'
gen s-two-blocked 'A,B' 'A|D=X,Y|F=usr/bin:a:755' 'X|F=usr/lib:libx.so.1:755' 'Y|F=usr/lib:liby.so.1:755' 'B|D=W|F=usr/bin:b:755' 'W|F=usr/lib:libw.so.1:755'
gen s-install-if-two-roots 'A,B,C' 'A|D=V|F=usr/bin:a:755' 'V|F=usr/lib:libv.so.1:755' 'B|F=usr/bin:b:755' 'Q|i=A,B|F=usr/bin:q:755' 'C|D=W|F=usr/bin:c:755' 'W|F=usr/lib:libw.so.1:755'
gen s-install-if-dependency 'A,C' 'A|D=V|F=usr/bin:a:755' 'V|F=usr/lib:libv.so.1:755' 'Q|i=A|D=L|F=usr/bin:q:755' 'L|F=usr/lib:libl.so.1:755' 'C|D=W|F=usr/bin:c:755' 'W|F=usr/lib:libw.so.1:755'
gen s-ambiguous-elsewhere 'A,B,P1,P2' 'A|D=T,feature|F=usr/bin:a:755' 'T|D=V|F=usr/share/t:data:644' 'V|F=usr/lib:libv.so.1:755' 'P1|p=feature|F=usr/bin:p1:755' 'P2|p=feature|F=usr/bin:p2:755' 'B|D=W|F=usr/bin:b:755' 'W|F=usr/lib:libw.so.1:755'
gen s-cycle 'A,B' 'A|D=X|F=usr/bin:a:755' 'X|D=Y|F=usr/lib:libx.so.1:755' 'Y|D=X|F=usr/lib:liby.so.1:755' 'B|F=usr/bin:b:755'
gen s-keep-dependent-data 'A' 'A|D=V,T1,T2|F=usr/bin:a:755' 'V|F=usr/lib:libv.so.1:755' 'T1|D=T2|F=usr/share/t1:data:644' 'T2|F=usr/share/t2:data:644'
gen s-install-if-chain 'A,C' 'A|D=V|F=usr/bin:a:755' 'V|F=usr/lib:libv.so.1:755' 'Q|i=A|F=usr/bin:q:755' 'X|i=Q|F=usr/bin:x:755' 'C|D=W|F=usr/bin:c:755' 'W|F=usr/lib:libw.so.1:755'
