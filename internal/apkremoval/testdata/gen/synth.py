#!/usr/bin/env python3
"""synth.py OUTDIR WORLD PACKAGE... — writes a synthetic installed database and
world file that the real apk accepts. WORLD is a comma-separated list of world
lines. A PACKAGE is name[|D=a,b][|p=x,y][|i=a,b][|F=dir:file:mode,...]; an
empty file name in F records the directory alone."""
import sys, os, hashlib, base64
def stanza(spec):
    parts = spec.split('|'); name = parts[0]
    d = {k: v for k, v in (p.split('=', 1) for p in parts[1:])}
    c = 'Q1' + base64.b64encode(hashlib.sha1(name.encode()).digest()).decode()
    out = [f'C:{c}', f'P:{name}', 'V:1-r0', 'A:x86_64', 'S:1', 'I:1', f'T:{name}', 'U:https://example.invalid', 'L:MIT', f'o:{name}', 'm:x', 't:1700000000', 'c:0000000000000000000000000000000000000000']
    if 'D' in d: out.append('D:' + ' '.join(d['D'].split(',')))
    if 'p' in d: out.append('p:' + ' '.join(d['p'].split(',')))
    if 'i' in d: out.append('i:' + ' '.join(d['i'].split(',')))
    if 'F' in d:
        for ent in d['F'].split(','):
            dr, fn, mode = ent.split(':')
            out.append(f'F:{dr}')
            if fn:
                out.append(f'R:{fn}')
                if mode != '644': out.append(f'a:0:0:{mode}')
                out.append('Z:Q1' + base64.b64encode(hashlib.sha1((dr+fn).encode()).digest()).decode())
    return '\n'.join(out) + '\n'
out, world, *pkgs = sys.argv[1:]
os.makedirs(out, exist_ok=True)
open(out + '/installed', 'w').write('\n'.join(stanza(p) for p in pkgs) + '\n')
open(out + '/world', 'w').write('\n'.join(world.split(',')) + '\n')
open(out + '/kinds', 'w').close()
