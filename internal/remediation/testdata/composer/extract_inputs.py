"""Writes real_inputs.json: the versions, requirements and affected-version ranges of
the sample projects' composer.lock and composer.json files and of the
Packagist metadata that was saved with them.

usage: python3 -I extract_inputs.py <samples dir> > real_inputs.json
"""
import glob
import json
import sys

root = sys.argv[1]
vers, reqs, advs = set(), set(), set()
for f in sorted(glob.glob(root + '/src/*/composer.lock')):
    d = json.load(open(f))
    for k in ('packages', 'packages-dev'):
        for p in d.get(k, []):
            vers.add(p['version'])
            for s in ('require', 'require-dev', 'conflict', 'replace', 'provide'):
                reqs.update((p.get(s) or {}).values())
for f in sorted(glob.glob(root + '/src/*/composer.json')):
    d = json.load(open(f))
    for s in ('require', 'require-dev', 'conflict', 'replace', 'provide'):
        reqs.update((d.get(s) or {}).values())
for f in sorted(glob.glob(root + '/p2/*.json')):
    d = json.load(open(f))
    for a in d.get('security-advisories') or []:
        advs.add(a['affectedVersions'])
    for lst in d['packages'].values():
        v = None
        for p in lst:
            v = p.get('version', v)  # a minified list repeats the last value
            vers.add(v)
json.dump({'v': sorted(vers), 'c': sorted(reqs), 'a': sorted(advs)}, sys.stdout, indent=0, ensure_ascii=True)
print()
