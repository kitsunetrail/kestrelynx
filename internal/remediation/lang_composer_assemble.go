package remediation

import (
	"bytes"
	"fmt"
	"sort"
)

// cjSame reports whether two JSON values are the same value: objects by
// their members whatever the order, arrays element by element, strings by
// what they decode to, numbers by how they are written. With loose an empty array and an empty object are the
// same (PHP writes both from an empty array, so a file that went through it
// cannot tell them apart).
func cjSame(a, b *cjValue, loose bool) bool {
	if a == nil || b == nil {
		return a == b
	}
	if loose && cjEmptyContainer(a) && cjEmptyContainer(b) {
		return true
	}
	if a.Kind != b.Kind {
		return false
	}
	switch a.Kind {
	case cjNull:
		return true
	case cjBool:
		return a.Bool == b.Bool
	case cjNumber:
		// Numbers are the same only when written the same: two texts that a
		// floating-point reading rounds to one value are different numbers.
		return a.Num == b.Num
	case cjString:
		return a.Str == b.Str
	case cjArray:
		if len(a.Arr) != len(b.Arr) {
			return false
		}
		for i := range a.Arr {
			if !cjSame(a.Arr[i], b.Arr[i], loose) {
				return false
			}
		}
		return true
	case cjObject:
		if len(a.Obj) != len(b.Obj) {
			return false
		}
		// The parser refuses an object that has a key twice, so equal counts
		// and every member of one found in the other make them equal.
		other := make(map[string]*cjValue, len(b.Obj))
		for _, m := range b.Obj {
			other[m.Key] = m.Value
		}
		for _, m := range a.Obj {
			v, ok := other[m.Key]
			if !ok || !cjSame(m.Value, v, loose) {
				return false
			}
		}
		return true
	}
	return false
}

// cjEmptyContainer reports whether v is an array or an object of nothing.
func cjEmptyContainer(v *cjValue) bool {
	return (v.Kind == cjArray && len(v.Arr) == 0) || (v.Kind == cjObject && len(v.Obj) == 0)
}

// composerFreeLockKeys are the top-level keys of a lock a job returns whose
// values are not compared with the original's as they are: each has a rule of
// its own in assembleComposerLock, and the lock of the pull request takes
// none of them from the result but plugin-api-version and the entries.
var composerFreeLockKeys = map[string]bool{
	"_readme": true, "content-hash": true, "packages": true, "packages-dev": true,
	"plugin-api-version": true, "platform-overrides": true, "aliases": true,
}

// composerAssembly is the composer.lock of a pull request: the original file
// with the entries of the packages the update moved, and the
// plugin-api-version, taken from what the work container returned.
type composerAssembly struct {
	// Lock is the file and After it read again.
	Lock  []byte
	After *composerLock
	// Changed are the names at another version than before, Added those the
	// original does not hold and Removed those only it holds; each sorted.
	Changed, Added, Removed []string
}

// The indentation of a lock as Composer writes it: the entries of the two
// lists, and the bracket that closes a list.
const (
	composerEntryIndent = "\n        "
	composerListClose   = "\n    ]"
)

// assembleComposerLock makes the lock of a pull request from the original
// lock and the one a work container returned, which is not trusted and is
// never used as it is.
//
// From the result come only the entries of the packages whose version is not
// the original's (the caller requires each to be what Packagist lists), the
// order and the section of the entries, and plugin-api-version, which has to
// be the original's or pluginAPI, the one the work image's Composer writes.
// Everything else is the original, byte for byte: the entries of the packages
// that stay at their version (Composer adds fields to those it resolved
// again), content-hash (which was checked against the project's
// composer.json; the result's is of the composer.json of the job),
// platform-overrides (the result has to hold php, the version the job was
// given, and nothing else) and the other keys, which the result has to hold
// with the same values.
//
// The files are cut at the byte ranges of values a strict parser found,
// never at guessed line breaks, and the assembled file is read again and
// compared with what it was assembled from.
func assembleComposerLock(orig []byte, before *composerLock, result []byte, php, pluginAPI string) (*composerAssembly, *updateFailure) {
	res, err := parseComposerLock(result)
	if err != nil {
		return nil, manualFailure(ReasonOutputFilesInvalid, "the updated composer.lock cannot be read: %v", clip(err.Error(), 300))
	}
	if res.PluginAPIVersion != before.PluginAPIVersion && res.PluginAPIVersion != pluginAPI {
		return nil, manualFailure(ReasonLockfileFormatChanged, "the updated composer.lock has plugin-api-version %s, neither the original's (%s) nor the one of the Composer the update ran with (%s)", clip(res.PluginAPIVersion, 20), before.PluginAPIVersion, pluginAPI)
	}
	if res.PlatformOverridesOther || res.PlatformOverridesPHP != php {
		return nil, manualFailure(ReasonLockfileFormatChanged, "the updated composer.lock does not have platform-overrides of php %s alone, which the update was run with", php)
	}
	if !res.AliasesEmpty {
		return nil, manualFailure(ReasonLockfileFormatChanged, "the updated composer.lock has aliases")
	}
	for _, m := range res.Raw.Obj {
		if composerFreeLockKeys[m.Key] {
			continue
		}
		was := before.Raw.get(m.Key)
		if was == nil {
			return nil, manualFailure(ReasonLockfileFormatChanged, "the update added the key %s to composer.lock", m.Key)
		}
		if !cjSame(was, m.Value, true) {
			return nil, manualFailure(ReasonLockfileFormatChanged, "the update changed %s of composer.lock", m.Key)
		}
	}
	for _, m := range before.Raw.Obj {
		if !composerFreeLockKeys[m.Key] && res.Raw.get(m.Key) == nil {
			return nil, manualFailure(ReasonLockfileFormatChanged, "the update dropped the key %s of composer.lock", m.Key)
		}
	}

	// Composer writes no version_normalized into a lock and reads one in
	// place of version when it is there, so none is taken, on any entry.
	for _, p := range res.Packages {
		if p.HasVersionNormalized {
			return nil, manualFailure(ReasonLockfileFormatChanged, "the updated composer.lock gives %s a version_normalized", p.Name)
		}
	}

	// The entries, by section in the order of the result. Composer writes
	// each section sorted by name.
	out := &composerAssembly{}
	type pick struct {
		raw  []byte // the bytes of the entry
		from *cjValue
		orig bool
	}
	picks := map[bool][]pick{}
	var last [2]string
	seen := map[string]bool{}
	for _, p := range res.Packages {
		i := 0
		if p.Dev {
			i = 1
		}
		if last[i] != "" && p.Name <= last[i] {
			return nil, manualFailure(ReasonLockfileFormatChanged, "the updated composer.lock does not list its packages in the order of their names (%s after %s)", p.Name, last[i])
		}
		last[i] = p.Name
		seen[p.Name] = true
		was := before.pkg(p.Name)
		switch {
		case was == nil:
			out.Added = append(out.Added, p.Name)
		case was.Version != p.Version:
			out.Changed = append(out.Changed, p.Name)
		case was.Dev != p.Dev:
			return nil, manualFailure(ReasonUnexplainedDiff, "the update moved %s between the packages installed without the development ones and the others, at the same version", p.Name)
		default:
			picks[p.Dev] = append(picks[p.Dev], pick{raw: orig[was.Raw.Start:was.Raw.End], from: was.Raw, orig: true})
			continue
		}
		picks[p.Dev] = append(picks[p.Dev], pick{raw: result[p.Raw.Start:p.Raw.End], from: p.Raw})
	}
	for _, p := range before.Packages {
		if !seen[p.Name] {
			out.Removed = append(out.Removed, p.Name)
		}
	}
	sort.Strings(out.Changed)
	sort.Strings(out.Added)
	sort.Strings(out.Removed)
	if len(out.Changed)+len(out.Added)+len(out.Removed) == 0 {
		f := manualFailure(ReasonTargetNotUpdated, "the update left the packages of composer.lock as they were")
		f.lockUnchanged = true
		return nil, f
	}

	// The replacements in the original: the value of plugin-api-version, and
	// each list whose entries are not the original's in the original's order.
	type cut struct {
		start, end int
		with       []byte
	}
	var cuts []cut
	pv := before.Raw.get("plugin-api-version")
	if res.PluginAPIVersion != before.PluginAPIVersion {
		var q bytes.Buffer
		if err := cjWriteString(&q, res.PluginAPIVersion); err != nil {
			return nil, failedFailure(ReasonUpdateInputInvalid, "plugin-api-version could not be written: %v", err)
		}
		cuts = append(cuts, cut{pv.Start, pv.End, q.Bytes()})
	}
	for _, sec := range []struct {
		key string
		dev bool
	}{{"packages", false}, {"packages-dev", true}} {
		list := picks[sec.dev]
		was := before.Raw.get(sec.key)
		if was == nil || was.Kind != cjArray {
			if len(list) > 0 {
				return nil, manualFailure(ReasonLockfileFormatChanged, "the update put packages into %s, which the original composer.lock does not have as a list", sec.key)
			}
			continue
		}
		same := len(list) == len(was.Arr)
		for i := 0; same && i < len(list); i++ {
			same = list[i].orig && list[i].from == was.Arr[i]
		}
		if same {
			continue
		}
		var b bytes.Buffer
		b.WriteByte('[')
		for i, p := range list {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(composerEntryIndent)
			b.Write(p.raw)
		}
		if len(list) > 0 {
			b.WriteString(composerListClose)
		} else {
			b.WriteByte(']')
		}
		cuts = append(cuts, cut{was.Start, was.End, b.Bytes()})
	}
	sort.Slice(cuts, func(i, j int) bool { return cuts[i].start < cuts[j].start })
	var lock bytes.Buffer
	at := 0
	for _, c := range cuts {
		if c.start < at || c.end < c.start || c.end > len(orig) {
			return nil, failedFailure(ReasonUpdateInputInvalid, "the parts of composer.lock to replace overlap")
		}
		lock.Write(orig[at:c.start])
		lock.Write(c.with)
		at = c.end
	}
	lock.Write(orig[at:])
	out.Lock = lock.Bytes()

	// The assembled file, read again, has to be what it was assembled from.
	after, err := parseComposerLock(out.Lock)
	if err != nil {
		return nil, failedFailure(ReasonUpdateInputInvalid, "the assembled composer.lock cannot be read: %v", clip(err.Error(), 300))
	}
	mismatch := func(what string) *updateFailure {
		return failedFailure(ReasonUpdateInputInvalid, "the assembled composer.lock is not what it was assembled from (%s)", what)
	}
	if len(after.Raw.Obj) != len(before.Raw.Obj) {
		return nil, mismatch("its keys")
	}
	for i, m := range after.Raw.Obj {
		was := before.Raw.Obj[i]
		if m.Key != was.Key {
			return nil, mismatch("the order of its keys")
		}
		switch {
		case m.Key == "plugin-api-version":
			if m.Value.Kind != cjString || m.Value.Str != res.PluginAPIVersion {
				return nil, mismatch(m.Key)
			}
		case (m.Key == "packages" || m.Key == "packages-dev") && was.Value.Kind == cjArray:
			list := picks[m.Key == "packages-dev"]
			if m.Value.Kind != cjArray || len(m.Value.Arr) != len(list) {
				return nil, mismatch(m.Key)
			}
			for k, e := range m.Value.Arr {
				if !cjSame(e, list[k].from, false) {
					return nil, mismatch(fmt.Sprintf("entry %d of %s", k, m.Key))
				}
			}
		default:
			if !cjSame(m.Value, was.Value, false) {
				return nil, mismatch(m.Key)
			}
		}
	}
	out.After = after
	return out, nil
}
