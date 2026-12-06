package remediation

import (
	"bytes"
	"encoding/json"
	"fmt"
)

const (
	composerLockName     = "composer.lock"
	composerManifestName = "composer.json"
)

// composerJobKeys are the keys of the project's composer.json that the
// composer.json of a job takes over, with their values as they are: what
// decides which versions a resolution may pick. Everything else stays behind,
// repositories, scripts, extra and the rest of config among it, so that the
// work container reads Packagist alone and runs nothing of the project.
var composerJobKeys = []string{
	"name", "version", "require", "require-dev", "conflict", "replace", "provide",
	"minimum-stability", "prefer-stable",
}

// cjWrite writes a parsed JSON value again, compactly, with the members of
// an object in the order they were read. Nothing of the bytes the value was
// read from is copied: strings are written from their decoded form.
func cjWrite(b *bytes.Buffer, v *cjValue) error {
	switch v.Kind {
	case cjNull:
		b.WriteString("null")
	case cjBool:
		if v.Bool {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case cjNumber:
		b.WriteString(v.Num)
	case cjString:
		return cjWriteString(b, v.Str)
	case cjArray:
		b.WriteByte('[')
		for i, e := range v.Arr {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := cjWrite(b, e); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case cjObject:
		b.WriteByte('{')
		for i, m := range v.Obj {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := cjWriteString(b, m.Key); err != nil {
				return err
			}
			b.WriteByte(':')
			if err := cjWrite(b, m.Value); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	default:
		return fmt.Errorf("a value of an unknown kind")
	}
	return nil
}

// cjWriteString writes a string as a JSON string.
func cjWriteString(b *bytes.Buffer, s string) error {
	var q bytes.Buffer
	enc := json.NewEncoder(&q)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(s); err != nil {
		return err
	}
	b.Write(bytes.TrimRight(q.Bytes(), "\n"))
	return nil
}

// composerJobManifest writes the composer.json a work container resolves
// with. It holds the keys of composerJobKeys the project's composer.json has,
// and a config of its own: the PHP version the plan decided on as
// config.platform.php, so that the PHP of the work image decides nothing, and
// the cooldown period of the project in seconds when it sets one. A setting
// of the project that loosens what Composer withholds is not taken over.
func composerJobManifest(man *composerManifest, php string, cooldownSeconds int64) ([]byte, error) {
	if v, ok := parseComposerVersion(php); !ok || !v.plain() {
		return nil, fmt.Errorf("the PHP version %q is not a version number", clip(php, 40))
	}
	if cooldownSeconds < 0 || cooldownSeconds > maxComposerCooldownSeconds {
		return nil, fmt.Errorf("the cooldown period of %d seconds is outside what is taken", cooldownSeconds)
	}
	var b bytes.Buffer
	b.WriteByte('{')
	for _, key := range composerJobKeys {
		v := man.Raw.get(key)
		if v == nil {
			continue
		}
		if err := cjWriteString(&b, key); err != nil {
			return nil, err
		}
		b.WriteByte(':')
		if err := cjWrite(&b, v); err != nil {
			return nil, err
		}
		b.WriteByte(',')
	}
	b.WriteString(`"config":{"platform":{"php":`)
	if err := cjWriteString(&b, php); err != nil {
		return nil, err
	}
	b.WriteByte('}')
	if cooldownSeconds > 0 {
		fmt.Fprintf(&b, `,"policy":{"cooldown":{"period":%d}}`, cooldownSeconds)
	}
	b.WriteString("}}\n")
	return b.Bytes(), nil
}

// composerScanned is a package of a lock that the scan of the lock has to
// list: its name and its version as the lock writes it.
type composerScanned struct{ Name, Version string }

// composerScanLock writes the lockfile that is scanned in place of a
// composer.lock: the names and versions of its packages, in their two
// sections, and nothing else of it. A package at a branch or at another
// development version is left out: the scanner cannot compare such a version,
// warns and reports nothing for it. It returns the packages it wrote.
func composerScanLock(l *composerLock) ([]byte, []composerScanned, error) {
	type pkg struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	out := struct {
		Packages    []pkg `json:"packages"`
		PackagesDev []pkg `json:"packages-dev"`
	}{Packages: []pkg{}, PackagesDev: []pkg{}}
	var listed []composerScanned
	for _, p := range l.Packages {
		v, ok := parseComposerVersion(p.Version)
		if !ok {
			return nil, nil, fmt.Errorf("%s is at %q, which is not a version", p.Name, clip(p.Version, 40))
		}
		if v.devBranch() || v.stability() == "dev" {
			continue
		}
		if p.Dev {
			out.PackagesDev = append(out.PackagesDev, pkg{p.Name, p.Version})
		} else {
			out.Packages = append(out.Packages, pkg{p.Name, p.Version})
		}
		listed = append(listed, composerScanned{p.Name, p.Version})
	}
	data, err := json.Marshal(out)
	if err != nil {
		return nil, nil, err
	}
	return data, listed, nil
}
