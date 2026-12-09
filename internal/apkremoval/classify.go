package apkremoval

import "strings"

// FileKind is what a path is in the image's final file system.
type FileKind int

const (
	// FileUnknown is a path whose kind could not be established.
	FileUnknown FileKind = iota
	FileRegular
	FileSymlink
	FileDir
	FileOther
	FileMissing
)

// Files answers what the paths of the image are. Paths carry no leading
// slash, as the installed database writes them.
type Files interface {
	Kind(path string) FileKind
}

// Class is what a package holds, as far as its use can be observed.
type Class int

const (
	// ClassCode holds at least one file a process can execute or map as a
	// library, so a container that uses the package leaves a trace of it.
	ClassCode Class = iota
	// ClassData holds files or directories but nothing a process executes
	// or maps. Reading a data file leaves no trace, so "never observed in
	// use" says nothing about such a package.
	ClassData
	// ClassEmpty holds no file and no directory.
	ClassEmpty
)

// sbomDir is where Wolfi packages record their own bill of materials: one
// file per package, which says nothing about what the package is for.
const sbomDir = "var/lib/db/sbom"

// isSBOMFile reports whether a file is one of those records.
func isSBOMFile(p string) bool {
	return strings.HasPrefix(p, sbomDir+"/")
}

// isSBOMDir reports whether a directory is there only to hold them: the
// directory itself or one of its parents. A directory below it is not: no
// record lives there.
func isSBOMDir(p string) bool {
	return p == sbomDir || strings.HasPrefix(sbomDir+"/", p+"/")
}

// isSharedObjectName reports whether a base name is that of a shared object:
// it ends in ".so", or in ".so." followed by digits and dots only.
func isSharedObjectName(base string) bool {
	if strings.HasSuffix(base, ".so") {
		return len(base) > len(".so")
	}
	i := strings.LastIndex(base, ".so.")
	if i <= 0 {
		return false
	}
	rest := base[i+len(".so."):]
	if rest == "" {
		return false
	}
	for j := 0; j < len(rest); j++ {
		if c := rest[j]; (c < '0' || c > '9') && c != '.' {
			return false
		}
	}
	return true
}

// inProgramDir reports whether a path lies under a directory named bin, sbin
// or libexec.
func inProgramDir(p string) bool {
	parts := strings.Split(p, "/")
	for _, d := range parts[:len(parts)-1] {
		if d == "bin" || d == "sbin" || d == "libexec" {
			return true
		}
	}
	return false
}

// looksLikeCode reports whether the record of a file makes it a candidate
// for something a process executes or maps. An execute bit alone does not: a
// package may ship a document with one. Whether the path really is a regular
// file is for the image's file system to say.
func looksLikeCode(f File) bool {
	base := f.Path[strings.LastIndexByte(f.Path, '/')+1:]
	if isSharedObjectName(base) {
		return true
	}
	return f.Mode&0o111 != 0 && inProgramDir(f.Path)
}

// Classify says what a package holds. A file counts as code only when the
// image's file system confirms it is a regular file: the database records a
// symbolic link with every permission bit set, so a package of data and a
// few links would otherwise pass for one that can be executed. A package
// whose would-be code files cannot be confirmed is data, the class that is
// never removed.
func Classify(p Package, fs Files) Class {
	held := false
	for _, f := range p.Files {
		if isSBOMFile(f.Path) {
			continue
		}
		held = true
		if looksLikeCode(f) && fs != nil && fs.Kind(f.Path) == FileRegular {
			return ClassCode
		}
	}
	for _, d := range p.Dirs {
		if !isSBOMDir(d) {
			held = true
		}
	}
	if held {
		return ClassData
	}
	return ClassEmpty
}

// ProvidesShell reports whether a package provides the command sh.
func ProvidesShell(p Package) bool {
	for _, e := range p.Provides {
		if name, _, _, _ := constraintName(e); name == "cmd:sh" {
			return true
		}
	}
	return false
}

// HoldsShell reports whether a package is the image's shell: it provides the
// command sh or holds /bin/sh.
func HoldsShell(p Package) bool {
	if ProvidesShell(p) {
		return true
	}
	for _, f := range p.Files {
		if f.Path == "bin/sh" {
			return true
		}
	}
	return false
}
