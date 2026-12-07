package remediation

import "strings"

// composerSettleLeftToPerson settles, after an update that passed its checks,
// the packages the search for a target left to a person (whatever its reason;
// the packages left to a person since the plan are not) but that the update of
// the others took along: one the update removed from composer.lock, or moved to
// another version. Such a package is fixed by the pull request, by removal or
// by the move, when the scan of the original lock reported every vulnerability
// of the package at its version and the scan of the updated lock reports none
// of them for the package. When that cannot be shown the package stays as it
// was, with a person.
func composerSettleLeftToPerson(it *LanguageItem) {
	up, sc := it.Update, it.SourceCheck
	if it.Manager != ManagerComposer || up == nil || up.Composer == nil || sc == nil || !sc.Passed || sc.Truncated {
		return
	}
	for i := range it.Packages {
		p := &it.Packages[i]
		if p.Ecosystem != typeComposerVendor || p.Action != ActionManual || !composerPlannedPackage(*p) || !p.searchLeft || len(p.CVEs) == 0 {
			continue
		}
		var moved *ComposerPackageChange
		for j := range up.Composer.Others {
			o := &up.Composer.Others[j]
			if strings.EqualFold(o.Name, p.Name) && o.From != "" && sameComposerVersion(o.From, p.Installed) {
				moved = o
				break
			}
		}
		if moved == nil || !composerGoneAfter(sc, p) {
			continue
		}
		p.Action, p.Reason, p.Detail, p.searchLeft = ActionUpdate, ReasonUpdateVerified, "", false
		if moved.To == "" {
			p.Removed, p.AdoptedVersion = true, ""
		} else {
			p.AdoptedVersion = moved.To
		}
	}
}

// composerGoneAfter reports whether every vulnerability of the package is in
// what the scan of the original lock found for it at its version and resolved
// by the update, and none of the package's vulnerabilities is found after.
func composerGoneAfter(sc *SourceCheck, p *LanguagePackage) bool {
	for _, c := range p.CVEs {
		resolved := false
		for _, v := range sc.Resolved {
			if strings.EqualFold(v.Package, p.Name) && sameComposerVersion(v.Version, p.Installed) && v.VulnID == c.VulnID {
				resolved = true
				break
			}
		}
		if !resolved {
			return false
		}
		for _, list := range [][]SourceVuln{sc.Remaining, sc.Introduced} {
			for _, v := range list {
				if strings.EqualFold(v.Package, p.Name) && v.VulnID == c.VulnID {
					return false
				}
			}
		}
	}
	return true
}
