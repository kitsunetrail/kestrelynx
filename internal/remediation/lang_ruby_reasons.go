package remediation

// Reasons of the Ruby (Bundler) part.
const (
	// ReasonRubyBundledGem: the gem comes with Ruby itself (a default gem,
	// or a bundled gem in the gem directory of the Ruby install), so
	// updating Gemfile.lock does not change it.
	ReasonRubyBundledGem Reason = "ruby_bundled_gem"
	// ReasonGemLocationUnknown: the place the gem was found at does not say
	// whether Gemfile.lock manages it.
	ReasonGemLocationUnknown Reason = "gem_location_unknown"
	// ReasonGemFixInOtherSeries: no version of the gem in the series of the
	// installed one, among those the automatic update can use (its
	// platforms, the Ruby and RubyGems versions), clears the vulnerabilities,
	// but a version in a later series does.
	ReasonGemFixInOtherSeries Reason = "gem_fix_in_other_series"
	// ReasonGemFixNotFound: no version of the gem in the range searched
	// clears the vulnerabilities.
	ReasonGemFixNotFound Reason = "gem_fix_not_found"
	// ReasonGemFixSearchIncomplete: the search for a fixed version could not
	// be finished (the limits of the search, a check that could not be
	// read, a check of the installed version that did not show the
	// vulnerabilities).
	ReasonGemFixSearchIncomplete Reason = "gem_fix_search_incomplete"
	// ReasonGemReleaseUnverifiable: a distribution of a gem cannot be
	// checked against rubygems.org (it has no publication time, or the
	// index does not list it).
	ReasonGemReleaseUnverifiable Reason = "gem_release_unverifiable"
	// ReasonRubyRuntimeUnavailable: there is no work image for the Ruby
	// series of the project.
	ReasonRubyRuntimeUnavailable Reason = "ruby_runtime_unavailable"
)
