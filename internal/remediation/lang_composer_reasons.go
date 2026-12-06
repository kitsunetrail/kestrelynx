package remediation

// Reasons of the PHP (Composer) part.
const (
	// ReasonComposerLockOutOfDate: composer.lock was not written from the
	// composer.json beside it (its content-hash is of another composer.json,
	// or the PHP version it records is not the one composer.json sets).
	ReasonComposerLockOutOfDate Reason = "composer_lock_out_of_date"
	// ReasonComposerLockUnverifiable: whether composer.lock was written from
	// the composer.json beside it cannot be told (composer.json holds a value
	// whose form in the content-hash depends on where it was computed).
	ReasonComposerLockUnverifiable Reason = "composer_lock_unverifiable"
	// ReasonComposerVendorInRepository: the code of the dependencies is
	// committed to the repository, so updating composer.lock alone does not
	// change what an image is built with.
	ReasonComposerVendorInRepository Reason = "composer_vendor_in_repository"
	// ReasonComposerInstallLocationUnknown: an installer plugin decides where
	// the package is put, so whether its code is committed cannot be told.
	ReasonComposerInstallLocationUnknown Reason = "composer_install_location_unknown"
	// ReasonComposerPackageNotFromPackagist: the lock entry of the package is
	// not the release Packagist lists under that name and version.
	ReasonComposerPackageNotFromPackagist Reason = "composer_package_not_from_packagist"
	// ReasonComposerReleaseUnverifiable: a lock entry points at the release
	// Packagist lists but declares other dependencies than it, or Packagist
	// could not be asked about it.
	ReasonComposerReleaseUnverifiable Reason = "composer_release_unverifiable"
	// ReasonComposerFixOutsideRequirement: the fixed version is outside what
	// composer.json requires of the package.
	ReasonComposerFixOutsideRequirement Reason = "composer_fix_outside_requirement"
	// ReasonComposerFixConflictsWithPackage: the fixed version cannot be
	// installed together with the version of another package the lock holds.
	ReasonComposerFixConflictsWithPackage Reason = "composer_fix_conflicts_with_package"
	// ReasonComposerFixPHPUnsatisfied: the PHP version of the project does
	// not meet what the fixed version requires of PHP.
	ReasonComposerFixPHPUnsatisfied Reason = "composer_fix_php_unsatisfied"
	// ReasonComposerFixInOtherSeries: no version in the series of the
	// installed one, among those the automatic update can use, is fixed, but
	// a version of a later series is.
	ReasonComposerFixInOtherSeries Reason = "composer_fix_in_other_series"
	// ReasonComposerFixNotFound: no version among those searched is fixed.
	ReasonComposerFixNotFound Reason = "composer_fix_not_found"
	// ReasonComposerFixSearchIncomplete: the search for a fixed version could
	// not be finished.
	ReasonComposerFixSearchIncomplete Reason = "composer_fix_search_incomplete"
	// ReasonComposerPolicyUnsupported: composer.json sets a dependency policy
	// stricter than Composer's default that the update does not reproduce.
	ReasonComposerPolicyUnsupported Reason = "composer_policy_unsupported"
	// ReasonComposerPluginChangesDependencies: a plugin merges the
	// requirements of other files into the project's, so composer.json alone
	// does not say what is resolved.
	ReasonComposerPluginChangesDependencies Reason = "composer_plugin_changes_dependencies"
	// ReasonComposerPluginAdded: the update brings in a Composer plugin that
	// config.allow-plugins neither allows nor forbids by its name.
	ReasonComposerPluginAdded Reason = "composer_plugin_added"
	// ReasonComposerPlatformUnsupported: config.platform of composer.json, or
	// platform-overrides of composer.lock, sets more than the PHP version.
	ReasonComposerPlatformUnsupported Reason = "composer_platform_unsupported"
	// ReasonPHPVersionUnknown: the PHP version of the project is set neither
	// by composer.json nor by composer.lock, and the running images do not
	// tell it.
	ReasonPHPVersionUnknown Reason = "php_version_unknown"
	// ReasonPHPVersionMismatch: the PHP version of the project does not meet
	// what composer.json or a package of composer.lock requires of PHP.
	ReasonPHPVersionMismatch Reason = "php_version_mismatch"
	// ReasonComposerRuntimeUnavailable: no Composer image of the runtime
	// table has been run on the platform of the jobs.
	ReasonComposerRuntimeUnavailable Reason = "composer_runtime_unavailable"
)
