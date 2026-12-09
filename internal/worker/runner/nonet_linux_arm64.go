//go:build linux && arm64

package runner

// The system call numbers and the architecture value of arm64.
const (
	nativeAuditArch    = 0xc00000b7
	sysSocket          = 198
	sysSeccomp         = 277
	sysIOUringSetup    = 425
	sysIOUringEnter    = 426
	sysIOUringRegister = 427
)
