//go:build linux && amd64

package runner

// The system call numbers and the architecture value of amd64.
const (
	nativeAuditArch    = 0xc000003e
	sysSocket          = 41
	sysSeccomp         = 317
	sysIOUringSetup    = 425
	sysIOUringEnter    = 426
	sysIOUringRegister = 427
)
