package remediation

import (
	"errors"

	"github.com/kitsunetrail/kestrelynx/internal/apkremoval"
)

// ErrApkSeriesUnsupported is what an ApkSimulator returns for a series of apk
// no work image runs.
var ErrApkSeriesUnsupported = errors.New("no work image runs this series of apk")

// VerifyApkSimulation checks what apk printed against the selection: adding
// the kept packages changes nothing that is installed, and the deletion
// purges exactly the predicted packages, each once, and does nothing else.
func VerifyApkSimulation(res ApkSimulationResult, sel apkremoval.Selection) error {
	var add *apkremoval.Run
	if res.Add != nil {
		add = &apkremoval.Run{Stdout: res.Add.Stdout, Stderr: res.Add.Stderr, ExitCode: res.Add.ExitCode, Truncated: res.Add.Truncated}
	}
	del := apkremoval.Run{Stdout: res.Del.Stdout, Stderr: res.Del.Stderr, ExitCode: res.Del.ExitCode, Truncated: res.Del.Truncated}
	return apkremoval.VerifyRuns(add, del, sel)
}
