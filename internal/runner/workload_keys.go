package runner

import (
	"sort"
	"strings"

	"github.com/kitsunetrail/kestrelynx/internal/inventory"
)

// WorkloadKeyLog remembers, for this process only, which workload keys have
// been written to the log.
type WorkloadKeyLog struct {
	shown map[string]bool
}

// logWorkloadKeys writes the key of every running workload to the log, so the
// workload of a remediation mapping can be copied from there instead of being
// put together by hand. A key is written when the process first sees it and
// again when its workload comes back after a cycle without it. A workload whose
// key a mapping would not accept is left out.
func (r Runner) logWorkloadKeys(containers []inventory.Container) {
	w := r.WorkloadKeys
	if w == nil {
		return
	}
	if w.shown == nil {
		w.shown = map[string]bool{}
	}
	images := map[string]string{}
	for _, c := range containers {
		key := c.WorkloadKey()
		if !mappingAccepts(r.Environment.Kind, key) {
			continue
		}
		if _, seen := images[key]; !seen {
			images[key] = c.Image.Ref
		}
	}
	for key := range w.shown {
		if _, running := images[key]; !running {
			delete(w.shown, key)
		}
	}
	keys := make([]string, 0, len(images))
	for key := range images {
		if !w.shown[key] {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	for _, key := range keys {
		w.shown[key] = true
		r.log().Info("running workload", "workload", key, "image", images[key])
	}
}

// mappingAccepts reports whether key can be the workload of a remediation
// mapping in an environment of this kind.
func mappingAccepts(kind inventory.EnvironmentKind, key string) bool {
	if kind == inventory.KindKubernetes {
		_, err := inventory.ParseKubernetesWorkloadKey(key)
		return err == nil
	}
	if strings.HasPrefix(key, inventory.ContainerKeyPrefix) {
		_, err := inventory.ParseContainerKey(key)
		return err == nil
	}
	parts := strings.Split(key, "/")
	return len(parts) == 3 && parts[0] == string(inventory.WorkloadCompose) &&
		inventory.ValidComposeName(parts[1]) && inventory.ValidComposeName(parts[2])
}
