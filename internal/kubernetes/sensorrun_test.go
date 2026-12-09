package kubernetes

import "testing"

func TestSensorRunOf(t *testing.T) {
	const id = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	pod := func(mod func(*podRaw)) podRaw {
		var p podRaw
		p.Metadata.UID = "pod-uid"
		p.Status.ContainerStatuses = []containerStatus{{Name: "sensor", ContainerID: "containerd://" + id, State: containerState{Running: &runningState{StartedAt: "2026-12-09T12:00:00Z"}}}}
		if mod != nil {
			mod(&p)
		}
		return p
	}
	if run, ok := sensorRunOf(pod(nil)); !ok || run.PodUID != "pod-uid" || run.ContainerID != id {
		t.Fatalf("a running Sensor: %+v %v", run, ok)
	}
	deleting := "2026-12-09T12:01:00Z"
	cases := map[string]func(*podRaw){
		"a Pod being deleted":             func(p *podRaw) { p.Metadata.DeletionTimestamp = &deleting },
		"a container that is not running": func(p *podRaw) { p.Status.ContainerStatuses[0].State.Running = nil },
		"no container status":             func(p *podRaw) { p.Status.ContainerStatuses = nil },
		"two containers": func(p *podRaw) {
			p.Status.ContainerStatuses = append(p.Status.ContainerStatuses, p.Status.ContainerStatuses[0])
		},
		"another runtime": func(p *podRaw) { p.Status.ContainerStatuses[0].ContainerID = "cri-o://" + id },
		"no container ID": func(p *podRaw) { p.Status.ContainerStatuses[0].ContainerID = "" },
	}
	for name, mod := range cases {
		if run, ok := sensorRunOf(pod(mod)); ok {
			t.Errorf("%s: counted as a running Sensor: %+v", name, run)
		}
	}
}
