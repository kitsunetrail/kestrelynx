package docker

import "testing"

func TestNoNetworkSetsNetworkModeNone(t *testing.T) {
	for _, c := range []struct {
		none bool
		want string
	}{{false, "bridge"}, {true, "none"}} {
		wc := &WorkClient{cfg: WorkConfig{NoNetwork: c.none}}
		body := wc.buildCreateBody("probe", gradleResources())
		if body.Host.NetworkMode != c.want {
			t.Errorf("NoNetwork %v: network mode %q, want %q", c.none, body.Host.NetworkMode, c.want)
		}
		// The check of the applied configuration notices a container that is
		// not on the network that was asked for.
		got := workInspect{}
		got.HostConfig.NetworkMode = "bridge"
		bad := verifyInspect(body, got)
		hasNet := false
		for _, b := range bad {
			hasNet = hasNet || b == "NetworkMode"
		}
		if hasNet != c.none {
			t.Errorf("NoNetwork %v: verifyInspect %v", c.none, bad)
		}
	}
}
