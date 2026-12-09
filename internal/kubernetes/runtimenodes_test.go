package kubernetes

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

var rtTarget = RuntimeTarget{Namespace: "kl", SensorDaemonSet: "sensor", RelayDaemonSet: "relay"}

const (
	dsPath    = "/apis/apps/v1/namespaces/kl/daemonsets/"
	podsPath  = "/api/v1/namespaces/kl/pods"
	sensorUID = "ds-sensor-uid"
	relayUID  = "ds-relay-uid"
)

func owner(kind, name, uid string, controller bool) []any {
	return []any{m{"apiVersion": "apps/v1", "kind": kind, "name": name, "uid": uid, "controller": controller}}
}

func rtPod(t *testing.T, name, uid, node, phase string, owners []any, ips ...string) []byte {
	md := m{"name": name, "uid": uid, "ownerReferences": owners}
	status := m{"phase": phase}
	var pips []any
	for _, ip := range ips {
		pips = append(pips, m{"ip": ip})
	}
	if pips != nil {
		status["podIPs"] = pips
	}
	return raw(t, m{"metadata": md, "spec": m{"nodeName": node}, "status": status})
}

func rtServer(t *testing.T, pods ...[]byte) (*fakeServer, *Client) {
	t.Helper()
	f := newFakeServer(t)
	f.on("/api/v1/nodes", ok(envelope("",
		raw(t, m{"metadata": m{"name": "b", "uid": "nb"}}),
		raw(t, m{"metadata": m{"name": "a", "uid": "na"}}),
		raw(t, m{"metadata": m{"name": "empty", "uid": "ne"}}))))
	f.on(dsPath+"sensor", ok(raw(t, m{"metadata": m{"name": "sensor", "uid": sensorUID}})))
	f.on(dsPath+"relay", ok(raw(t, m{"metadata": m{"name": "relay", "uid": relayUID}})))
	var items []json.RawMessage
	for _, p := range pods {
		items = append(items, json.RawMessage(p))
	}
	f.on(podsPath, ok(envelope("", items...)))
	return f, newTestClient(t, f.start(), []string{"other"})
}

func TestRuntimeNodes(t *testing.T) {
	sOwn := owner("DaemonSet", "sensor", sensorUID, true)
	rOwn := owner("DaemonSet", "relay", relayUID, true)
	_, c := rtServer(t,
		rtPod(t, "relay-a", "r-a", "a", "Running", rOwn, "10.0.0.1"),
		rtPod(t, "sensor-a", "s-a2", "a", "Running", sOwn),
		rtPod(t, "sensor-a-old", "s-a1", "a", "Running", sOwn),
		rtPod(t, "relay-b", "r-b", "b", "Running", rOwn, "fd00::1", "10.0.0.2", "bogus", "10.0.0.2"),
		rtPod(t, "sensor-b", "s-b", "b", "Pending", sOwn),
		rtPod(t, "stranger", "x", "unknown", "Running", rOwn, "10.0.0.9"),
		rtPod(t, "nonode", "y", "", "Running", rOwn, "10.0.0.9"),
	)
	got, err := c.RuntimeNodes(context.Background(), rtTarget)
	if err != nil {
		t.Fatal(err)
	}
	want := []RuntimeNode{
		{Name: "a", UID: "na", Relays: []RuntimePod{{Name: "relay-a", UID: "r-a", IPs: []string{"10.0.0.1"}}}, SensorPodUIDs: []string{"s-a1", "s-a2"}},
		{Name: "b", UID: "nb", Relays: []RuntimePod{{Name: "relay-b", UID: "r-b", IPs: []string{"fd00::1", "10.0.0.2"}}}, SensorPodUIDs: []string{"s-b"}},
		{Name: "empty", UID: "ne"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
}

func TestRuntimeNodesMembershipAndRelayFilter(t *testing.T) {
	rOwn := owner("DaemonSet", "relay", relayUID, true)
	deleting := raw(t, m{"metadata": m{"name": "del", "uid": "r-del", "deletionTimestamp": "2026-01-01T00:00:00Z", "ownerReferences": rOwn},
		"spec": m{"nodeName": "a"}, "status": m{"phase": "Running", "podIP": "10.0.0.5"}})
	sensorDeleting := raw(t, m{"metadata": m{"name": "sdel", "uid": "s-del", "deletionTimestamp": "2026-01-01T00:00:00Z", "ownerReferences": owner("DaemonSet", "sensor", sensorUID, true)},
		"spec": m{"nodeName": "a"}, "status": m{"phase": "Running"}})
	fallback := raw(t, m{"metadata": m{"name": "fb", "uid": "r-fb", "ownerReferences": rOwn},
		"spec": m{"nodeName": "b"}, "status": m{"phase": "Running", "podIP": "10.0.0.6"}})
	rsOwner := []any{m{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "relay", "uid": relayUID, "controller": true}}
	otherAPI := []any{m{"apiVersion": "example.com/v1", "kind": "DaemonSet", "name": "relay", "uid": relayUID, "controller": true}}
	_, c := rtServer(t,
		rtPod(t, "wrong-uid", "p1", "a", "Running", owner("DaemonSet", "relay", "someone-else", true), "10.0.0.1"),
		rtPod(t, "no-controller", "p2", "a", "Running", owner("DaemonSet", "relay", relayUID, false), "10.0.0.1"),
		rtPod(t, "replicaset", "p3", "a", "Running", rsOwner, "10.0.0.1"),
		rtPod(t, "other-api", "p3b", "a", "Running", otherAPI, "10.0.0.1"),
		rtPod(t, "wrong-name", "p3c", "a", "Running", owner("DaemonSet", "sensor", relayUID, true)),
		rtPod(t, "pending", "p4", "a", "Pending", rOwn, "10.0.0.1"),
		rtPod(t, "no-ip", "p5", "a", "Running", rOwn),
		rtPod(t, "bad-ip", "p6", "a", "Running", rOwn, "not-an-ip"),
		deleting, sensorDeleting, fallback,
	)
	got, err := c.RuntimeNodes(context.Background(), rtTarget)
	if err != nil {
		t.Fatal(err)
	}
	if len(got[0].Relays) != 0 || !reflect.DeepEqual(got[0].SensorPodUIDs, []string{"s-del"}) {
		t.Errorf("node a = %+v", got[0])
	}
	wantB := []RuntimePod{{Name: "fb", UID: "r-fb", IPs: []string{"10.0.0.6"}}}
	if !reflect.DeepEqual(got[1].Relays, wantB) || len(got[1].SensorPodUIDs) != 0 {
		t.Errorf("node b = %+v (podIP fallback)", got[1])
	}
}

func TestRuntimeNodesRequestsAndPaging(t *testing.T) {
	rOwn := owner("DaemonSet", "relay", relayUID, true)
	f, c := rtServer(t)
	f.on(podsPath,
		ok(envelope("tok/1", rtPod(t, "r1", "r-1", "a", "Running", rOwn, "10.0.0.1"))),
		ok(envelope("", rtPod(t, "r2", "r-2", "a", "Running", rOwn, "10.0.0.2"))))
	got, err := c.RuntimeNodes(context.Background(), rtTarget)
	if err != nil {
		t.Fatal(err)
	}
	if len(got[0].Relays) != 2 || got[0].Relays[0].UID != "r-1" || got[0].Relays[1].UID != "r-2" {
		t.Errorf("relays across pages = %+v", got[0].Relays)
	}
	if !f.requestedPathPrefix(podsPath + "?limit=") {
		t.Error("pods not listed from the runtime namespace")
	}
	cont := false
	for _, r := range f.requests {
		if strings.Contains(r, "continue=tok%2F1") {
			cont = true
		}
		if strings.Contains(r, "/namespaces/other/") {
			t.Errorf("request to the client's own namespace: %s", r)
		}
	}
	if !cont {
		t.Errorf("no continue request in %v", f.requests)
	}
}

func TestRuntimeNodesMissingDaemonSet(t *testing.T) {
	for _, name := range []string{"sensor", "relay"} {
		t.Run(name, func(t *testing.T) {
			f, c := rtServer(t)
			f.on(dsPath+name, scriptedResponse{status: http.StatusNotFound, body: []byte(`{}`)})
			_, err := c.RuntimeNodes(context.Background(), rtTarget)
			if err == nil || !strings.Contains(err.Error(), "daemonset kl/"+name) {
				t.Errorf("err = %v, want one naming daemonset kl/%s", err, name)
			}
		})
	}
}

func TestRuntimeNodesInvalidTarget(t *testing.T) {
	for _, tg := range []RuntimeTarget{
		{"", "sensor", "relay"},
		{"kl", "", "relay"},
		{"kl", "sensor", ""},
		{"KL", "sensor", "relay"},
		{"kl/../x", "sensor", "relay"},
		{"kl", "sen sor", "relay"},
		{"kl", "sensor", "relay?x=1"},
		{"kl", "-sensor", "relay"},
		{"kl", "sensor", "relay."},
		{"kl", strings.Repeat("a", 254), "relay"},
	} {
		f, c := rtServer(t)
		if _, err := c.RuntimeNodes(context.Background(), tg); err == nil {
			t.Errorf("%+v: no error", tg)
		}
		if len(f.requests) != 0 {
			t.Errorf("%+v: %d requests made", tg, len(f.requests))
		}
	}
}
