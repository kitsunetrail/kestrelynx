package kubernetes

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"

	"github.com/kitsunetrail/kestrelynx/internal/inventory"
)

// RuntimeTarget names the two DaemonSets of the runtime namespace.
type RuntimeTarget struct{ Namespace, SensorDaemonSet, RelayDaemonSet string }

// RuntimeNode is one Node with the Sensor and relay Pods the API places on it.
type RuntimeNode struct {
	Name, UID string
	// Relays are the relay DaemonSet's Pods on the node that can be asked:
	// phase Running, not being deleted (no metadata.deletionTimestamp), with at
	// least one Pod IP. Normally one.
	Relays []RuntimePod
	// SensorPodUIDs are the UIDs of the Sensor DaemonSet's Pods on the node,
	// whatever their phase, including ones being deleted: a file one of them
	// wrote stays attributable after it is gone.
	SensorPodUIDs []string
	// SensorRuns are the Sensor containers that run on the node right now:
	// for every Sensor Pod that is not being deleted and has exactly one
	// container, running under containerd, the Pod's UID and the ID of that
	// container. A container gets a new ID whenever it is started, so a file
	// belongs to a Sensor's current run exactly when it names this ID.
	SensorRuns []SensorRun
}

// SensorRun is one running Sensor container.
type SensorRun struct {
	PodUID      string
	ContainerID string
}

// RuntimePod is a relay Pod and the addresses it can be reached at.
type RuntimePod struct {
	Name, UID string
	IPs       []string
}

// validRuntimeName reports whether v is a DNS-1123 subdomain, as the names
// of DaemonSets are. The names are put into URL paths, so anything else is
// refused before a request is made.
func validRuntimeName(v string) bool { return inventory.ValidDNS1123Subdomain(v) }

// validRuntimeNamespace reports whether v is a DNS-1123 label, as the names of
// namespaces are.
func validRuntimeNamespace(v string) bool {
	return len(v) <= 63 && !strings.Contains(v, ".") && inventory.ValidDNS1123Subdomain(v)
}

// daemonSetRaw is the subset of a DaemonSet object read to learn its UID.
type daemonSetRaw struct {
	Metadata struct {
		Name string `json:"name"`
		UID  string `json:"uid"`
	} `json:"metadata"`
}

// getDaemonSet reads one DaemonSet. A missing one is an error naming it.
func (c *Client) getDaemonSet(ctx context.Context, hc *http.Client, token *string, ns, name string) (daemonSetRaw, error) {
	path := "/apis/apps/v1/namespaces/" + url.PathEscape(ns) + "/daemonsets/" + url.PathEscape(name)
	body, err := c.getWithRetry(ctx, hc, token, path)
	if err != nil {
		return daemonSetRaw{}, fmt.Errorf("get daemonset %s/%s: %w", ns, name, err)
	}
	var ds daemonSetRaw
	if err := json.Unmarshal(body, &ds); err != nil {
		return daemonSetRaw{}, fmt.Errorf("decode daemonset %s/%s: %w", ns, name, err)
	}
	if ds.Metadata.Name != name || ds.Metadata.UID == "" {
		return daemonSetRaw{}, fmt.Errorf("daemonset %s/%s: the API returned no matching name and uid", ns, name)
	}
	return ds, nil
}

// RuntimeNodes lists every Node with the Sensor and relay Pods that belong to
// the two DaemonSets. A Pod belongs to a DaemonSet only through a controller
// owner reference naming that DaemonSet's name and UID as the API reports
// them; labels are never consulted, since anything in the namespace can carry
// them. The Pod listing is always of the runtime namespace, whatever
// namespaces the client is configured for.
func (c *Client) RuntimeNodes(ctx context.Context, t RuntimeTarget) ([]RuntimeNode, error) {
	for _, f := range []struct{ what, v string }{
		{"namespace", t.Namespace},
		{"sensor daemonset", t.SensorDaemonSet},
		{"relay daemonset", t.RelayDaemonSet},
	} {
		if !validRuntimeName(f.v) {
			return nil, fmt.Errorf("kubernetes: invalid runtime %s name %q", f.what, f.v)
		}
	}
	if !validRuntimeNamespace(t.Namespace) {
		return nil, fmt.Errorf("kubernetes: invalid runtime namespace name %q", t.Namespace)
	}

	hc := c.httpClient
	if hc == nil {
		built, err := c.buildHTTPClient()
		if err != nil {
			return nil, fmt.Errorf("build http client: %w", err)
		}
		defer built.CloseIdleConnections()
		hc = built
	}
	token, err := c.readToken()
	if err != nil {
		return nil, fmt.Errorf("read token: %w", err)
	}

	nodes, err := fetchList[nodeRaw](ctx, c, hc, &token, "/api/v1/nodes")
	if err != nil {
		return nil, fmt.Errorf("list nodes: %w", err)
	}
	sensor, err := c.getDaemonSet(ctx, hc, &token, t.Namespace, t.SensorDaemonSet)
	if err != nil {
		return nil, err
	}
	relay, err := c.getDaemonSet(ctx, hc, &token, t.Namespace, t.RelayDaemonSet)
	if err != nil {
		return nil, err
	}
	pods, err := fetchList[podRaw](ctx, c, hc, &token, "/api/v1/namespaces/"+url.PathEscape(t.Namespace)+"/pods")
	if err != nil {
		return nil, fmt.Errorf("list pods: %w", err)
	}

	byName := map[string]*RuntimeNode{}
	var out []RuntimeNode
	for _, n := range nodes {
		if _, dup := byName[n.Metadata.Name]; dup || n.Metadata.Name == "" {
			continue
		}
		out = append(out, RuntimeNode{Name: n.Metadata.Name, UID: n.Metadata.UID})
		byName[n.Metadata.Name] = nil
	}
	for i := range out {
		byName[out[i].Name] = &out[i]
	}
	for _, p := range pods {
		node := byName[p.Spec.NodeName]
		if node == nil {
			continue
		}
		switch {
		case ownedByDaemonSet(p, sensor):
			node.SensorPodUIDs = append(node.SensorPodUIDs, p.Metadata.UID)
			if run, ok := sensorRunOf(p); ok {
				node.SensorRuns = append(node.SensorRuns, run)
			}
		case ownedByDaemonSet(p, relay):
			if p.Status.Phase != "Running" || p.Metadata.DeletionTimestamp != nil {
				continue
			}
			ips := podIPs(p)
			if len(ips) == 0 {
				continue
			}
			node.Relays = append(node.Relays, RuntimePod{Name: p.Metadata.Name, UID: p.Metadata.UID, IPs: ips})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	for i := range out {
		sort.Strings(out[i].SensorPodUIDs)
		runs := out[i].SensorRuns
		sort.Slice(runs, func(a, b int) bool { return runs[a].PodUID < runs[b].PodUID })
		r := out[i].Relays
		sort.Slice(r, func(a, b int) bool { return r[a].UID < r[b].UID })
	}
	return out, nil
}

// sensorRunOf is the run of a Sensor Pod's one container, when the Pod is not
// being deleted and the container is running with an ID containerd gave it.
func sensorRunOf(p podRaw) (SensorRun, bool) {
	if p.Metadata.DeletionTimestamp != nil || len(p.Status.ContainerStatuses) != 1 {
		return SensorRun{}, false
	}
	cs := p.Status.ContainerStatuses[0]
	id := containerdID(cs.ContainerID)
	if cs.State.Running == nil || id == "" {
		return SensorRun{}, false
	}
	return SensorRun{PodUID: p.Metadata.UID, ContainerID: id}, true
}

// ownedByDaemonSet reports whether the Pod's controller owner reference names
// the DaemonSet by apiVersion, kind, name and UID.
func ownedByDaemonSet(p podRaw, ds daemonSetRaw) bool {
	if p.Metadata.UID == "" {
		return false
	}
	for _, o := range p.Metadata.OwnerReferences {
		if o.Controller && o.Kind == "DaemonSet" && o.APIVersion == appsV1 &&
			o.Name == ds.Metadata.Name && o.UID == ds.Metadata.UID {
			return true
		}
	}
	return false
}

// podIPs returns the Pod's addresses in order without duplicates, from
// status.podIPs or, when that is empty, status.podIP. Values that are not IP
// addresses are dropped.
func podIPs(p podRaw) []string {
	var raw []string
	for _, ip := range p.Status.PodIPs {
		raw = append(raw, ip.IP)
	}
	if len(raw) == 0 && p.Status.PodIP != "" {
		raw = []string{p.Status.PodIP}
	}
	var out []string
	seen := map[string]bool{}
	for _, s := range raw {
		if _, err := netip.ParseAddr(s); err != nil || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}
