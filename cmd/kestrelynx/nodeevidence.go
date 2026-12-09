package main

import (
	"context"

	"github.com/kitsunetrail/kestrelynx/internal/analyze"
	"github.com/kitsunetrail/kestrelynx/internal/config"
	"github.com/kitsunetrail/kestrelynx/internal/kubernetes"
	"github.com/kitsunetrail/kestrelynx/internal/nodeevidence"
)

// buildNodeEvidence returns what a cycle calls to get the evidence of every
// node of the cluster: the relay Pod of each node is found through the API,
// asked for the node's file, and what it sent is checked and kept (see
// internal/nodeevidence). The result is every node the API lists, with the
// evidence held for it.
func buildNodeEvidence(cfg config.Config, client *kubernetes.Client) (func(context.Context) (analyze.KubeView, error), error) {
	rk := cfg.Runtime.Kubernetes
	collector, err := nodeevidence.New(nodeevidence.Config{
		StoreDir: rk.StoreDir, Port: rk.RelayPort, ServerName: rk.TLSServerName,
		CAFile: rk.CAFile, TokenFile: rk.TokenFile, ExcludeNodes: rk.ExcludeNodes,
	})
	if err != nil {
		return nil, err
	}
	target := kubernetes.RuntimeTarget{Namespace: rk.Namespace, SensorDaemonSet: rk.SensorDaemonSet, RelayDaemonSet: rk.RelayDaemonSet}
	list := func(ctx context.Context) ([]nodeevidence.Node, error) {
		nodes, err := client.RuntimeNodes(ctx, target)
		if err != nil {
			return nil, err
		}
		out := make([]nodeevidence.Node, 0, len(nodes))
		for _, n := range nodes {
			node := nodeevidence.Node{Name: n.Name, UID: n.UID, SensorPodUIDs: n.SensorPodUIDs}
			for _, r := range n.SensorRuns {
				node.SensorRuns = append(node.SensorRuns, nodeevidence.SensorRun{PodUID: r.PodUID, ContainerID: r.ContainerID})
			}
			for _, r := range n.Relays {
				node.Relays = append(node.Relays, nodeevidence.Relay{PodName: r.Name, PodUID: r.UID, IPs: r.IPs})
			}
			out = append(out, node)
		}
		return out, nil
	}
	return func(ctx context.Context) (analyze.KubeView, error) {
		results, err := collector.Collect(ctx, list)
		if err != nil {
			return analyze.KubeView{}, err
		}
		return nodeViews(results), nil
	}, nil
}

// nodeViews turns a collection's outcome into what the judgement reads. A
// node whose answer was not taken as its evidence is invalid rather than
// silent, whether or not evidence is held for it from before: the two are
// shown differently.
func nodeViews(results []nodeevidence.NodeEvidence) analyze.KubeView {
	view := analyze.KubeView{Nodes: make(map[string]analyze.NodeView, len(results))}
	for _, r := range results {
		if r.NodeUID == "" {
			continue
		}
		view.Nodes[r.NodeUID] = analyze.NodeView{
			Name: r.NodeName, UID: r.NodeUID,
			Excluded: r.State == nodeevidence.StateExcluded,
			Snapshot: r.Snapshot, Current: r.Current(), BoundSince: r.BoundSince,
			Invalid: r.State == nodeevidence.StateInvalid || r.State == nodeevidence.StateUnverified,
			State:   string(r.State), Detail: r.Detail,
		}
	}
	return view
}
