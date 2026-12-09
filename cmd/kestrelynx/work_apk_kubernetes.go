package main

import (
	"context"
	"errors"
	"log/slog"
	"runtime"
	"sync"

	"github.com/kitsunetrail/kestrelynx/internal/config"
	"github.com/kitsunetrail/kestrelynx/internal/docker"
	"github.com/kitsunetrail/kestrelynx/internal/kubework"
	"github.com/kitsunetrail/kestrelynx/internal/remediation"
	"github.com/kitsunetrail/kestrelynx/internal/worker"
)

// offlineWorkBinding is the binding that applies the admission policy of the
// work Pods to the namespace without network (deploy/kubernetes/work-offline).
const offlineWorkBinding = "kestrelynx-work-offline"

// offlineWorkNamespace is the namespace of the work Pods that have no
// network: the one named after the work namespace.
func offlineWorkNamespace(cfg config.Config) string {
	return cfg.Remediation.Worker.Kubernetes.Namespace + config.OfflineWorkNamespaceSuffix
}

// kubernetesApkJobsOnce sets up, when first asked, the apk jobs of a cluster:
// work Pods like the ones language updates run in, in a namespace of their
// own. The jobs read two files of an image and print, so they are given
// nothing to reach; and since what they read comes out of an image nobody
// vouches for, they are also kept from reaching anything: the work program
// gives up making sockets before it runs apk, and the namespace's network
// policy lets nothing in or out where the cluster enforces policies.
//
// The namespace is applied by the user (deploy/kubernetes/work-offline), with
// the admission policy of the work namespace bound to it. Before every job
// the policy is checked to be in force there, as it is for the other work
// Pods: without it no job runs.
func kubernetesApkJobsOnce(cfg config.Config, log *slog.Logger) func() (*apkJobs, *workProblem) {
	return sync.OnceValues(func() (*apkJobs, *workProblem) { return newKubernetesApkJobs(cfg, log) })
}

func newKubernetesApkJobs(cfg config.Config, log *slog.Logger) (*apkJobs, *workProblem) {
	rc := cfg.Remediation
	k := rc.Worker.Kubernetes
	unavailable := func(detail string, err error) (*apkJobs, *workProblem) {
		return nil, &workProblem{remediation.ReasonWorkImageUnavailable, detail, err}
	}
	if k.Namespace == "" {
		return nil, &workProblem{remediation.ReasonWorkImageNotConfigured, "remediation.worker.kubernetes.namespace is not set, so there are no work Pods to run apk in", nil}
	}
	if k.RuntimeClass != "" {
		// As for the other work Pods: neither the check of a work Pod nor
		// the admission policy has a rule for a RuntimeClass, so no work Pod
		// is made while one is configured.
		return nil, &workProblem{remediation.ReasonWorkRuntimeClassUnsupported, "remediation.worker.kubernetes.runtime_class is set; work Pods do not support a RuntimeClass, so remove it", nil}
	}
	goarch := runtime.GOARCH
	const badProgram = "the work program is missing or is not the one this build was released with"
	program, err := programLoader(rc.Worker.ProgramDir, goarch)
	switch {
	case errors.Is(err, errNoProgramHash):
		return nil, &workProblem{remediation.ReasonWorkImageNotConfigured, "this build carries no work program and remediation.worker.program_dir is not set", nil}
	case err != nil:
		return unavailable(badProgram, err)
	}
	if _, err := program(); err != nil {
		return unavailable(badProgram, err)
	}
	id, err := docker.LoadOrCreateInstanceID(rc.StorageDir)
	if err != nil {
		return unavailable("the instance id of the work Pods could not be read or created", err)
	}
	session, err := newSessionID()
	if err != nil {
		return unavailable("the session id of the work Pods could not be made", err)
	}
	kc := cfg.Kubernetes
	namespace := offlineWorkNamespace(cfg)
	api, err := kubework.New(kubework.Options{
		APIServer: kc.APIServer, TokenFile: kc.TokenFile, CAFile: kc.CAFile, TLSServerName: kc.TLSServerName,
		Namespace: namespace, Log: log,
	})
	if err != nil {
		return unavailable("the Kubernetes client for the apk work Pods could not be set up", err)
	}
	receiver := k.ReceiverImage
	if receiver == "" {
		receiver, err = ownImage(kc, log)
		if err != nil {
			return unavailable("the image of the receiving init container could not be found; set remediation.worker.kubernetes.receiver_image", err)
		}
	}
	platform := "linux/" + goarch
	// Only the rows apk runs from are run in this namespace, whatever else
	// the table holds.
	imageFor := func(key string) (string, bool) {
		spec, ok := workRuntime(key, platform)
		if !ok || spec.Kind != worker.KindApk {
			return "", false
		}
		return kubernetesImageFor(rc.Worker.Registry, platform)(key)
	}
	probeImages := func() []string {
		var out []string
		for _, spec := range worker.Runtimes() {
			if spec.Kind != worker.KindApk {
				continue
			}
			if img, ok := imageFor(spec.ID); ok {
				// One image is enough: every row comes from one repository.
				out = append(out, img)
				break
			}
		}
		return out
	}
	rn, err := kubework.NewRunner(kubework.Config{
		API: api, Namespace: namespace, Binding: offlineWorkBinding, NoNetwork: true, ServiceAccount: k.ServiceAccount, PriorityClass: k.PriorityClass,
		Arch: goarch, ReceiverImage: receiver,
		ImageFor: imageFor, ProbeImagesFor: probeImages,
		CoverFor:   func(string) string { return "" },
		Entrypoint: workKubernetesEntrypoint, Env: workEnv, InstanceID: id, SessionID: session,
		MaxConcurrent: 1, Limits: workTransferLimits(),
		MaxResultTarBytes: worker.DefaultResultLimits().MaxTarBytes, Log: log,
	})
	if err != nil {
		return unavailable("the runner of the apk work Pods could not be set up", err)
	}
	go rn.RunCollector(context.Background(), 0)
	log.Info("package removal: apk runs in work Pods without network", "namespace", namespace, "platform", platform)
	return &apkJobs{
		program: program, work: rn, platform: platform,
		ready: func(ctx context.Context) error {
			if problem := rn.VerifyAdmission(ctx); problem != nil {
				return errors.New(problem.Detail)
			}
			return nil
		},
	}, nil
}
