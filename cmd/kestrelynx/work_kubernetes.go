package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/config"
	"github.com/kitsunetrail/kestrelynx/internal/docker"
	"github.com/kitsunetrail/kestrelynx/internal/kubework"
	"github.com/kitsunetrail/kestrelynx/internal/remediation"
	"github.com/kitsunetrail/kestrelynx/internal/runner"
	"github.com/kitsunetrail/kestrelynx/internal/worker"
)

// workKubernetesEntrypoint is the program the work container of a work Pod
// runs: the same program as in Docker, in the mode that reports through the
// sealed log.
var workKubernetesEntrypoint = []string{worker.ProgramPath, "run-kubernetes", worker.JobFile}

// digestRefRE is a reference pinned by digest.
var digestRefRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._/:-]*@sha256:[0-9a-f]{64}$`)

// ownContainerName is the name of the container KestreLynx runs in when its
// Pod has several; with a single container no name is needed.
const ownContainerName = "kestrelynx"

// kubernetesLanguageConfig is the language update stage on Kubernetes. Without
// a work namespace in the configuration no work Pod can be made, and the update
// candidates are reported as manual; with one, jobs run in work Pods.
func kubernetesLanguageConfig(cfg config.Config, log *slog.Logger) *runner.LanguageUpdateConfig {
	k := cfg.Remediation.Worker.Kubernetes
	if k.Namespace == "" {
		return &runner.LanguageUpdateConfig{Unavailable: &runner.LanguageUnavailable{
			Reason: remediation.ReasonWorkNamespaceNotConfigured, Manual: true,
			Detail: "language package updates on Kubernetes run in work Pods, and remediation.worker.kubernetes.namespace is not set",
		}}
	}
	if k.RuntimeClass != "" {
		// A RuntimeClass can add overhead to a Pod and change what runs it; the
		// work Pod check and the admission policy have no rule for either, so
		// no work Pod is made while one is configured.
		return &runner.LanguageUpdateConfig{Unavailable: &runner.LanguageUnavailable{
			Reason: remediation.ReasonWorkRuntimeClassUnsupported, Manual: true,
			Detail: "remediation.worker.kubernetes.runtime_class is set; work Pods do not support a RuntimeClass, so remove it",
		}}
	}
	return buildKubernetesLanguageConfig(cfg, log)
}

// buildKubernetesLanguageConfig assembles the dependency update stage that
// runs jobs in work Pods. A problem that stops every update is returned as the
// reason the cycle's update candidates are deferred with.
func buildKubernetesLanguageConfig(cfg config.Config, log *slog.Logger) *runner.LanguageUpdateConfig {
	rc := cfg.Remediation
	k := rc.Worker.Kubernetes
	unavailable := func(detail string, err error) *runner.LanguageUpdateConfig {
		log.Warn("language package updates are disabled", "reason", remediation.ReasonWorkImageUnavailable, "detail", detail, "err", err)
		return &runner.LanguageUpdateConfig{Unavailable: &runner.LanguageUnavailable{Reason: remediation.ReasonWorkImageUnavailable, Detail: detail}}
	}
	goarch := runtime.GOARCH
	program, err := programLoader(rc.Worker.ProgramDir, goarch)
	switch {
	case errors.Is(err, errNoProgramHash):
		return &runner.LanguageUpdateConfig{Unavailable: &runner.LanguageUnavailable{
			Reason: remediation.ReasonWorkImageNotConfigured, Detail: "this build carries no work program and remediation.worker.program_dir is not set"}}
	case err != nil:
		return unavailable("the work program is missing or is not the one this build was released with", err)
	}
	if _, err := program(); err != nil {
		return unavailable("the work program is missing or is not the one this build was released with", err)
	}
	if toolSupplyFactory == nil {
		return unavailable("this build has no package manager provider", nil)
	}
	tools, err := toolSupplyFactory(cfg, log)
	if err != nil {
		return unavailable("the package manager provider could not be set up", err)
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
	api, err := kubework.New(kubework.Options{
		APIServer: kc.APIServer, TokenFile: kc.TokenFile, CAFile: kc.CAFile, TLSServerName: kc.TLSServerName,
		Namespace: k.Namespace, Log: log,
	})
	if err != nil {
		return unavailable("the Kubernetes client for the work Pods could not be set up", err)
	}
	receiver := k.ReceiverImage
	if receiver == "" {
		receiver, err = ownImage(kc, log)
		if err != nil {
			return unavailable("the image of the receiving init container could not be found; set remediation.worker.kubernetes.receiver_image", err)
		}
	}
	limits := workTransferLimits()
	// Nothing of the runtime table is fixed here: the table in use is replaced
	// between cycles, so the image of a runtime is looked up when a job asks
	// for it, and the images the admission check tries when it runs.
	platform := "linux/" + goarch
	imageFor := kubernetesImageFor(rc.Worker.Registry, platform)
	rn, err := kubework.NewRunner(kubework.Config{
		API: api, Namespace: k.Namespace, ServiceAccount: k.ServiceAccount, PriorityClass: k.PriorityClass,
		Arch: goarch, ReceiverImage: receiver,
		ImageFor: imageFor, ProbeImagesFor: func() []string { return kubernetesProbeImages(imageFor) },
		CoverFor: func(key string) string {
			spec, ok := worker.LookupRuntime(key)
			if !ok {
				return ""
			}
			cover, _ := kubernetesCover(spec)
			return cover
		},
		Entrypoint: workKubernetesEntrypoint, Env: workEnv, InstanceID: id, SessionID: session,
		MaxConcurrent: k.MaxConcurrentPods, Limits: limits,
		MaxResultTarBytes: worker.DefaultResultLimits().MaxTarBytes, Log: log,
	})
	if err != nil {
		return unavailable("the work Pod runner could not be set up", err)
	}
	// Work Pods that an earlier run left are removed at once and then
	// regularly, whether or not any job runs.
	go rn.RunCollector(context.Background(), 0)

	l := rc.Limits
	log.Info("language package updates enabled on Kubernetes", "namespace", k.Namespace, "runtimes", len(remediation.DefaultRuntimeIDs()), "platform", platform,
		"max_concurrent_pods", k.MaxConcurrentPods, "dependency_jobs_per_cycle", l.DependencyJobsPerCycle, "job_timeout", l.JobTimeout)
	var _ remediation.WorkRunner = rn
	return &runner.LanguageUpdateConfig{
		NewUpdater: func(ctx context.Context, in runner.LanguageUpdateInput) (runner.LanguageUpdater, error) {
			// The admission policy of the work namespace is checked at the
			// start of every cycle; without it nothing is started.
			if problem := rn.VerifyAdmission(ctx); problem != nil {
				return nil, problem
			}
			return newLanguageUpdater(cfg, tools, rn, platform, program, in)
		},
	}
}

// kubernetesImageFor returns the lookup of the work image of a runtime key in
// the table in use: the image of a row a work Pod can run on the platform,
// named through the mirror when one is configured.
func kubernetesImageFor(mirror, platform string) func(key string) (string, bool) {
	return func(key string) (string, bool) {
		spec, ok := workRuntime(key, platform)
		if !ok {
			return "", false
		}
		if _, ok := kubernetesCover(spec); !ok {
			return "", false
		}
		return kubernetesWorkImageRef(spec, mirror), true
	}
}

// kubernetesProbeImages are the images the admission check is tried with: one
// of each kind of runtime of the table in use, which is one of each repository
// the work images come from. An installation that updates one language may
// allow only that repository.
func kubernetesProbeImages(imageFor func(key string) (string, bool)) []string {
	var out []string
	seen := map[worker.RuntimeKind]bool{}
	for _, spec := range worker.Runtimes() {
		// The alpine rows run no job in a work Pod.
		if seen[spec.Kind] || spec.Kind == worker.KindApk {
			continue
		}
		if img, ok := imageFor(spec.ID); ok {
			seen[spec.Kind] = true
			out = append(out, img)
		}
	}
	return out
}

// kubernetesCover is the volume the image of a runtime declares, which its work
// Pods cover with an empty memory volume; ok is false when the image declares
// more than one or one a work Pod cannot cover.
func kubernetesCover(spec worker.RuntimeSpec) (cover string, ok bool) {
	switch len(spec.Volumes) {
	case 0:
		return "", true
	case 1:
		return spec.Volumes[0], slices.Contains(kubework.CoverablePaths, spec.Volumes[0])
	}
	return "", false
}

// kubernetesWorkImageRef is the reference a work Pod names its image by: always
// with the registry host, because the admission policy compares the whole
// repository, and a short name would be read differently by each node's
// container runtime.
func kubernetesWorkImageRef(spec worker.RuntimeSpec, mirror string) string {
	if mirror == "" {
		return "docker.io/library/" + spec.ImageRef()
	}
	return workImageRef(spec, mirror)
}

// newSessionID makes the identifier of this start of the process; work Pods of
// another session are leftovers.
func newSessionID() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// ownPod names this process's own Pod: the namespace of its service account
// and the Pod name the kubelet sets as HOSTNAME.
func ownPod(kc config.KubernetesConfig) (namespace, pod string, err error) {
	tokenDir := filepath.Dir(kc.TokenFile)
	if kc.TokenFile == "" {
		tokenDir = "/var/run/secrets/kubernetes.io/serviceaccount"
	}
	ns, err := os.ReadFile(filepath.Join(tokenDir, "namespace"))
	if err != nil {
		return "", "", fmt.Errorf("read the namespace of this Pod: %w", err)
	}
	pod = os.Getenv("HOSTNAME")
	if pod == "" {
		return "", "", errors.New("HOSTNAME does not name this Pod")
	}
	return strings.TrimSpace(string(ns)), pod, nil
}

// ownImagePoll is how often the Pod is read again while its status does not
// report the image of this process's container yet.
const ownImagePoll = 2 * time.Second

// readOwnImage reads the image ID of this process's container until the
// Pod's status reports it or ctx ends: the kubelet fills the status in after
// the container has started, so a process that has just started may not find
// it there. Any other error is returned at once.
func readOwnImage(ctx context.Context, read func(ctx context.Context) (string, error), poll time.Duration, log *slog.Logger) (string, error) {
	waited := false
	for {
		id, err := read(ctx)
		if !errors.Is(err, kubework.ErrImageNotReported) {
			return id, err
		}
		if !waited && log != nil {
			log.Info("waiting for the status of this Pod to report the image of its container")
			waited = true
		}
		t := time.NewTimer(poll)
		select {
		case <-ctx.Done():
			t.Stop()
			return "", err
		case <-t.C:
		}
	}
}

// ownImage finds the image, pinned by digest, that this process's own Pod
// runs, for the receiving init container to use.
func ownImage(kc config.KubernetesConfig, log *slog.Logger) (string, error) {
	ns, pod, err := ownPod(kc)
	if err != nil {
		return "", err
	}
	c, err := kubework.New(kubework.Options{
		APIServer: kc.APIServer, TokenFile: kc.TokenFile, CAFile: kc.CAFile, TLSServerName: kc.TLSServerName,
		Namespace: ns, Log: log,
	})
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), workCleanupTimeout)
	defer cancel()
	id, err := readOwnImage(ctx, func(ctx context.Context) (string, error) {
		return c.OwnImageID(ctx, pod, ownContainerName)
	}, ownImagePoll, log)
	if err != nil {
		return "", err
	}
	for _, p := range []string{"docker-pullable://", "docker://"} {
		id = strings.TrimPrefix(id, p)
	}
	if !digestRefRE.MatchString(id) {
		return "", fmt.Errorf("the image ID %q of this Pod is not a reference pinned by digest", id)
	}
	return id, nil
}
