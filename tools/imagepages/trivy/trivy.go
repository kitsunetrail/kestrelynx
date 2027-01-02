// Package trivy runs the Trivy commands the imagepages tool needs.
package trivy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// dbRepository is where the vulnerability database is downloaded from.
const dbRepository = "ghcr.io/aquasecurity/trivy-db"

// maxStderr bounds how much of a failed command's output an error carries.
const maxStderr = 2000

// CLI runs the trivy executable. All paths must be absolute: commands run in
// a directory of their own.
type CLI struct {
	Bin      string
	CacheDir string
	// TmpDir holds the working directories of the commands and Trivy's own
	// temporary files.
	TmpDir string
}

// DownloadDB downloads the current vulnerability database.
func (c CLI) DownloadDB(ctx context.Context) error {
	_, err := c.run(ctx, "image", "--download-db-only", "--db-repository", dbRepository, "--cache-dir", c.CacheDir)
	return err
}

// Version returns the Trivy version and the update time of the cached
// vulnerability database.
func (c CLI) Version(ctx context.Context) (string, time.Time, error) {
	out, err := c.run(ctx, "version", "--format", "json", "--cache-dir", c.CacheDir)
	if err != nil {
		return "", time.Time{}, err
	}
	return parseVersion(out)
}

func parseVersion(out []byte) (string, time.Time, error) {
	var v struct {
		Version         string `json:"Version"`
		VulnerabilityDB struct {
			UpdatedAt time.Time `json:"UpdatedAt"`
		} `json:"VulnerabilityDB"`
	}
	if err := json.Unmarshal(out, &v); err != nil {
		return "", time.Time{}, fmt.Errorf("parse trivy version: %w", err)
	}
	if v.Version == "" || v.VulnerabilityDB.UpdatedAt.IsZero() {
		return "", time.Time{}, errors.New("trivy version reports no version or no vulnerability database")
	}
	return v.Version, v.VulnerabilityDB.UpdatedAt.UTC(), nil
}

// ImageMetadata scans the registry image ref and returns the Metadata object
// of the report, verbatim.
func (c CLI) ImageMetadata(ctx context.Context, ref string) ([]byte, error) {
	out, err := c.run(ctx, "image", "--quiet", "--image-src", "remote", "--scanners", "vuln", "--format", "json",
		"--skip-db-update", "--cache-dir", c.CacheDir, "--timeout", "15m", ref)
	if err != nil {
		return nil, err
	}
	return extractMetadata(out)
}

func extractMetadata(report []byte) ([]byte, error) {
	var r struct {
		Metadata json.RawMessage `json:"Metadata"`
	}
	if err := json.Unmarshal(report, &r); err != nil {
		return nil, fmt.Errorf("parse trivy report: %w", err)
	}
	if len(r.Metadata) == 0 || r.Metadata[0] != '{' {
		return nil, errors.New("trivy report has no Metadata object")
	}
	return r.Metadata, nil
}

// ImageSBOM returns the CycloneDX SBOM of the registry image ref.
func (c CLI) ImageSBOM(ctx context.Context, ref string) ([]byte, error) {
	out, err := c.run(ctx, "image", "--quiet", "--image-src", "remote", "--format", "cyclonedx",
		"--skip-db-update", "--cache-dir", c.CacheDir, "--timeout", "15m", ref)
	if err != nil {
		return nil, err
	}
	if err := checkSBOM(out); err != nil {
		return nil, err
	}
	return out, nil
}

// checkSBOM refuses an SBOM that lists nothing: evaluated later, it would
// read as an image without vulnerabilities.
func checkSBOM(sbom []byte) error {
	var doc struct {
		BOMFormat  string            `json:"bomFormat"`
		Components []json.RawMessage `json:"components"`
	}
	if err := json.Unmarshal(sbom, &doc); err != nil {
		return fmt.Errorf("parse trivy SBOM: %w", err)
	}
	if doc.BOMFormat != "CycloneDX" || len(doc.Components) == 0 {
		return errors.New("trivy wrote an SBOM without components")
	}
	return nil
}

// ScanSBOM evaluates the SBOM file at path and returns the JSON report. The
// report lists the packages Trivy read, which tells an image without
// vulnerabilities from an SBOM Trivy could not read.
func (c CLI) ScanSBOM(ctx context.Context, path string) ([]byte, error) {
	return c.run(ctx, "sbom", "--quiet", "--format", "json", "--scanners", "vuln", "--list-all-pkgs",
		"--skip-db-update", "--cache-dir", c.CacheDir, path)
}

func (c CLI) run(ctx context.Context, args ...string) ([]byte, error) {
	if err := os.MkdirAll(c.TmpDir, 0o755); err != nil {
		return nil, err
	}
	// An empty working directory keeps trivy.yaml and .trivyignore of the
	// caller's directory out of the results; as DOCKER_CONFIG it keeps the
	// caller's registry logins out of the requests.
	dir, err := os.MkdirTemp(c.TmpDir, "trivy-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)

	cmd := exec.CommandContext(ctx, c.Bin, args...)
	cmd.Dir = dir
	cmd.Env = append(environment(os.Environ()), "DOCKER_CONFIG="+dir, "TMPDIR="+dir)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > maxStderr {
			msg = msg[len(msg)-maxStderr:]
		}
		return nil, fmt.Errorf("trivy %s: %w: %s", args[0], err, msg)
	}
	return stdout.Bytes(), nil
}

// environment is env without Trivy's own settings: every setting comes from
// the command line.
func environment(env []string) []string {
	var out []string
	for _, e := range env {
		if !strings.HasPrefix(e, "TRIVY_") {
			out = append(out, e)
		}
	}
	return out
}
