package relaysecrets

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

const (
	defaultTokenFile = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	defaultCAFile    = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"

	// maxBodyBytes bounds a Secret or Status object read from the server.
	maxBodyBytes = 4 << 20
)

var nameRE = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)

// apiError is an error answer of the API server.
// reasonRE is the shape of a Status reason of the API (NotFound, Forbidden).
var reasonRE = regexp.MustCompile(`^[A-Za-z]{1,64}$`)

type apiError struct {
	code    int
	message string
}

func (e *apiError) Error() string {
	return fmt.Sprintf("the API server answered %d: %s", e.code, e.message)
}

func isCode(err error, code int) bool {
	var a *apiError
	return errors.As(err, &a) && a.code == code
}

// api sends the few requests this package needs: get, create and replace a
// Secret. The service account credentials and CA are read for each request.
type api struct {
	base      *url.URL
	tokenFile string
	caFile    string
	hc        *http.Client
}

func newAPI(server, tokenFile, caFile string, hc *http.Client) (*api, error) {
	if server == "" {
		host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
		if host == "" || port == "" {
			return nil, errors.New("no API server address and not running in a cluster")
		}
		server = "https://" + net.JoinHostPort(host, port)
	}
	base, err := url.Parse(server)
	if err != nil || base.Scheme != "https" || base.Host == "" {
		return nil, errors.New("the API server address must be an https URL")
	}
	if tokenFile == "" {
		tokenFile = defaultTokenFile
	}
	if caFile == "" {
		caFile = defaultCAFile
	}
	return &api{base: base, tokenFile: tokenFile, caFile: caFile, hc: hc}, nil
}

func (a *api) do(ctx context.Context, method, path string, body []byte) ([]byte, error) {
	credential, err := os.ReadFile(a.tokenFile)
	if err != nil {
		return nil, errors.New("read the service account credential")
	}
	hc := a.hc
	if hc == nil {
		pemBytes, err := os.ReadFile(a.caFile)
		if err != nil {
			return nil, errors.New("read the CA bundle")
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, errors.New("the CA bundle holds no certificate")
		}
		tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}, ResponseHeaderTimeout: 60 * time.Second}
		defer tr.CloseIdleConnections()
		hc = &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	u := *a.base
	u.Path = path
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(credential)))
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := hc.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			return nil, fmt.Errorf("%s %s: %w", method, path, ue.Err)
		}
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxBodyBytes {
		return nil, fmt.Errorf("the response is over %d bytes", maxBodyBytes)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		// The answer's own message is free text that may repeat what was
		// sent; only the reason, one word of a fixed set, is taken from it.
		ae := &apiError{code: resp.StatusCode, message: http.StatusText(resp.StatusCode)}
		var st struct {
			Reason string `json:"reason"`
		}
		if json.Unmarshal(data, &st) == nil && reasonRE.MatchString(st.Reason) {
			ae.message = st.Reason
		}
		return nil, ae
	}
	return data, nil
}

func secretsPath(ns, name string) (string, error) {
	if !nameRE.MatchString(ns) {
		return "", fmt.Errorf("%q is not a namespace name", ns)
	}
	p := "/api/v1/namespaces/" + ns + "/secrets"
	if name == "" {
		return p, nil
	}
	if !nameRE.MatchString(name) {
		return "", fmt.Errorf("%q is not a Secret name", name)
	}
	return p + "/" + name, nil
}

type secretObject struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Metadata   struct {
		Name            string `json:"name"`
		Namespace       string `json:"namespace"`
		ResourceVersion string `json:"resourceVersion,omitempty"`
	} `json:"metadata"`
	Type string            `json:"type,omitempty"`
	Data map[string][]byte `json:"data,omitempty"`
}

// get reads a Secret; an absent one is a Secret with Exists false.
func (a *api) get(ctx context.Context, ns, name string) (Secret, error) {
	p, err := secretsPath(ns, name)
	if err != nil {
		return Secret{}, err
	}
	data, err := a.do(ctx, http.MethodGet, p, nil)
	if isCode(err, http.StatusNotFound) {
		return Secret{}, nil
	}
	if err != nil {
		return Secret{}, fmt.Errorf("get Secret %s/%s: %w", ns, name, err)
	}
	var o secretObject
	if err := json.Unmarshal(data, &o); err != nil {
		return Secret{}, fmt.Errorf("get Secret %s/%s: the answer is not a Secret", ns, name)
	}
	return Secret{Exists: true, Type: o.Type, ResourceVersion: o.Metadata.ResourceVersion, Data: o.Data}, nil
}

// write creates the Secret when cur does not exist and replaces it, at the
// resource version that was read, when it does. typ is used for a new Secret;
// an existing one keeps its type.
func (a *api) write(ctx context.Context, ns, name, typ string, cur Secret, data map[string][]byte) error {
	o := secretObject{APIVersion: "v1", Kind: "Secret", Type: typ, Data: data}
	o.Metadata.Name, o.Metadata.Namespace = name, ns
	method := http.MethodPost
	var p string
	var err error
	if cur.Exists {
		method = http.MethodPut
		o.Type = cur.Type
		o.Metadata.ResourceVersion = cur.ResourceVersion
		p, err = secretsPath(ns, name)
	} else {
		p, err = secretsPath(ns, "")
	}
	if err != nil {
		return err
	}
	body, err := json.Marshal(o)
	if err != nil {
		return err
	}
	if _, err := a.do(ctx, method, p, body); err != nil {
		return fmt.Errorf("write Secret %s/%s: %w", ns, name, err)
	}
	return nil
}
