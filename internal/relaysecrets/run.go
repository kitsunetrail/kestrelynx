package relaysecrets

import (
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Options configures Run.
type Options struct {
	RuntimeNamespace string
	MainNamespace    string
	// ServerName is the DNS name the relay's certificate is made for.
	ServerName string
	// Validity is how long a new certificate is valid; RenewBefore is how
	// long before its end it is replaced.
	Validity    time.Duration
	RenewBefore time.Duration
	// CAValidity is how long a new CA is valid; the CA is replaced when
	// RenewBefore is all that is left of it.
	CAValidity time.Duration

	// APIServer, TokenFile and CAFile default to the in-cluster ones.
	APIServer string
	TokenFile string
	CAFile    string
	// HTTPClient, when set, is used in place of one built from the CA (tests).
	HTTPClient *http.Client
	// Now defaults to time.Now.
	Now func() time.Time
	// Out receives one line saying what was done.
	Out io.Writer
}

func (o Options) validate() error {
	switch {
	case !nameRE.MatchString(o.RuntimeNamespace), !nameRE.MatchString(o.MainNamespace):
		return errors.New("the namespaces must be namespace names")
	case o.ServerName == "":
		return errors.New("the server name is required")
	case o.Validity <= 0:
		return errors.New("the validity must be positive")
	case o.RenewBefore < 0 || o.RenewBefore >= o.Validity:
		return errors.New("the renewal margin must be at least 0 and less than the validity")
	case o.CAValidity <= o.Validity+o.RenewBefore:
		return errors.New("the CA validity must be longer than the validity and the renewal margin together")
	}
	return nil
}

// Run reads the Secrets and writes the parts that need it, as MakePlan decides. A
// conflict with another writer is answered by reading everything again, once.
func Run(ctx context.Context, o Options) error {
	if err := o.validate(); err != nil {
		return err
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	a, err := newAPI(o.APIServer, o.TokenFile, o.CAFile, o.HTTPClient)
	if err != nil {
		return err
	}
	err = runOnce(ctx, a, o)
	if isCode(err, http.StatusConflict) {
		err = runOnce(ctx, a, o)
	}
	return err
}

func runOnce(ctx context.Context, a *api, o Options) error {
	var s State
	var err error
	if s.CA, err = a.get(ctx, o.MainNamespace, CASecret); err != nil {
		return err
	}
	if s.TLS, err = a.get(ctx, o.RuntimeNamespace, TLSSecret); err != nil {
		return err
	}
	if s.Token, err = a.get(ctx, o.RuntimeNamespace, TokenSecret); err != nil {
		return err
	}
	if s.Client, err = a.get(ctx, o.MainNamespace, ClientSecret); err != nil {
		return err
	}
	now := o.Now()
	ca, caReason := LoadCA(s.CA, now, o.Validity+o.RenewBefore)
	newCert := ca == nil
	if newCert {
		if ca, err = newCA(now, o.CAValidity); err != nil {
			return err
		}
	}
	p := MakePlan(s, now, o.ServerName, o.RenewBefore, ca.Cert, newCert, caReason)
	if len(p.Reasons) == 0 {
		say(o.Out, "unchanged")
		return nil
	}

	// The CA first, so that its key is not lost; then the token, the Pod's
	// Secret (which must trust the CA before the relay presents a certificate
	// of it) and last the relay's certificate.
	if p.WriteCA {
		if err := a.write(ctx, o.MainNamespace, CASecret, "Opaque", s.CA, map[string][]byte{KeyCA: ca.CertPEM, KeyCAPrivate: ca.KeyPEM}); err != nil {
			return err
		}
	}
	if p.NewToken {
		tok, err := newToken()
		if err != nil {
			return err
		}
		p.Token = []byte(tok)
	}
	if p.WriteToken {
		data := map[string][]byte{KeyToken: p.Token}
		if len(p.PreviousToken) > 0 {
			data[KeyPreviousToken] = p.PreviousToken
		}
		if err := a.write(ctx, o.RuntimeNamespace, TokenSecret, "Opaque", s.Token, data); err != nil {
			return err
		}
	}
	if p.WriteClient {
		var bundle []byte
		for _, c := range p.Bundle {
			bundle = append(bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
		}
		clientData := map[string][]byte{KeyCA: bundle, KeyToken: p.Token}
		if len(p.CAHandedAt) > 0 {
			clientData[KeyCAHandedAt] = p.CAHandedAt
		}
		if err := a.write(ctx, o.MainNamespace, ClientSecret, "Opaque", s.Client, clientData); err != nil {
			return err
		}
	}
	if p.WriteTLS {
		crt, key, err := issue(ca, o.ServerName, now, o.Validity)
		if err != nil {
			return err
		}
		if err := a.write(ctx, o.RuntimeNamespace, TLSSecret, "kubernetes.io/tls", s.TLS, map[string][]byte{KeyCert: crt, KeyPrivate: key}); err != nil {
			return err
		}
	}
	if !s.CA.Exists && !s.TLS.Exists && !s.Token.Exists && !s.Client.Exists {
		say(o.Out, "created")
	} else {
		say(o.Out, "renewed ("+strings.Join(p.Reasons, "; ")+")")
	}
	return nil
}

func say(w io.Writer, msg string) {
	if w != nil {
		fmt.Fprintln(w, "kestrelynx sensor-relay-secrets: "+msg)
	}
}
