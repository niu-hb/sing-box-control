package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"sing-box-control/internal/core"
)

type Access struct {
	db      core.Store
	config  core.ServerConfig
	active  atomic.Pointer[accessState]
	changes chan accessRequest
}

type accessState struct {
	Transport   core.Transport
	Certificate *tls.Certificate
}

type accessRequest struct {
	next   *accessState
	result chan error
}

func AccessSetup(db core.Store, cfg core.ServerConfig) (*Access, error) {
	a := &Access{db: db, config: cfg, changes: make(chan accessRequest)}
	var saved accessFile
	err := core.Load(a.settingsPath(), &saved)
	first := errors.Is(err, os.ErrNotExist)
	if first {
		saved.Active = cfg.Transport
		if saved.Active.Mode == "self-signed" {
			if err = a.generate(&saved.Active); err != nil {
				return nil, err
			}
		}
	} else if err != nil {
		return nil, err
	}
	active, err := a.validate(saved.Active)
	if err != nil {
		return nil, err
	}
	if first {
		if err = core.Save(a.settingsPath(), saved); err != nil {
			return nil, err
		}
	}
	a.active.Store(active)
	return a, nil
}

func (a *Access) validate(t core.Transport) (*accessState, error) {
	if err := normalizeRoutes(&t); err != nil {
		return nil, err
	}
	if _, _, err := net.SplitHostPort(t.Listen); err != nil {
		return nil, errors.New("invalid listener")
	}
	origin, err := core.Origin(t.PublicURL)
	if err != nil {
		return nil, err
	}
	state := &accessState{Transport: t}
	if t.Mode == "http" {
		return state, nil
	}
	if origin.Scheme != "https" {
		return nil, errors.New("HTTPS mode requires an HTTPS public URL")
	}
	if t.Mode != "self-signed" && t.Mode != "files" && t.Mode != "uploaded" {
		return nil, errors.New("invalid TLS mode")
	}
	if err = a.checkPath(t.Certificate, t.Mode); err != nil {
		return nil, err
	}
	if err = a.checkPath(t.Key, t.Mode); err != nil {
		return nil, err
	}
	pair, err := tls.LoadX509KeyPair(t.Certificate, t.Key)
	if err != nil {
		return nil, errors.New("cannot load certificate and private key")
	}
	leaf := pair.Leaf
	if leaf == nil || leaf.VerifyHostname(origin.Hostname()) != nil || time.Now().Before(leaf.NotBefore) || !time.Now().Before(leaf.NotAfter) {
		return nil, errors.New("certificate dates or SAN do not match the public URL")
	}
	state.Certificate = &pair
	return state, nil
}

func (a *Access) checkPath(path, mode string) error {
	roots := a.config.CertificateRoots
	if mode != "files" {
		roots = []string{filepath.Join(a.config.DataDir, "tls")}
	}
	if !filepath.IsAbs(path) {
		return errors.New("certificate path must be absolute")
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return errors.New("certificate path is not accessible")
	}
	st, err := os.Stat(resolved)
	if err != nil || !st.Mode().IsRegular() || st.Size() > 1<<20 {
		return errors.New("invalid certificate file")
	}
	for _, root := range roots {
		real, err := filepath.EvalSymlinks(root)
		if err != nil {
			continue
		}
		relative, err := filepath.Rel(real, resolved)
		if err == nil && relative != "." && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			return nil
		}
	}
	return errors.New("file is outside the authorized certificate directories")
}

func (a *Access) savePair(t *core.Transport, cert, key []byte) error {
	base := filepath.Join(a.config.DataDir, "tls")
	if err := os.MkdirAll(base, 0700); err != nil {
		return err
	}
	dir, err := os.MkdirTemp(base, "pair-")
	if err != nil {
		return err
	}
	t.Certificate = filepath.Join(dir, "certificate.pem")
	t.Key = filepath.Join(dir, "private.key")
	if err = core.Atomic(t.Certificate, cert, 0600); err == nil {
		err = core.Atomic(t.Key, key, 0600)
	}
	if err != nil {
		return errors.Join(err, os.RemoveAll(dir))
	}
	return nil
}

func (a *Access) generate(t *core.Transport) error {
	u, err := core.Origin(t.PublicURL)
	if err != nil {
		return err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return err
	}
	now := time.Now()
	tmpl := x509.Certificate{Subject: pkix.Name{CommonName: u.Hostname()}, SerialNumber: serial, NotBefore: now.Add(-5 * time.Minute), NotAfter: now.AddDate(1, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if ip := net.ParseIP(u.Hostname()); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{u.Hostname()}
	}
	cert, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	pk, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	return a.savePair(t, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}))
}

type accessFile struct {
	Active   core.Transport  `json:"active"`
	Previous *core.Transport `json:"previous,omitempty"`
}

func BackupFiles(cfg core.ServerConfig) ([]string, error) {
	var files []string
	if cfg.SubscriptionEndpointsFile != "" {
		files = append(files, cfg.SubscriptionEndpointsFile)
	}
	a := Access{config: cfg}
	saved := accessFile{Active: cfg.Transport}
	if err := core.Load(a.settingsPath(), &saved); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if t := saved.Active; t.Mode == "files" {
		for _, file := range []string{t.Certificate, t.Key} {
			if err := a.checkPath(file, t.Mode); err != nil {
				return nil, err
			}
			files = append(files, file)
		}
	}
	return files, nil
}

func (a *Access) settingsPath() string { return filepath.Join(a.config.DataDir, "transport.json") }

func (a *Access) save(state, previous *accessState) error {
	if err := core.Save(a.settingsPath(), accessFile{Active: state.Transport, Previous: &previous.Transport}); err != nil {
		return err
	}
	return nil
}

func (a *Access) listener(handler http.Handler, state *accessState) (*http.Server, net.Listener, error) {
	listener, err := net.Listen("tcp", state.Transport.Listen)
	if err != nil {
		return nil, nil, err
	}
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 25 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 64 << 10}
	if state.Certificate != nil {
		srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			cert := a.active.Load().Certificate
			if cert == nil {
				return state.Certificate, nil
			}
			return cert, nil
		}}
		listener = newHTTPSListener(listener, srv.TLSConfig, func() string {
			current := a.Current().PublicURL
			if strings.HasPrefix(current, "https://") {
				return current
			}
			return state.Transport.PublicURL
		})
	}
	return srv, listener, nil
}

func (a *Access) run(ctx context.Context, handler http.Handler) error {
	state := a.active.Load()
	srv, listener, err := a.listener(handler, state)
	if err != nil {
		return err
	}
	a.publishStatus()
	done := make(chan error, 1)
	go serve(srv, listener, done)
	for {
		select {
		case <-ctx.Done():
			finish, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			return srv.Shutdown(finish)
		case err = <-done:
			return err
		case change := <-a.changes:
			next := change.next
			sameListener := state.Transport.Listen == next.Transport.Listen && (state.Certificate == nil) == (next.Certificate == nil)
			if sameListener {
				if err = a.save(next, state); err == nil {
					state = next
					a.active.Store(next)
					a.publishStatus()
				}
				change.result <- err
				continue
			}
			_ = listener.Close()
			<-done
			nextSrv, nextListener, newErr := a.listener(handler, next)
			if newErr == nil {
				newErr = a.save(next, state)
				if newErr != nil {
					_ = nextListener.Close()
				}
			}
			if newErr != nil {
				nextSrv, nextListener, err = a.listener(handler, state)
				if err != nil {
					change.result <- newErr
					return fmt.Errorf("cannot restore listener: %w", err)
				}
			} else {
				state = next
				a.active.Store(next)
				a.publishStatus()
			}
			old := srv
			go func() {
				finish, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer cancel()
				_ = old.Shutdown(finish)
			}()
			srv, listener = nextSrv, nextListener
			go serve(srv, listener, done)
			change.result <- newErr
		}
	}
}

func serve(srv *http.Server, l net.Listener, done chan<- error) {
	err := srv.Serve(l)
	if errors.Is(err, http.ErrServerClosed) || errors.Is(err, net.ErrClosed) {
		err = nil
	}
	done <- err
}

func (s *Server) Run(ctx context.Context, a *Access) error {
	s.access = a
	if err := s.maintainQuotas(time.Now().UTC()); err != nil {
		return err
	}
	go s.runQuotaMaintenance(ctx)
	go s.tidy(ctx)
	return a.run(ctx, s.Handler())
}

func (a *Access) publishStatus() {
	t := a.Current()
	core.StatusSnapshot(map[string]any{"mode": t.Mode, "listen": t.Listen, "panel_url": core.URL(t.PublicURL, t.PanelPath)})
}

func (a *Access) Current() core.Transport { return a.active.Load().Transport }

func RollbackConfig(db core.Store, c core.ServerConfig) error {
	a := &Access{config: c}
	var saved accessFile
	if err := core.Load(a.settingsPath(), &saved); err != nil {
		return err
	}
	if saved.Previous == nil {
		return errors.New("no prior access settings")
	}
	if _, err := a.validate(*saved.Previous); err != nil {
		return err
	}
	if err := core.Save(a.settingsPath(), accessFile{Active: *saved.Previous, Previous: &saved.Active}); err != nil {
		return err
	}
	return db.Write(core.Drop("transport", "pending"))
}
func (a *Access) Details() map[string]any {
	active := a.active.Load()
	d := map[string]any{"mode": active.Transport.Mode, "listen": active.Transport.Listen, "public_url": active.Transport.PublicURL}
	if cert := active.Certificate; cert != nil {
		d["certificate_expires"] = cert.Leaf.NotAfter
		d["certificate_fingerprint_sha256"] = core.Digest(string(cert.Certificate[0]))
	}
	return d
}
