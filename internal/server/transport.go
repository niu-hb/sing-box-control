package server

import (
	"bytes"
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
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"sing-box-control/internal/core"
)

const (
	selfSignedValidity        = 825 * 24 * time.Hour
	certificateClockSkew      = 5 * time.Minute
	certificateReloadInterval = time.Hour
	certificateWarningPeriod  = 30 * 24 * time.Hour
)

type Access struct {
	config core.ServerConfig
	active atomic.Pointer[accessState]
}

type accessState struct {
	Transport   core.Transport
	Certificate *tls.Certificate
}

func AccessSetup(cfg core.ServerConfig) (*Access, error) {
	a := &Access{config: cfg}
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
	active, err := a.load(saved.Active)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	if err := active.checkDates(now); err != nil {
		if now.Before(active.Certificate.Leaf.NotBefore) {
			return nil, err
		}
		// Keep the service running so it can load a renewed certificate when available.
		log.Printf("serving the expired certificate until replacement: %v", err)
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
	state, err := a.load(t)
	if err != nil {
		return nil, err
	}
	if err := state.checkDates(time.Now()); err != nil {
		return nil, err
	}
	return state, nil
}

func (state *accessState) checkDates(now time.Time) error {
	if state.Certificate == nil {
		return nil
	}
	leaf := state.Certificate.Leaf
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return fmt.Errorf("certificate is only valid from %s to %s",
			leaf.NotBefore.UTC().Format(time.RFC3339), leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	return nil
}

func (a *Access) load(t core.Transport) (*accessState, error) {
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
	if leaf == nil || leaf.VerifyHostname(origin.Hostname()) != nil {
		return nil, errors.New("certificate SAN does not match the public URL")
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
	start := time.Now().Add(-certificateClockSkew)
	tmpl := x509.Certificate{Subject: pkix.Name{CommonName: u.Hostname()}, SerialNumber: serial, NotBefore: start, NotAfter: start.Add(selfSignedValidity), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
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

// BackupStore leaves raw batch payloads out of snapshots. Every statistic is already
// aggregated once the payload migrations have run, and payloads dominate the file size.
func BackupStore(cfg core.ServerConfig) core.Store {
	db := core.StateStore(cfg.DataDir, cfg.SQLite)
	markers := []string{hourlyMigration, nodeHoursMigration, trafficGapsMigration, quotaTrafficMigration}
	for i, marker := range markers {
		markers[i] = core.Quote(marker)
	}
	db.SnapshotPrune = fmt.Sprintf("DELETE FROM records WHERE bucket='traffic' AND "+
		"(SELECT count(*) FROM records WHERE bucket='settings' AND key IN (%s))=%d;", strings.Join(markers, ","), len(markers))
	return db
}

func (a *Access) settingsPath() string { return filepath.Join(a.config.DataDir, "transport.json") }

func (a *Access) listener(handler http.Handler, state *accessState) (*http.Server, net.Listener, error) {
	listener, err := net.Listen("tcp", state.Transport.Listen)
	if err != nil {
		return nil, nil, err
	}
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 25 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 64 << 10}
	if state.Certificate != nil {
		srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return a.active.Load().Certificate, nil
		}}
		listener = newHTTPSListener(listener, srv.TLSConfig, func() string { return a.Current().PublicURL })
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
	reload := time.NewTicker(certificateReloadInterval)
	defer reload.Stop()
	for {
		select {
		case <-reload.C:
			state = a.reloadCertificate(state)
		case <-ctx.Done():
			finish, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			return srv.Shutdown(finish)
		case err = <-done:
			return err
		}
	}
}

// reloadCertificate picks up files replaced by an external renewal service.
func (a *Access) reloadCertificate(state *accessState) *accessState {
	if state.Transport.Mode != "files" {
		return state
	}
	next, err := a.validate(state.Transport)
	if err != nil {
		log.Printf("certificate reload: %v", err)
		return state
	}
	if slices.EqualFunc(next.Certificate.Certificate, state.Certificate.Certificate, bytes.Equal) {
		return state
	}
	a.active.Store(next)
	log.Printf("certificate reloaded, valid until %s", next.Certificate.Leaf.NotAfter.UTC().Format(time.RFC3339))
	return next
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

// RenewSelfSigned prepares a new certificate that takes effect at the next restart,
// so operators can distribute it to Agents while the current one is still served.
func RenewSelfSigned(c core.ServerConfig) (core.Transport, error) {
	a := &Access{config: c}
	var saved accessFile
	if err := core.Load(a.settingsPath(), &saved); err != nil {
		return core.Transport{}, err
	}
	if saved.Active.Mode != "self-signed" {
		return core.Transport{}, errors.New("only self-signed certificates can be renewed here")
	}
	next := saved.Active
	if err := a.generate(&next); err != nil {
		return core.Transport{}, err
	}
	_, err := a.validate(next)
	if err == nil {
		err = core.Save(a.settingsPath(), accessFile{Active: next, Previous: &saved.Active})
	}
	if err != nil {
		return core.Transport{}, errors.Join(err, os.RemoveAll(filepath.Dir(next.Certificate)))
	}
	return next, nil
}

// certificateWarning reports an expired or soon-to-expire certificate for the panel.
func (a *Access) certificateWarning(now time.Time) string {
	active := a.active.Load()
	if active.Certificate == nil {
		return ""
	}
	expires := active.Certificate.Leaf.NotAfter
	if expires.Sub(now) > certificateWarningPeriod {
		return ""
	}
	message := "管理端证书将于 "
	if !now.Before(expires) {
		message = "管理端证书已过期，到期时间 "
	}
	message += expires.UTC().Format(time.DateTime) + "（UTC）。证书失效后节点无法上报，连续一小时后会停止代理。"
	if active.Transport.Mode == "self-signed" {
		return message + "请在管理服务器执行 sudo sbc-control transport renew，并按帮助页的步骤更新节点。"
	}
	return message + "请更新证书。"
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
