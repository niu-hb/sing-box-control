package sbccore

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"sing-box-control/internal/protocol"
)

const (
	SocketPath      = "/run/sing-box-control-core/control.sock"
	MaxSnapshotSize = 2 << 20
)

func (r *Runtime) Serve(ctx context.Context, path string) error {
	if !filepath.IsAbs(path) {
		return errors.New("core management socket needs an absolute path")
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	if err = os.Chmod(path, 0660); err != nil {
		return errors.Join(err, l.Close())
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(r.Status()); err != nil {
			log.Printf("core status response: %v", err)
		}
	})
	mux.HandleFunc("PUT /authorization", r.applyRequest)
	mux.HandleFunc("DELETE /authorization", func(w http.ResponseWriter, _ *http.Request) {
		if err := r.Clear(); err != nil {
			log.Printf("clear saved core authorization: %v", err)
			http.Error(w, "saved authorization not cleared", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /counters", r.countersRequest)
	mux.HandleFunc("POST /counters/ack", r.ackRequest)
	server := &http.Server{Handler: mux, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 8 * time.Second, WriteTimeout: 8 * time.Second}
	context.AfterFunc(ctx, func() {
		if err := server.Close(); err != nil {
			log.Printf("close core management socket: %v", err)
		}
	})
	go func() {
		if err := server.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("core management socket: %v", err)
		}
	}()
	return nil
}

func (r *Runtime) countersRequest(w http.ResponseWriter, req *http.Request) {
	query := req.URL.Query()
	after, err := strconv.ParseUint(query.Get("after"), 10, 64)
	through, throughErr := strconv.ParseUint(query.Get("through"), 10, 64)
	if err != nil || throughErr != nil || (through > 0 && after > through) {
		http.Error(w, "invalid counter cursor", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(r.counterPage(after, through)); err != nil {
		log.Printf("core counters response: %v", err)
	}
}

func (r *Runtime) ackRequest(w http.ResponseWriter, req *http.Request) {
	var ack protocol.CoreCounterAck
	d := json.NewDecoder(http.MaxBytesReader(w, req.Body, MaxSnapshotSize))
	d.DisallowUnknownFields()
	if d.Decode(&ack) != nil || d.Decode(new(any)) != io.EOF || len(ack.Counters) > protocol.CoreCounterPageSize {
		http.Error(w, "invalid counter acknowledgment", http.StatusBadRequest)
		return
	}
	if !r.acknowledgeCounters(ack) {
		http.Error(w, "core generation changed", http.StatusConflict)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (r *Runtime) applyRequest(w http.ResponseWriter, req *http.Request) {
	var desired protocol.CoreAuthorization
	d := json.NewDecoder(http.MaxBytesReader(w, req.Body, MaxSnapshotSize))
	d.DisallowUnknownFields()
	if d.Decode(&desired) != nil || d.Decode(new(any)) != io.EOF {
		http.Error(w, protocol.AuthorizationInvalidSnapshot.Error(), http.StatusBadRequest)
		return
	}
	if err := r.Apply(desired); err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
