package server

import "net/http"

func (s *Server) notFound(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	if r.Method != http.MethodHead {
		s.render(w, "not-found.html", nil)
	}
}

// The router can also produce canonical redirects and 405 responses. Only its
// unmatched browser requests use the HTML error page.
func (s *Server) serveBrowserFallback(mux *http.ServeMux, w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	if _, pattern := mux.Handler(r); pattern != "" {
		return false
	}
	alternate := r.Clone(r.Context())
	alternate.Method = http.MethodPost
	if _, pattern := mux.Handler(alternate); pattern != "" {
		return false
	}
	s.notFound(w, r)
	return true
}
