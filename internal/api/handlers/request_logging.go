package handlers

import (
	"net/http"
	"strings"

	chimw "github.com/go-chi/chi/v5/middleware"
)

// Redact bearer grants on a copy so storage handlers can verify the original URL.
type pathOnlyLogFormatter struct {
	chimw.DefaultLogFormatter
}

func (f *pathOnlyLogFormatter) NewLogEntry(r *http.Request) chimw.LogEntry {
	safeRequest := *r
	safeRequest.RemoteAddr = clientIPForRecords(r, r.RemoteAddr)
	safeURL := *r.URL
	safeURL.RawQuery = ""
	safeURL.ForceQuery = false
	safeURL.Fragment = ""
	safeURL.User = nil
	// Clients append a blob hash to the manifest's base URL. Its path includes
	// a grant that authorizes access to the whole manifest.
	if strings.HasPrefix(safeURL.Path, "/api/v1/patch-assets/") {
		safeURL.Path = "/api/v1/patch-assets/redacted"
		safeURL.RawPath = ""
	}
	safeRequest.URL = &safeURL
	safeRequest.RequestURI = safeURL.EscapedPath()
	if safeRequest.RequestURI == "" {
		safeRequest.RequestURI = "/"
	}
	return f.DefaultLogFormatter.NewLogEntry(&safeRequest)
}

func pathOnlyRequestLogger(logger chimw.LoggerInterface) func(http.Handler) http.Handler {
	return chimw.RequestLogger(&pathOnlyLogFormatter{
		DefaultLogFormatter: chimw.DefaultLogFormatter{Logger: logger, NoColor: true},
	})
}
