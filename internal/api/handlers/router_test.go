package handlers

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"gopkg.in/yaml.v3"
)

func TestOpenAPISpecRoutes(t *testing.T) {
	router := NewRouter(nil, nil, nil, nil, "", PatchDeliveryConfig{})

	for _, path := range []string{"/openapi.yaml", "/api/v1/openapi.yaml"} {
		t.Run(path, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, path, nil)
			response := httptest.NewRecorder()

			router.ServeHTTP(response, request)

			if response.Code != http.StatusOK {
				t.Fatalf("status = %d, want %d", response.Code, http.StatusOK)
			}
			if contentType := response.Header().Get("Content-Type"); !strings.Contains(contentType, "application/yaml") {
				t.Fatalf("Content-Type = %q, want application/yaml", contentType)
			}
			body := response.Body.String()
			for _, required := range []string{
				"openapi: 3.1.0",
				"/api/v1/patches/check:",
				"/openapi.yaml:",
			} {
				if !strings.Contains(body, required) {
					t.Fatalf("spec body missing %q", required)
				}
			}
		})
	}
}

// Exercise the mounted routes, including modules that register their own handlers.
// A missing auth middleware must fail even if the handler later checks app access.
func TestOpenAPIAuthenticatedManagementRoutes(t *testing.T) {
	var spec struct {
		Paths map[string]map[string]any `yaml:"paths"`
	}
	if err := yaml.Unmarshal(openAPISpec, &spec); err != nil {
		t.Fatal(err)
	}
	router := NewRouter(nil, nil, nil, nil, "", PatchDeliveryConfig{})
	param := regexp.MustCompile(`\{[^}]+\}`)
	err := chi.Walk(router, func(method, path string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		if !strings.HasPrefix(path, "/api/v1/apps") && !strings.HasPrefix(path, "/api/v1/organizations") &&
			!strings.HasPrefix(path, "/api/v1/enterprises") && !strings.HasPrefix(path, "/api/v1/users") && path != "/api/v1/plan" {
			return nil
		}
		if _, ok := spec.Paths[path][strings.ToLower(method)]; !ok {
			t.Errorf("OpenAPI missing %s %s", method, path)
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, httptest.NewRequest(method, param.ReplaceAllString(path, "1"), nil))
		if response.Code != http.StatusUnauthorized {
			t.Errorf("%s %s without bearer token returned %d, want 401", method, path, response.Code)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
