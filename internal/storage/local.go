package storage

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// LocalStore implements Store using the local filesystem.
// Release artifacts go under <baseDir>/releases/; patch artifacts
// under <baseDir>/patches/. Both namespaces require expiring download grants.
// Original patches use the private releases namespace; patches holds ciphertext.
type LocalStore struct {
	baseDir       string
	syncDirectory func(string) error
	// serverBaseURL is the external URL of this server (e.g. http://localhost:8080).
	// Used when generating download URLs for device-side patch checks.
	serverBaseURL string
	uploadSecret  string // also signs private download grants
}

// NewLocalStore creates a local-filesystem storage backend.
// baseDir is created automatically if it does not exist.
func NewLocalStore(baseDir, serverBaseURL, uploadSecret string) (*LocalStore, error) {
	abs, err := filepath.Abs(baseDir)
	if err != nil {
		return nil, fmt.Errorf("local storage: %w", err)
	}
	if err := os.MkdirAll(filepath.Join(abs, "releases"), 0o755); err != nil {
		return nil, fmt.Errorf("local storage: create releases dir: %w", err)
	}
	if err := os.MkdirAll(filepath.Join(abs, "patches"), 0o755); err != nil {
		return nil, fmt.Errorf("local storage: create patches dir: %w", err)
	}
	if serverBaseURL == "" {
		serverBaseURL = "http://localhost:8080"
	}
	return &LocalStore{baseDir: abs, syncDirectory: syncDir, serverBaseURL: serverBaseURL, uploadSecret: uploadSecret}, nil
}

func (s *LocalStore) BackendName() string { return "Local filesystem" }

// GeneratePresignedUploadURL returns a server endpoint URL that the
// CLI can POST the artifact to.  The upload handler (registered on
// the router) writes the file to disk.
func (s *LocalStore) GeneratePresignedUploadURL(_ context.Context, objectKey string, isPublic bool, expiry time.Duration, size ...int64) (string, error) {
	scope := "releases"
	if isPublic {
		scope = "patches"
	}
	if !validUploadKey(scope, objectKey) {
		return "", fmt.Errorf("invalid upload object key")
	}
	if len(size) > 1 {
		return "", fmt.Errorf("invalid upload size argument")
	}
	if len(size) == 1 {
		return (UploadProxyConfig{BaseURL: s.serverBaseURL, Secret: s.uploadSecret}).generate(scope, objectKey, expiry, size[0])
	}
	if s.uploadSecret == "" {
		return "", fmt.Errorf("local storage: upload signing secret is not configured")
	}
	if expiry <= 0 {
		return "", fmt.Errorf("local storage: upload expiry must be positive")
	}
	base, err := s.transferURL("upload", scope, objectKey)
	if err != nil {
		return "", err
	}
	expires := time.Now().Add(expiry).Unix()
	base.RawQuery = url.Values{"expires": {strconv.FormatInt(expires, 10)}, "token": {s.signUpload(scope, objectKey, expires)}}.Encode()
	return base.String(), nil
}

// GeneratePresignedDownloadURL grants expiring read access independently of upload URLs.
func (s *LocalStore) GeneratePresignedDownloadURL(_ context.Context, objectKey string, isPublic bool, expiry time.Duration) (string, error) {
	if s.uploadSecret == "" {
		return "", fmt.Errorf("local storage: download signing secret is not configured")
	}
	if expiry <= 0 {
		return "", fmt.Errorf("local storage: download expiry must be positive")
	}
	scope := "releases"
	if isPublic {
		scope = "patches"
	}
	if _, err := s.objectPath(scope, objectKey); err != nil {
		return "", err
	}
	expires := time.Now().Add(expiry).Unix()
	base, err := s.transferURL("dl", scope, objectKey)
	if err != nil {
		return "", err
	}
	base.RawQuery = url.Values{"expires": {strconv.FormatInt(expires, 10)}, "token": {s.signDownload(scope, objectKey, expires)}}.Encode()
	return base.String(), nil
}

func (s *LocalStore) transferURL(operation, scope, objectKey string) (*url.URL, error) {
	base, err := url.Parse(s.serverBaseURL)
	if err != nil {
		return nil, err
	}
	base.Path = strings.TrimRight(base.Path, "/") + "/storage/" + operation + "/" + scope + "/" + objectKey
	base.RawPath = ""
	base.RawQuery = ""
	base.Fragment = ""
	return base, nil
}

// GeneratePublicDownloadURL returns a public download URL for a patch.
func (s *LocalStore) GeneratePublicDownloadURL(_ context.Context, objectKey string) (string, error) {
	return fmt.Sprintf("%s/storage/dl/patches/%s", s.serverBaseURL, objectKey), nil
}

// UploadObject writes data directly to the local filesystem.
func (s *LocalStore) UploadObject(_ context.Context, objectKey string, reader io.Reader, _ int64, _ string, isPublic bool) error {
	if reservedObject(objectKey) {
		return ErrImmutable
	}
	scope := "releases"
	if isPublic {
		scope = "patches"
	}
	if !validObjectKey(scope, objectKey) {
		return fmt.Errorf("local storage: invalid object key")
	}
	root, err := s.openScopeRoot(scope)
	if err != nil {
		return fmt.Errorf("local storage: %w", err)
	}
	defer root.Close()
	if err := rejectSymlinks(root, objectKey, true); err != nil {
		return err
	}
	parent := path.Dir(objectKey)
	if parent != "." {
		if err := root.MkdirAll(parent, 0o755); err != nil {
			return fmt.Errorf("local storage: %w", err)
		}
		if err := rejectSymlinks(root, objectKey, true); err != nil {
			return err
		}
	}
	f, tmpRel, err := createTempInRoot(root, parent, ".upload-")
	if err != nil {
		return fmt.Errorf("local storage: %w", err)
	}
	defer root.Remove(tmpRel)
	if _, err := io.Copy(f, reader); err != nil {
		f.Close()
		return fmt.Errorf("local storage: write: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("local storage: close: %w", err)
	}
	if err := root.Rename(tmpRel, objectKey); err != nil {
		return fmt.Errorf("local storage: publish: %w", err)
	}

	return nil
}

// GetObject reads an object from the local filesystem.
func (s *LocalStore) GetObject(_ context.Context, objectKey string, isPublic bool) (io.ReadCloser, error) {
	scope := "releases"
	if isPublic {
		scope = "patches"
	}
	if !validObjectKey(scope, objectKey) {
		return nil, fmt.Errorf("local storage: invalid object key")
	}
	root, err := s.openScopeRoot(scope)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	if err := rejectSymlinks(root, objectKey, false); err != nil {
		return nil, err
	}
	f, err := root.Open(objectKey)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		f.Close()
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("local storage: object is not a regular file")
	}
	return f, nil
}

// BaseDir returns the absolute base directory.
func (s *LocalStore) BaseDir() string { return s.baseDir }

func (s *LocalStore) ValidateUploadToken(scope, objectKey, token string, expires int64, size ...int64) bool {
	if len(size) > 1 {
		return false
	}
	if len(size) == 1 {
		return (UploadProxyConfig{BaseURL: s.serverBaseURL, Secret: s.uploadSecret}).validate(scope, objectKey, token, expires, size[0])
	}
	if !validUploadKey(scope, objectKey) {
		return false
	}
	if s.uploadSecret == "" || token == "" || expires <= time.Now().Unix() {
		return false
	}
	expected := s.signUpload(scope, objectKey, expires)
	return hmac.Equal([]byte(token), []byte(expected))
}

func (s *LocalStore) ValidateDownloadToken(scope, objectKey, token string, expires int64) bool {
	if !validObjectKey(scope, objectKey) || s.uploadSecret == "" || token == "" || expires <= time.Now().Unix() {
		return false
	}
	return hmac.Equal([]byte(token), []byte(s.signDownload(scope, objectKey, expires)))
}
func (s *LocalStore) signDownload(scope, objectKey string, expires int64) string {
	mac := hmac.New(sha256.New, []byte(s.uploadSecret))
	io.WriteString(mac, "download\n"+scope+"\n"+objectKey+"\n"+strconv.FormatInt(expires, 10))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (s *LocalStore) signUpload(scope, objectKey string, expires int64) string {
	mac := hmac.New(sha256.New, []byte(s.uploadSecret))
	io.WriteString(mac, scope)
	io.WriteString(mac, "\n")
	io.WriteString(mac, objectKey)
	io.WriteString(mac, "\n")
	io.WriteString(mac, strconv.FormatInt(expires, 10))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func validObjectKey(scope, objectKey string) bool {
	if (scope != "releases" && scope != "patches") || objectKey == "" ||
		strings.HasPrefix(objectKey, "/") || filepath.IsAbs(objectKey) || filepath.VolumeName(objectKey) != "" ||
		strings.ContainsRune(objectKey, '\\') || strings.IndexFunc(objectKey, unicode.IsControl) >= 0 {
		return false
	}
	for _, part := range strings.Split(objectKey, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

func (s *LocalStore) openScopeRoot(scope string) (*os.Root, error) {
	if scope != "releases" && scope != "patches" {
		return nil, fmt.Errorf("local storage: invalid scope")
	}
	return os.OpenRoot(filepath.Join(s.baseDir, scope))
}

func rejectSymlinks(root *os.Root, objectKey string, allowMissingLeaf bool) error {
	parts := strings.Split(objectKey, "/")
	prefix := ""
	for i, part := range parts {
		if i == 0 {
			prefix = part
		} else {
			prefix += "/" + part
		}
		info, err := root.Lstat(prefix)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) && allowMissingLeaf {
				return nil
			}
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("local storage: symlink not allowed")
		}
		if i < len(parts)-1 {
			if !info.IsDir() {
				return fmt.Errorf("local storage: invalid object path")
			}
		} else if !info.Mode().IsRegular() {
			return fmt.Errorf("local storage: object is not a regular file")
		}
	}
	return nil
}

func createTempInRoot(root *os.Root, dir, prefix string) (*os.File, string, error) {
	var b [12]byte
	for attempt := 0; attempt < 8; attempt++ {
		if _, err := rand.Read(b[:]); err != nil {
			return nil, "", err
		}
		name := prefix + hex.EncodeToString(b[:])
		if dir != "" && dir != "." {
			name = dir + "/" + name
		}
		f, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return nil, "", err
		}
		return f, name, nil
	}
	return nil, "", fmt.Errorf("could not create temporary file")
}

func (s *LocalStore) statRegular(scope, objectKey string) (os.FileInfo, error) {
	if !validObjectKey(scope, objectKey) {
		return nil, fmt.Errorf("local storage: invalid object key")
	}
	root, err := s.openScopeRoot(scope)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	if err := rejectSymlinks(root, objectKey, false); err != nil {
		return nil, err
	}
	return root.Lstat(objectKey)
}

func (s *LocalStore) removeObject(scope, objectKey string) error {
	if !validObjectKey(scope, objectKey) {
		return fmt.Errorf("local storage: invalid object key")
	}
	root, err := s.openScopeRoot(scope)
	if err != nil {
		return err
	}
	defer root.Close()
	if err := rejectSymlinks(root, objectKey, false); err != nil {
		return err
	}
	return root.Remove(objectKey)
}

func (s *LocalStore) objectPath(scope, objectKey string) (string, error) {
	if !validObjectKey(scope, objectKey) {
		return "", fmt.Errorf("local storage: invalid object key")
	}
	cleanKey := filepath.Clean(filepath.FromSlash(objectKey))
	if cleanKey == "." || cleanKey == ".." || strings.HasPrefix(cleanKey, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("local storage: invalid object key")
	}
	root := filepath.Join(s.baseDir, scope)
	target := filepath.Join(root, cleanKey)
	rel, err := filepath.Rel(root, target)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("local storage: invalid object key")
	}
	return target, nil
}
