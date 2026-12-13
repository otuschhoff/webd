package server

import (
	"bufio"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// setupTestFileTree creates a temporary directory with the following layout:
//
//	base/
//	  file.txt           (regular file with content "hello")
//	  subdir/
//	    inner.txt        (regular file with content "inner")
//	  link_inside        (symlink → file.txt, within base)
//	  link_escape        (symlink → ../secret.txt, outside base)
//	  link_abs_escape    (symlink → absolute path outside base)
//	  broken_link        (symlink → nonexistent)
//
// It also creates secret.txt one level above base.
// Returns (baseDir, secretPath).
func setupTestFileTree(t *testing.T) (baseDir, secretPath string) {
	t.Helper()
	root := t.TempDir()
	baseDir = filepath.Join(root, "base")

	if err := os.MkdirAll(filepath.Join(baseDir, "subdir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseDir, "file.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseDir, "subdir", "inner.txt"), []byte("inner"), 0o644); err != nil {
		t.Fatal(err)
	}

	secretPath = filepath.Join(root, "secret.txt")
	if err := os.WriteFile(secretPath, []byte("secret-content"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Symlink that stays inside base.
	if err := os.Symlink("file.txt", filepath.Join(baseDir, "link_inside")); err != nil {
		t.Fatal(err)
	}
	// Symlink that escapes base via relative traversal.
	if err := os.Symlink("../secret.txt", filepath.Join(baseDir, "link_escape")); err != nil {
		t.Fatal(err)
	}
	// Symlink that escapes base via absolute path.
	if err := os.Symlink(secretPath, filepath.Join(baseDir, "link_abs_escape")); err != nil {
		t.Fatal(err)
	}
	// Broken symlink (target does not exist).
	if err := os.Symlink("nonexistent_file.txt", filepath.Join(baseDir, "broken_link")); err != nil {
		t.Fatal(err)
	}

	return baseDir, secretPath
}

func TestLocalFileHandlerDirectories(t *testing.T) {
	t.Parallel()

	base, _ := setupTestFileTree(t)
	indexPath := filepath.Join(base, "subdir", "index.html")
	if err := os.WriteFile(indexPath, []byte("index fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	handler, err := newLocalFileHandler("/files", base, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		path     string
		location string
		contains string
		status   int
	}{
		{
			name: "canonical redirect", path: "/files/subdir",
			location: "/files/subdir/", status: http.StatusMovedPermanently,
		},
		{name: "directory index", path: "/files/subdir/", contains: "index fixture", status: http.StatusOK},
		{
			name: "explicit index redirect", path: "/files/subdir/index.html?view=1",
			location: "./?view=1", status: http.StatusMovedPermanently,
		},
		{name: "directory listing", path: "/files/", contains: `href="/files/subdir/"`, status: http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			handler.ServeHTTP(rec, req)
			if rec.Code != tc.status || rec.Header().Get("Location") != tc.location {
				t.Errorf("status %d and Location %q, want %d and %q",
					rec.Code, rec.Header().Get("Location"), tc.status, tc.location)
			}
			if tc.contains != "" && !strings.Contains(rec.Body.String(), tc.contains) {
				t.Errorf("body %q does not contain %q", rec.Body.String(), tc.contains)
			}
		})
	}
}

func TestLocalFileHandlerListingOrder(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "Zulu"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"Beta.txt", "alpha.txt"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	handler, err := newLocalFileHandler("/files", dir, true)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/files/", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("listing returned %d", w.Code)
	}
	body := w.Body.String()
	last := -1
	for _, href := range []string{`href="/files/Zulu/"`, `href="/files/alpha.txt"`, `href="/files/Beta.txt"`} {
		idx := strings.Index(body, href)
		if idx <= last {
			t.Fatalf("missing or out-of-order listing link %s", href)
		}
		last = idx
	}
}

func TestLocalFileHandlerIndexLinkPolicy(t *testing.T) {
	t.Parallel()

	base, outsideFile := setupTestFileTree(t)
	link := filepath.Join(base, "subdir", "index.html")
	if err := os.Symlink(filepath.Join("..", "file.txt"), link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("subdir", filepath.Join(base, "directory-link")); err != nil {
		t.Fatal(err)
	}
	handler := newTestHandler(t, base)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/directory-link/", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "hello" {
		t.Fatalf("in-tree directory and index links: got %d %q, want 200 hello", rec.Code, rec.Body.String())
	}

	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideFile, link); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name        string
		browse      bool
		status      int
		wantListing bool
	}{
		{name: "browse disabled", status: http.StatusNotFound},
		{name: "browse enabled", browse: true, status: http.StatusOK, wantListing: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			handler, err := newLocalFileHandler("/", base, tc.browse)
			if err != nil {
				t.Fatal(err)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/subdir/", nil))
			body := rec.Body.String()
			if rec.Code != tc.status {
				t.Errorf("status = %d, want %d", rec.Code, tc.status)
			}
			if got := strings.Contains(body, `href="/subdir/inner.txt"`); got != tc.wantListing {
				t.Errorf("listing = %t, want %t (body %q)", got, tc.wantListing, body)
			}
			if strings.Contains(body, "secret-content") || strings.Contains(body, outsideFile) {
				t.Error("response exposed the outside index target")
			}
		})
	}
}

func TestLocalFileHandlerUsesCurrentRoot(t *testing.T) {
	t.Parallel()

	parent := t.TempDir()
	base := filepath.Join(parent, "served")
	handler := newTestHandler(t, base)
	request := func() *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/file.txt", nil))
		return rec
	}
	if rec := request(); rec.Code != http.StatusNotFound {
		t.Fatalf("missing root status = %d, want 404", rec.Code)
	}

	writeRoot := func(body string) {
		t.Helper()
		if err := os.Mkdir(base, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(base, "file.txt"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeRoot("first")
	if rec := request(); rec.Code != http.StatusOK || rec.Body.String() != "first" {
		t.Fatalf("initial root: got %d %q, want 200 first", rec.Code, rec.Body.String())
	}
	if err := os.Rename(base, filepath.Join(parent, "previous")); err != nil {
		t.Fatal(err)
	}
	writeRoot("second")
	if rec := request(); rec.Code != http.StatusOK || rec.Body.String() != "second" {
		t.Fatalf("replacement root: got %d %q, want 200 second", rec.Code, rec.Body.String())
	}
}

// --- ServeHTTP integration tests ---

func newTestHandler(t *testing.T, baseDir string) http.Handler {
	t.Helper()
	h, err := newLocalFileHandler("/", baseDir, false)
	if err != nil {
		t.Fatalf("newLocalFileHandler: %v", err)
	}
	return h
}

func TestServeHTTP_RegularFile(t *testing.T) {
	baseDir, _ := setupTestFileTree(t)
	h := newTestHandler(t, baseDir)

	req := httptest.NewRequest(http.MethodGet, "/file.txt", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("want 200, got %d", rec.Code)
	}
	if got := rec.Body.String(); got != "hello" {
		t.Errorf("want body %q, got %q", "hello", got)
	}
}

func TestLocalFileHandlerFileResponses(t *testing.T) {
	t.Parallel()

	base, _ := setupTestFileTree(t)
	if err := os.WriteFile(filepath.Join(base, "notes%20draft.txt"), []byte("literal percent"), 0o600); err != nil {
		t.Fatal(err)
	}
	handler := newTestHandler(t, base)
	for _, tc := range []struct {
		name         string
		method       string
		path         string
		rangeHeader  string
		contentRange string
		body         string
		status       int
	}{
		{
			name: "partial content", method: http.MethodGet, path: "/file.txt", rangeHeader: "bytes=1-3",
			contentRange: "bytes 1-3/5", body: "ell", status: http.StatusPartialContent,
		},
		{name: "head", method: http.MethodHead, path: "/file.txt", status: http.StatusOK},
		{
			name: "literal percent", method: http.MethodGet, path: "/notes%2520draft.txt",
			body: "literal percent", status: http.StatusOK,
		},
		{
			name: "unsupported method", method: http.MethodPost, path: "/file.txt",
			body: "Method Not Allowed\n", status: http.StatusMethodNotAllowed,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, nil)
			if tc.rangeHeader != "" {
				req.Header.Set("Range", tc.rangeHeader)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != tc.status || rec.Body.String() != tc.body {
				t.Errorf("got %d %q, want %d %q", rec.Code, rec.Body.String(), tc.status, tc.body)
			}
			if got := rec.Header().Get("Content-Range"); got != tc.contentRange {
				t.Errorf("Content-Range = %q, want %q", got, tc.contentRange)
			}
		})
	}
}

func TestServeHTTP_SymlinkInsideBase(t *testing.T) {
	baseDir, _ := setupTestFileTree(t)
	h := newTestHandler(t, baseDir)

	req := httptest.NewRequest(http.MethodGet, "/link_inside", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK || rec.Body.String() != "hello" {
		t.Errorf("symlink inside base: got %d %q, want 200 hello", rec.Code, rec.Body.String())
	}

	if err := os.Symlink(filepath.Join(baseDir, "file.txt"), filepath.Join(baseDir, "absolute-link")); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/absolute-link", nil))
	if rec.Code != http.StatusForbidden {
		t.Errorf("absolute in-tree link: got %d, want 403", rec.Code)
	}
}

// TestServeHTTP_SymlinkEscapeRelativeBlocked is the HTTP-level regression test
// for the symlink escape vulnerability. Before the fix, GET /link_escape would
// return 200 and serve the content of ../secret.txt (outside the base dir).
// After the fix, it must return 403 Forbidden.
func TestServeHTTP_SymlinkEscapeRelativeBlocked(t *testing.T) {
	baseDir, _ := setupTestFileTree(t)
	h := newTestHandler(t, baseDir)

	req := httptest.NewRequest(http.MethodGet, "/link_escape", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Errorf("relative symlink escape: want 403, got %d (body: %s)", rec.Code, rec.Body.String())
	}
	// The response must not contain the secret file's content.
	if strings.Contains(rec.Body.String(), "secret-content") {
		t.Error("secret file content was leaked via relative symlink escape")
	}
}

// TestServeHTTP_SymlinkEscapeAbsoluteBlocked mirrors the above for absolute
// symlink targets.
func TestServeHTTP_SymlinkEscapeAbsoluteBlocked(t *testing.T) {
	baseDir, _ := setupTestFileTree(t)
	h := newTestHandler(t, baseDir)

	req := httptest.NewRequest(http.MethodGet, "/link_abs_escape", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Errorf("absolute symlink escape: want 403, got %d (body: %s)", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "secret-content") {
		t.Error("secret file content was leaked via absolute symlink escape")
	}
}

// TestServeHTTP_BrokenSymlinkReturns404 checks that a broken symlink inside the
// base directory produces 404, not 403, so callers can distinguish "does not
// exist" from "access denied".
func TestServeHTTP_BrokenSymlinkReturns404(t *testing.T) {
	baseDir, _ := setupTestFileTree(t)
	h := newTestHandler(t, baseDir)

	req := httptest.NewRequest(http.MethodGet, "/broken_link", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Errorf("broken symlink: want 404, got %d", rec.Code)
	}
}

func TestServeHTTP_PathTraversalBlocked(t *testing.T) {
	baseDir, _ := setupTestFileTree(t)
	h := newTestHandler(t, baseDir)

	// Parent components in the decoded URL are invalid, not silently cleaned.
	for _, path := range []string{"/../secret.txt", "/%2e%2e/secret.txt"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Errorf("path %q: got %d, want 400", path, rec.Code)
		}
		if strings.Contains(rec.Body.String(), "secret-content") {
			t.Errorf("path traversal %q: secret file content leaked", path)
		}
	}
}

// --- statusRecorder tests ---

// hijackableRecorder wraps httptest.ResponseRecorder and implements
// http.Hijacker so we can verify that statusRecorder.Hijack delegates correctly.
type hijackableRecorder struct {
	*httptest.ResponseRecorder
	hijackCalled bool
}

func (h *hijackableRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h.hijackCalled = true
	return nil, nil, nil
}

// TestStatusRecorder_HijackDelegates is the regression test for WebSocket
// proxy failures caused by statusRecorder not implementing http.Hijacker.
// Before the fix, the WebSocket proxy would error with
// "can't switch protocols using non-Hijacker ResponseWriter type *server.statusRecorder".
func TestStatusRecorder_HijackDelegates(t *testing.T) {
	inner := &hijackableRecorder{ResponseRecorder: httptest.NewRecorder()}
	var rw http.ResponseWriter = &statusRecorder{ResponseWriter: inner}

	hijacker, ok := rw.(http.Hijacker)
	if !ok {
		t.Fatal("statusRecorder does not implement http.Hijacker")
	}
	if _, _, err := hijacker.Hijack(); err != nil {
		t.Fatalf("Hijack() unexpected error: %v", err)
	}
	if !inner.hijackCalled {
		t.Error("Hijack() was not delegated to the underlying ResponseWriter")
	}
}

// TestStatusRecorder_HijackErrorsWhenNotSupported verifies that Hijack returns
// an error (rather than panicking) when the underlying ResponseWriter does not
// implement http.Hijacker.
func TestStatusRecorder_HijackErrorsWhenNotSupported(t *testing.T) {
	var rw http.ResponseWriter = &statusRecorder{ResponseWriter: httptest.NewRecorder()}

	hijacker, ok := rw.(http.Hijacker)
	if !ok {
		t.Fatal("statusRecorder does not implement http.Hijacker")
	}
	_, _, err := hijacker.Hijack()
	if err == nil {
		t.Error("expected error when underlying ResponseWriter is not a Hijacker, got nil")
	}
}
