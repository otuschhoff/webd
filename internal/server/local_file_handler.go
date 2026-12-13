package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/a-h/templ"
)

// localFileHandler serves relative symlinks contained by the configured root.
// Absolute links are not served, even when their target is inside the root.
type localFileHandler struct {
	routePrefix string
	basePath    string
	browse      bool
}

type localDirEntry struct {
	sortName string
	Name     string
	Href     string
	Type     string
	Size     string
	ModTime  string
}

func newLocalFileHandler(routePrefix, basePath string, browse bool) (http.Handler, error) {
	absBasePath, err := filepath.Abs(filepath.Clean(strings.TrimSpace(basePath)))
	if err != nil {
		return nil, fmt.Errorf("resolve base path: %w", err)
	}
	if absBasePath == "" || !filepath.IsAbs(absBasePath) {
		return nil, fmt.Errorf("base path must be absolute")
	}
	prefix := strings.TrimSpace(routePrefix)
	if prefix == "" {
		prefix = "/"
	}
	return &localFileHandler{
		routePrefix: prefix,
		basePath:    absBasePath,
		browse:      browse,
	}, nil
}

func (h *localFileHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	relPath, ok := localFileRelativePath(r.URL.Path, h.routePrefix)
	if !ok {
		http.NotFound(w, r)
		return
	}

	name, err := localRootName(relPath)
	if err != nil {
		http.Error(w, "invalid URL path", http.StatusBadRequest)
		return
	}

	// The handler stores only the configured path; each request owns its root and
	// observes the directory currently configured there without pinning a snapshot.
	root, err := os.OpenRoot(h.basePath)
	if err != nil {
		writeLocalOpenError(w, r, err)
		return
	}
	defer closeLocalHandle(r.Context(), root)

	file, info, err := openLocalEntry(root, name)
	if err != nil {
		writeLocalOpenError(w, r, err)
		return
	}
	defer closeLocalHandle(r.Context(), file)

	if !info.IsDir() {
		switch {
		case strings.HasSuffix(r.URL.Path, "/index.html"):
			redirectLocalFile(w, r, "./")
		case strings.HasSuffix(r.URL.Path, "/"):
			redirectLocalFile(w, r, "../"+path.Base(r.URL.EscapedPath()))
		default:
			serveLocalContent(w, r, file, info)
		}
		return
	}

	h.serveDirectory(w, r, root, file, name)
}

func (h *localFileHandler) serveDirectory(w http.ResponseWriter, r *http.Request, root *os.Root, dir *os.File, name string) {
	if !strings.HasSuffix(r.URL.Path, "/") {
		location := "/" + strings.TrimLeft(r.URL.EscapedPath(), "/") + "/"
		//nolint:gosec // The escaped Location has exactly one leading slash and cannot carry an authority.
		http.Redirect(w, r, location, http.StatusMovedPermanently)
		return
	}

	// Look up the index from the configured root, not a new root at dir:
	// an in-tree relative link may legitimately point to a sibling directory.
	index, info, err := openLocalEntry(root, filepath.Join(name, "index.html"))
	if err == nil {
		defer closeLocalHandle(r.Context(), index)
		if info.Mode().IsRegular() {
			serveLocalContent(w, r, index, info)
			return
		}
	}

	if !h.browse {
		http.NotFound(w, r)
		return
	}
	serveDirectoryListing(w, r, root, dir, name)
}

func writeLocalOpenError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, os.ErrNotExist) {
		http.NotFound(w, r)
		return
	}
	http.Error(w, "Forbidden", http.StatusForbidden)
}

func closeLocalHandle(ctx context.Context, handle io.Closer) {
	if err := handle.Close(); err != nil {
		slog.WarnContext(ctx, "close local file handle", "error", err)
	}
}

func openLocalEntry(root *os.Root, name string) (*os.File, os.FileInfo, error) {
	// A FIFO substituted at the path must not hold an HTTP worker at open.
	file, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("open local entry: %w", err)
	}

	info, err := file.Stat()
	if err != nil {
		return nil, nil, errors.Join(fmt.Errorf("stat open local entry: %w", err), file.Close())
	}
	if !info.Mode().IsRegular() && !info.IsDir() {
		err := fmt.Errorf("unsupported open local entry type: %w", os.ErrPermission)
		return nil, nil, errors.Join(err, file.Close())
	}
	return file, info, nil
}

func serveLocalContent(w http.ResponseWriter, r *http.Request, file *os.File, info os.FileInfo) {
	http.ServeContent(
		w,
		r,
		info.Name(),
		info.ModTime(),
		file,
	)
}

func redirectLocalFile(w http.ResponseWriter, r *http.Request, location string) {
	if r.URL.RawQuery != "" {
		location += "?" + r.URL.RawQuery
	}
	w.Header().Set("Location", location)
	w.WriteHeader(http.StatusMovedPermanently)
}

func localRootName(relPath string) (string, error) {
	// URL.Path is already decoded by net/http. Do not interpret literal percent
	// escapes a second time or normalize away a parent component.
	for part := range strings.SplitSeq(relPath, "/") {
		if part == ".." {
			return "", fmt.Errorf("parent component in URL path")
		}
	}
	name, err := filepath.Localize(path.Clean(strings.TrimLeft(relPath, "/")))
	if err != nil {
		return "", fmt.Errorf("localize URL path: %w", err)
	}
	return name, nil
}

func localFileRelativePath(requestPath, routePrefix string) (string, bool) {
	if routePrefix == "/" {
		return strings.TrimPrefix(requestPath, "/"), true
	}
	if !strings.HasPrefix(requestPath, routePrefix) {
		return "", false
	}
	rel := strings.TrimPrefix(requestPath, routePrefix)
	return strings.TrimPrefix(rel, "/"), true
}

func serveDirectoryListing(w http.ResponseWriter, r *http.Request, root *os.Root, dir *os.File, dirName string) {
	// Enumerate names from the open directory. At the Go floor, Readdir and
	// DirEntry.Info can look up metadata using the file's pathname.
	names, err := dir.Readdirnames(-1)
	if err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	baseURLPath := "/" + strings.TrimLeft(r.URL.EscapedPath(), "/")

	rows := make([]localDirEntry, 0, len(names))
	for _, name := range names {
		// Show link entries themselves, without fetching their targets' metadata.
		info, infoErr := root.Lstat(filepath.Join(dirName, name))
		if infoErr != nil {
			continue
		}

		displayName := name
		entryType := "file"
		size := strconv.FormatInt(info.Size(), 10)
		if info.IsDir() {
			displayName += "/"
			entryType = "dir"
			size = "-"
		}

		hrefName := url.PathEscape(name)
		if info.IsDir() {
			hrefName += "/"
		}

		rows = append(rows, localDirEntry{
			sortName: strings.ToLower(displayName),
			Name:     displayName,
			Href:     baseURLPath + hrefName,
			Type:     entryType,
			Size:     size,
			ModTime:  info.ModTime().UTC().Format(time.RFC3339),
		})
	}

	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Type != rows[j].Type {
			return rows[i].Type == "dir"
		}
		return rows[i].sortName < rows[j].sortName
	})

	component := renderDirectoryListingComponent(r.URL.Path, rows)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := component.Render(templ.InitializeContext(r.Context()), w); err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
}

func renderDirectoryListingComponent(urlPath string, rows []localDirEntry) templ.Component {
	return templ.ComponentFunc(func(_ context.Context, w io.Writer) error {
		if _, err := io.WriteString(w, "<!doctype html><html><head><meta charset=\"utf-8\"><title>Directory listing</title><style>body{font-family:sans-serif;margin:24px;}table{border-collapse:collapse;width:100%;}th,td{border:1px solid #ddd;padding:8px;text-align:left;}th{background:#f3f3f3;}tr:nth-child(even){background:#fafafa;}a{text-decoration:none;}</style></head><body>"); err != nil {
			return fmt.Errorf("write directory listing header: %w", err)
		}
		if _, err := io.WriteString(w, "<h1>Directory listing for "+templ.EscapeString(urlPath)+"</h1><table><thead><tr><th>Name</th><th>Type</th><th>Size (bytes)</th><th>Modified (UTC)</th></tr></thead><tbody>"); err != nil {
			return fmt.Errorf("write directory listing table header: %w", err)
		}
		for _, row := range rows {
			if _, err := io.WriteString(w, "<tr><td><a href=\""+templ.EscapeString(row.Href)+"\">"+templ.EscapeString(row.Name)+"</a></td><td>"+templ.EscapeString(row.Type)+"</td><td>"+templ.EscapeString(row.Size)+"</td><td>"+templ.EscapeString(row.ModTime)+"</td></tr>"); err != nil {
				return fmt.Errorf("write directory listing row: %w", err)
			}
		}
		if _, err := io.WriteString(w, "</tbody></table></body></html>"); err != nil {
			return fmt.Errorf("write directory listing footer: %w", err)
		}
		return nil
	})
}
