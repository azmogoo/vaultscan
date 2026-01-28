package walker

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// File represents a readable source file candidate.
type File struct {
	Path string
	Size int64
}

// Options tune directory traversal.
type Options struct {
	MaxFileSize int64
	Extensions  []string
}

// Walk traverses root and yields files matching extension filters.
func Walk(root string, opts Options, skip func(string) bool) ([]File, error) {
	info, err := os.Stat(root)
	if err != nil {
		return nil, err
	}

	var files []File
	if !info.IsDir() {
		if skip != nil && skip(root) {
			return files, nil
		}
		if allowed(root, opts) {
			files = append(files, File{Path: root, Size: info.Size()})
		}
		return files, nil
	}

	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			base := filepath.Base(path)
			if base == ".git" || base == "node_modules" || base == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		if skip != nil && skip(path) {
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return nil
		}
		if opts.MaxFileSize > 0 && fi.Size() > opts.MaxFileSize {
			return nil
		}
		if !allowed(path, opts) {
			return nil
		}
		files = append(files, File{Path: path, Size: fi.Size()})
		return nil
	})
	return files, err
}

func allowed(path string, opts Options) bool {
	if len(opts.Extensions) == 0 {
		return true
	}
	ext := strings.ToLower(filepath.Ext(path))
	for _, want := range opts.Extensions {
		if ext == want {
			return true
		}
	}
	return false
}

// DefaultExtensions covers common config and source files.
func DefaultExtensions() []string {
	return []string{
		".go", ".py", ".js", ".ts", ".tsx", ".jsx", ".rb", ".php",
		".yaml", ".yml", ".json", ".toml", ".env", ".sh", ".sql",
		".xml", ".properties", ".ini", ".tf", ".md",
	}
}
