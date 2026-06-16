// Package resolver walks directory trees and streams FileUnit records to scan.
package resolver

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	ignore "github.com/sabhiram/go-gitignore"
)

// FileUnit represents a single file discovered during directory traversal.
type FileUnit struct {
	Path    string // absolute path
	RelPath string // relative to the scan root
	Size    int64
	// Language is filled in by the detector after resolution.
	Language string
}

// Options controls the resolver's traversal behaviour.
type Options struct {
	// Include is a list of glob patterns; only matching paths are included.
	// Empty means "include all".
	Include []string
	// Exclude is a list of glob patterns to skip.
	Exclude []string
	// MaxFileSize skips files larger than this (0 → 10 MB default).
	MaxFileSize int64
	// FollowSymlinks enables following symbolic links.
	FollowSymlinks bool
	// RespectIgnore reads .gitignore and .sastignore files.
	RespectIgnore bool
}

const defaultMaxFileSize = 10 * 1024 * 1024 // 10 MB

// alwaysSkipDirs are directories that are always excluded.
var alwaysSkipDirs = map[string]bool{
	".git":          true,
	".svn":          true,
	".hg":           true,
	"node_modules":  true,
	"vendor":        true,
	".idea":         true,
	".vscode":       true,
	"__pycache__":   true,
	".mypy_cache":   true,
	".pytest_cache": true,
	"dist":          true,
	"build":         true,
	"target":        true,
	".tox":          true,
}

// Resolver streams FileUnit records for a set of root paths.
type Resolver interface {
	Resolve(ctx context.Context, roots []string) (<-chan FileUnit, <-chan error)
}

type resolver struct {
	opts Options
}

// New creates a new Resolver.
func New(opts Options) Resolver {
	if opts.MaxFileSize <= 0 {
		opts.MaxFileSize = defaultMaxFileSize
	}
	return &resolver{opts: opts}
}

// Resolve walks each root and emits FileUnit records on the returned channel.
// Errors during traversal are emitted on the errors channel. Both channels
// are closed when all roots have been processed.
func (r *resolver) Resolve(ctx context.Context, roots []string) (<-chan FileUnit, <-chan error) {
	files := make(chan FileUnit, 64)
	errs := make(chan error, 8)

	go func() {
		defer close(files)
		defer close(errs)

		for _, root := range roots {
			if err := ctx.Err(); err != nil {
				return
			}

			absRoot, err := filepath.Abs(root)
			if err != nil {
				errs <- err
				continue
			}

			info, err := os.Stat(absRoot)
			if err != nil {
				errs <- err
				continue
			}

			if !info.IsDir() {
				// Single file
				unit := FileUnit{
					Path:    absRoot,
					RelPath: filepath.Base(absRoot),
					Size:    info.Size(),
				}
				select {
				case files <- unit:
				case <-ctx.Done():
					return
				}
				continue
			}

			// Load ignore matchers for this root
			gi := r.loadIgnoreFile(filepath.Join(absRoot, ".gitignore"))
			si := r.loadIgnoreFile(filepath.Join(absRoot, ".sastignore"))

			if err := r.walk(ctx, absRoot, absRoot, gi, si, files, errs); err != nil {
				errs <- err
			}
		}
	}()

	return files, errs
}

// walk recursively visits a directory.
func (r *resolver) walk(
	ctx context.Context,
	root, dir string,
	gi, si *ignore.GitIgnore,
	files chan<- FileUnit,
	errs chan<- error,
) error {
	return filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			errs <- err
			return nil // continue
		}

		if ctx.Err() != nil {
			return ctx.Err()
		}

		relPath, _ := filepath.Rel(root, path)

		if d.IsDir() {
			if path == dir {
				return nil // don't skip the root itself
			}
			if alwaysSkipDirs[d.Name()] {
				return filepath.SkipDir
			}
			if r.isExcluded(relPath, d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}

		// Skip symlinks if not following
		if !r.opts.FollowSymlinks && d.Type()&fs.ModeSymlink != 0 {
			return nil
		}

		// Apply gitignore / sastignore
		if r.opts.RespectIgnore {
			if gi != nil && gi.MatchesPath(relPath) {
				return nil
			}
			if si != nil && si.MatchesPath(relPath) {
				return nil
			}
		}

		// Apply user excludes
		if r.isExcluded(relPath, d.Name()) {
			return nil
		}

		info, err := d.Info()
		if err != nil {
			errs <- err
			return nil
		}

		if info.Size() > r.opts.MaxFileSize {
			return nil
		}

		// Apply include filter
		if !r.isIncluded(relPath, d.Name()) {
			return nil
		}

		unit := FileUnit{
			Path:    path,
			RelPath: relPath,
			Size:    info.Size(),
		}
		select {
		case files <- unit:
		case <-ctx.Done():
			return ctx.Err()
		}
		return nil
	})
}

// isExcluded checks whether the path matches any exclusion pattern.
func (r *resolver) isExcluded(relPath, name string) bool {
	for _, pat := range r.opts.Exclude {
		if matchGlob(pat, relPath) || matchGlob(pat, name) {
			return true
		}
	}
	return false
}

// isIncluded checks whether the path matches any inclusion pattern.
// Returns true when no include patterns are configured (include all).
func (r *resolver) isIncluded(relPath, name string) bool {
	if len(r.opts.Include) == 0 {
		return true
	}
	for _, pat := range r.opts.Include {
		if matchGlob(pat, relPath) || matchGlob(pat, name) {
			return true
		}
	}
	return false
}

// matchGlob tries filepath.Match first, then a simple suffix/prefix match.
func matchGlob(pattern, s string) bool {
	// Normalize separators
	pattern = filepath.ToSlash(pattern)
	s = filepath.ToSlash(s)

	// Try exact match
	if pattern == s {
		return true
	}

	// filepath.Match on the full path
	if matched, _ := filepath.Match(pattern, s); matched {
		return true
	}

	// filepath.Match on the basename
	if matched, _ := filepath.Match(pattern, filepath.Base(s)); matched {
		return true
	}

	// Substring match for patterns without wildcards
	if !strings.ContainsAny(pattern, "*?[") {
		return strings.Contains(s, pattern)
	}

	return false
}

// loadIgnoreFile loads a .gitignore-style file. Returns nil if not found.
func (r *resolver) loadIgnoreFile(path string) *ignore.GitIgnore {
	if !r.opts.RespectIgnore {
		return nil
	}
	gi, err := ignore.CompileIgnoreFile(path)
	if err != nil {
		return nil
	}
	return gi
}
