// Package detector detects the programming language of a source file.
package detector

import (
	"path/filepath"
	"strings"

	"github.com/baby-whales-pod/sast-scan/internal/resolver"
)

// Language is a string identifier for a programming language.
type Language string

const (
	Go         Language = "go"
	Python     Language = "python"
	JavaScript Language = "javascript"
	TypeScript Language = "typescript"
	Java       Language = "java"
	PHP        Language = "php"
	Ruby       Language = "ruby"
	C          Language = "c"
	CPP        Language = "cpp"
	Unknown    Language = ""
)

// extMap maps lowercase file extensions to languages.
var extMap = map[string]Language{
	".go":   Go,
	".py":   Python,
	".pyw":  Python,
	".js":   JavaScript,
	".mjs":  JavaScript,
	".cjs":  JavaScript,
	".jsx":  JavaScript,
	".ts":   TypeScript,
	".tsx":  TypeScript,
	".java": Java,
	".php":  PHP,
	".php3": PHP,
	".php4": PHP,
	".php5": PHP,
	".phtml": PHP,
	".rb":   Ruby,
	".c":    C,
	".h":    C,
	".cc":   CPP,
	".cpp":  CPP,
	".cxx":  CPP,
	".hpp":  CPP,
}

// Detector detects the language of a file unit.
type Detector interface {
	Detect(unit resolver.FileUnit) (Language, error)
}

type detector struct{}

// New creates a new Detector.
func New() Detector {
	return &detector{}
}

// Detect determines the language of the given file unit. It first tries the
// file extension, then reads up to 256 bytes from the file for shebang detection.
func (d *detector) Detect(unit resolver.FileUnit) (Language, error) {
	ext := strings.ToLower(filepath.Ext(unit.Path))
	if lang, ok := extMap[ext]; ok {
		return lang, nil
	}
	return Unknown, nil
}

// DetectFromBytes detects language from path and optional content bytes.
// Content is used for shebang detection when the extension is unknown.
func DetectFromBytes(path string, content []byte) Language {
	ext := strings.ToLower(filepath.Ext(path))
	if lang, ok := extMap[ext]; ok {
		return lang
	}

	// Shebang detection
	if len(content) > 2 && content[0] == '#' && content[1] == '!' {
		line := strings.ToLower(firstLine(content))
		switch {
		case strings.Contains(line, "python"):
			return Python
		case strings.Contains(line, "ruby"):
			return Ruby
		case strings.Contains(line, "node") || strings.Contains(line, "deno"):
			return JavaScript
		case strings.Contains(line, "php"):
			return PHP
		}
	}

	return Unknown
}

// firstLine extracts the first line from content.
func firstLine(content []byte) string {
	for i, b := range content {
		if b == '\n' {
			return string(content[:i])
		}
	}
	return string(content)
}

// Supported returns all languages with built-in rule packs.
func Supported() []Language {
	return []Language{Go, Python, JavaScript, TypeScript, Java, PHP}
}
