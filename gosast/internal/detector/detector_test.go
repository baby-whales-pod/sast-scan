package detector

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/baby-whales-pod/sast-scan/internal/resolver"
)

func TestDetectByExtension(t *testing.T) {
	tests := []struct {
		path string
		want Language
	}{
		{"main.go", Go},
		{"app.py", Python},
		{"index.js", JavaScript},
		{"app.mjs", JavaScript},
		{"App.ts", TypeScript},
		{"App.tsx", TypeScript},
		{"Main.java", Java},
		{"index.php", PHP},
		{"app.rb", Ruby},
		{"main.c", C},
		{"lib.cpp", CPP},
		{"Makefile", Unknown},
		{"README.md", Unknown},
		{"script", Unknown}, // no extension, no shebang
	}
	d := New()
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			lang, err := d.Detect(resolver.FileUnit{Path: tt.path})
			assert.NoError(t, err)
			assert.Equal(t, tt.want, lang)
		})
	}
}

func TestDetectFromBytesShebang(t *testing.T) {
	tests := []struct {
		name    string
		content string
		want    Language
	}{
		{"python3 shebang", "#!/usr/bin/env python3\nprint('hello')", Python},
		{"python shebang", "#!/usr/bin/python\nprint('hi')", Python},
		{"node shebang", "#!/usr/bin/env node\nconsole.log('hi')", JavaScript},
		{"ruby shebang", "#!/usr/bin/ruby\nputs 'hi'", Ruby},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lang := DetectFromBytes("script", []byte(tt.content))
			assert.Equal(t, tt.want, lang)
		})
	}
}

func TestSupported(t *testing.T) {
	langs := Supported()
	assert.NotEmpty(t, langs)
	// All returned languages should be non-empty
	for _, l := range langs {
		assert.NotEmpty(t, string(l))
	}
}
