# GoSAST Documentation

GoSAST is a fast, extensible Static Application Security Testing (SAST) scanner for Go, Python, JavaScript, TypeScript, Java, and PHP. It uses pattern-based rules to detect security vulnerabilities in source code, with a planned upgrade to full AST-based analysis via tree-sitter in v1.1.

## Table of Contents

- [Installation](installation.md)
- [Quick Start](quickstart.md)
- [Configuration](configuration.md)
- [CLI Reference](cli.md)
- [Writing Rules](rules.md)
- [Output Formats](output-formats.md)
- [Suppression](suppression.md)
- [Architecture](architecture.md)
- [Contributing](contributing.md)

## Supported Languages (v1.0)

| Language   | Extension(s)             | Rules |
|------------|--------------------------|-------|
| Go         | `.go`                    | 5     |
| Python     | `.py`, `.pyw`            | 5     |
| JavaScript | `.js`, `.mjs`, `.cjs`    | 4     |
| TypeScript | `.ts`, `.tsx`            | 3     |
| Java       | `.java`                  | 4     |
| PHP        | `.php`, `.phtml`         | 4     |

## Quick Example

```bash
# Install
go install github.com/baby-whales-pod/sast-scan/cmd/gosast@latest

# Scan a directory
gosast scan ./myproject

# Output as SARIF (for GitHub Code Scanning)
gosast scan --format sarif --output results.sarif ./myproject

# Exit 1 if any high or critical findings exist (useful in CI)
gosast scan --fail-on high ./myproject
```
