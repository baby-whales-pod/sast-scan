# Configuration

GoSAST is configured via `.gosast.yml` in your project root (or via `--config`).

## Full Schema

```yaml
version: "1"

# include/exclude file patterns (doublestar globs)
include: []         # empty = include all source files
exclude:
  - vendor/**
  - node_modules/**
  - testdata/**

rules:
  paths: []         # additional rule directories or YAML files
  enable: []        # allowlist of rule IDs (empty = all)
  disable: []       # blocklist of rule IDs

severity:
  fail_on: high     # info|low|medium|high|critical

engine:
  workers: 0          # 0 = GOMAXPROCS
  timeout: 5m
  per_file_timeout: 30s
  max_file_size: 10485760   # bytes (10 MB)
  follow_symlinks: false

output:
  format: text      # text|json|sarif|junit
  path: "-"         # file path or "-" for stdout
```

## CLI Overrides

Any config value can be overridden by a CLI flag. Flags take precedence over the file.

```bash
gosast scan --format sarif --fail-on critical --workers 8 .
```

## Environment Variables

GoSAST does not currently read configuration from environment variables. Use `--config` to point to a non-default config file.

## Example: CI/CD Pipeline Config

```yaml
# .gosast.yml
version: "1"
exclude:
  - vendor/**
  - "**/*_test.go"
severity:
  fail_on: high
output:
  format: sarif
  path: gosast.sarif
engine:
  timeout: 10m
  workers: 4
```
