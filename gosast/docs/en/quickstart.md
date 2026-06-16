# Quick Start

## 1. Scan a project

```bash
gosast scan ./myproject
```

This scans `./myproject` recursively, applies all built-in rules, and prints findings to stdout.

## 2. Scan with SARIF output (for GitHub Code Scanning)

```bash
gosast scan --format sarif --output results.sarif ./myproject
```

Upload `results.sarif` to GitHub Actions:

```yaml
- name: Upload SARIF
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: results.sarif
```

## 3. Fail CI on high-severity findings

```bash
gosast scan --fail-on high ./myproject
echo "Exit code: $?"
# 0 = clean, 1 = findings at or above 'high'
```

## 4. Scan only Go files

```bash
gosast scan --rules rules/builtin/go ./myproject
```

## 5. Use a config file

Create `.gosast.yml` in your project root:

```yaml
version: "1"
severity:
  fail_on: high
output:
  format: sarif
  path: gosast.sarif
```

Then simply run:

```bash
gosast scan .
```

## 6. List available rules

```bash
gosast rules list
gosast rules list --language go
gosast rules list --format json | jq '.[] | .id'
```

## 7. Suppress a finding inline

```go
// gosast:ignore GO-CRED-001
const testPassword = "test-password-fixture"
```

Or suppress all rules on a line:

```python
password = "fixture"  # gosast:ignore
```

## Exit Codes

| Code | Meaning |
|------|---------|
| 0    | Clean — no findings at or above `fail_on` |
| 1    | Findings exist at or above `fail_on` |
| 2    | Runtime error |
| 3    | Scan timeout |
| 4    | Invalid arguments or config |
