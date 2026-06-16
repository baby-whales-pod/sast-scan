# CLI Reference

## gosast scan

Scan one or more files or directories for security vulnerabilities.

```
gosast scan [flags] <path> [paths...]
```

### Flags

| Flag | Type | Description |
|------|------|-------------|
| `-f, --format` | string | Output format: `text` \| `json` \| `sarif` \| `junit` |
| `-o, --output` | string | Output file path (`-` = stdout) |
| `--fail-on` | string | Exit 1 if findings ≥ this severity: `info\|low\|medium\|high\|critical` |
| `--rules` | []string | Additional rules directory (repeatable) |
| `--workers` | int | Parallel workers (default: GOMAXPROCS) |
| `--timeout` | duration | Overall scan timeout (e.g. `5m`, `30s`) |
| `--per-file-timeout` | duration | Per-file timeout |
| `--config` | string | Config file path (default: `.gosast.yml`) |
| `-v, --verbose` | bool | Enable debug logging |
| `--no-color` | bool | Disable ANSI colours in text output |

### Exit Codes

| Code | Meaning |
|------|---------|
| 0 | Clean |
| 1 | Findings ≥ `fail_on` |
| 2 | Runtime error |
| 3 | Timeout |
| 4 | Bad arguments/config |

---

## gosast rules list

List all available rules.

```
gosast rules list [--language <lang>] [--format text|json]
```

---

## gosast rules validate

Validate one or more rule YAML files.

```
gosast rules validate <file> [files...]
```

---

## gosast report

Re-generate a report from a previously saved JSON result.

```
gosast report [--format <fmt>] [--output <path>] <result.json>
```

---

## gosast version

Print version, commit, and build date.

```
gosast version
```

---

## Global Flags

| Flag | Description |
|------|-------------|
| `--config` | Path to `.gosast.yml` |
| `-v, --verbose` | Debug logging |
| `--no-color` | Disable colours |
