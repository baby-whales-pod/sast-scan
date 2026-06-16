# Writing Rules

GoSAST rules are YAML files that describe patterns to detect in source code.

## Rule File Format

```yaml
rules:
  - id: MY-RULE-001
    message: "Short description of what was detected"
    severity: high          # info|low|medium|high|critical
    languages: [go]         # list of target languages
    category: injection     # optional grouping label
    cwe: [CWE-89]
    owasp: [A03:2021]
    remediation: "How to fix this vulnerability"
    references:
      - https://example.com/cwe-89
    patterns:
      - kind: regex
        regex: 'your_regex_here'
        pattern_not: 'optional_negative_regex'  # suppress match if this also matches
```

## Pattern Kinds

| Kind      | Description | v1.0 |
|-----------|-------------|------|
| `regex`   | Regex applied to each source line | ✅ |
| `call`    | AST-based function call detection | 🔜 v1.1 |
| `import`  | AST-based import detection | 🔜 v1.1 |
| `literal` | AST-based string literal matching | 🔜 v1.1 |

## Example: Detecting MD5 Usage

```yaml
rules:
  - id: CRYPTO-WEAK-001
    message: "Weak cryptographic hash (MD5) in use"
    severity: medium
    languages: [go]
    cwe: [CWE-327]
    patterns:
      - kind: regex
        regex: '"crypto/md5"|md5\.New\(\)'
```

## Example: Hardcoded Credentials with Negative Pattern

```yaml
rules:
  - id: CRED-001
    message: "Hardcoded credential detected"
    severity: critical
    languages: [go, python, javascript]
    cwe: [CWE-798]
    patterns:
      - kind: regex
        regex: '(?i)password\s*=\s*"[^"]{4,}"'
        pattern_not: '(?i)(example|placeholder|changeme|your_)'
```

The `pattern_not` suppresses the match if the line also matches the negative regex.
This is useful for avoiding false positives on placeholder/example values.

## Loading Custom Rules

```bash
# via CLI flag
gosast scan --rules ./my-rules/ ./project

# via .gosast.yml
rules:
  paths:
    - ./my-rules/
    - ./team-rules/shared.yml
```

## Validating Rules

```bash
gosast rules validate ./my-rules/my-rule.yml
```

Returns exit 0 if all rules are valid, exit 4 otherwise.

## Rule IDs

Recommended format: `<LANG>-<CATEGORY>-<NNN>` (e.g. `GO-SQL-001`).
The built-in rules follow: `GO-`, `PY-`, `JS-`, `TS-`, `JAVA-`, `PHP-`.
