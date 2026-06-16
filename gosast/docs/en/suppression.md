# Suppression

GoSAST supports inline suppression annotations to mark known-false-positives
or accepted risks directly in source code.

## Syntax

### Suppress all rules on the current or next line

```go
// gosast:ignore
db.Query(sql)  // ← suppressed (preceding-line annotation)

db.Query(sql)  // gosast:ignore   ← same-line annotation
```

### Suppress a specific rule

```go
// gosast:ignore GO-CRED-001
const testPassword = "fixture-password"
```

### Suppress multiple specific rules

```go
result := db.Query(sql) // gosast:ignore[GO-SQL-001,GO-PATH-001]
```

## Language Support

Both `//` (Go/JS/TS/Java/PHP) and `#` (Python/Ruby) comment prefixes are recognised:

```python
# gosast:ignore PY-SQL-001
cursor.execute(f"SELECT ... {user_id}")

cursor.execute(f"SELECT ... {user_id}")  # gosast:ignore
```

## How Suppression Works

Suppression is applied by the **aggregator** after all findings are collected:
1. The aggregator reads the source line at the finding's `StartLine`.
2. It also checks the **preceding line** for an annotation.
3. If the annotation covers the finding's rule ID (or is a wildcard), the finding is marked `Suppressed = true` and included in the report with `"suppressed": true` (but omitted from counts).

Suppressed findings are **retained** in the JSON output for auditability. They are excluded from the text/SARIF/JUnit output by default.

## Best Practices

- Add a comment explaining **why** the risk is accepted:

  ```go
  // gosast:ignore GO-CRED-001  — test fixture only, never deployed
  const testDBPassword = "test_password_for_unit_tests"
  ```

- Prefer specific rule IDs over blanket suppression.
- Review suppressed findings in code review — they appear in the JSON output.
