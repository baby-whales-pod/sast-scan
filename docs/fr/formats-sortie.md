# Formats de sortie

> [Retour à l'accueil](../../README.fr.md) · [Documentation](.)

---

## Table des matières

- [Vue d'ensemble](#vue-densemble)
- [Texte (text)](#texte-text)
- [JSON (json)](#json-json)
- [SARIF 2.1 (sarif)](#sarif-21-sarif)
- [HTML (html)](#html-html)
- [JUnit XML (junit)](#junit-xml-junit)
- [Choisir le bon format](#choisir-le-bon-format)

---

## Vue d'ensemble

GoSAST peut produire des rapports dans cinq formats différents. Le format est sélectionné via l'option `--output` (ou `output.format` dans le fichier de configuration).

| Format | Option CLI | Extension | Cas d'usage principal |
|--------|------------|-----------|----------------------|
| Texte | `--output text` | — | Développement local, terminal |
| JSON | `--output json` | `.json` | Outillage personnalisé, scripts |
| SARIF 2.1 | `--output sarif` | `.sarif` | GitHub Advanced Security, VS Code |
| HTML | `--output html` | `.html` | Rapports pour les parties prenantes |
| JUnit XML | `--output junit` | `.xml` | Jenkins, rapports de tests CI |

---

## Texte (text)

Le format texte est le format par défaut. Il produit un résumé lisible directement dans le terminal, avec coloration ANSI pour distinguer les niveaux de gravité.

### Exemple de sortie

```
GoSAST v1.0.0 — Analyse statique de sécurité
============================================

src/handlers/user.go:42:16 [CRITIQUE] INJ-001 — Injection SQL par concaténation
  42 | rows, _ := db.Query("SELECT * FROM users WHERE name = '" + name + "'")
  Correction : Utilisez des requêtes paramétrées avec des marqueurs de position.

src/auth/password.go:18:10 [ÉLEVÉE] CRYPTO-001 — Utilisation de MD5 pour le hachage
  18 | hash := md5.Sum([]byte(password))
  Correction : Utilisez bcrypt ou argon2id pour le hachage de mots de passe.

src/config/settings.go:7:15 [ÉLEVÉE] AUTH-001 — Identifiant codé en dur
   7 | apiKey := "sk_live_abc123def456"
  Correction : Chargez les identifiants depuis des variables d'environnement ou un gestionnaire de secrets.

─────────────────────────────────────────────
Résumé : 3 vulnérabilité(s) détectée(s)
  Critique : 1  |  Élevée : 2  |  Moyenne : 0  |  Faible : 0  |  Info : 0
Fichiers analysés : 42  |  Durée : 1.23s
Code de sortie : 1 (vulnérabilités détectées)
```

### Options spécifiques au format texte

- `--no-color` : désactiver la colorisation ANSI (recommandé dans les logs CI)
- `--verbose` : afficher les fichiers analysés et les règles chargées

---

## JSON (json)

Le format JSON produit un objet structuré contenant toutes les informations sur les vulnérabilités détectées. Ce format est idéal pour l'intégration avec des outils personnalisés ou des scripts de traitement.

### Structure du document JSON

```json
{
  "version": "1.0.0",
  "timestamp": "2024-01-15T10:30:00Z",
  "target": "./mon-projet",
  "summary": {
    "total": 3,
    "critical": 1,
    "high": 2,
    "medium": 0,
    "low": 0,
    "informational": 0
  },
  "findings": [
    {
      "id": "INJ-001",
      "name": "Injection SQL par concaténation",
      "severity": "critical",
      "category": "injection",
      "message": "Une entrée non filtrée est concaténée dans une requête SQL.",
      "fix": "Utilisez des requêtes paramétrées.",
      "location": {
        "path": "src/handlers/user.go",
        "line": 42,
        "column": 16,
        "end_line": 42,
        "end_column": 78
      },
      "snippet": "rows, _ := db.Query(\"SELECT * FROM users WHERE name = '\" + name + \"'\")",
      "references": [
        "https://owasp.org/Top10/A03_2021-Injection/"
      ],
      "tags": ["owasp:A03:2021", "cwe:89"],
      "rule": {
        "id": "INJ-001",
        "version": "1.0.0"
      }
    }
  ],
  "scan_metadata": {
    "duration_ms": 1234,
    "files_scanned": 42,
    "rules_loaded": 127
  }
}
```

### Exemple d'utilisation avec `jq`

```bash
# Extraire uniquement les vulnérabilités critiques
gosast scan --output json . | jq '.findings[] | select(.severity == "critical")'

# Compter les vulnérabilités par gravité
gosast scan --output json . | jq '.summary'

# Lister les fichiers affectés
gosast scan --output json . | jq '[.findings[].location.path] | unique'
```

---

## SARIF 2.1 (sarif)

Le format SARIF (Static Analysis Results Interchange Format) est un standard industriel pour les outils d'analyse statique. GoSAST produit des fichiers SARIF 2.1.0 conformes à la spécification OASIS.

### Compatibilité

| Outil / Plateforme | Compatibilité |
|--------------------|---------------|
| GitHub Advanced Security | ✅ Upload direct via l'action `upload-sarif` |
| VS Code (extension SARIF Viewer) | ✅ Visualisation des résultats dans l'éditeur |
| Azure DevOps | ✅ Via l'extension SARIF SAST Scans Tab |
| SonarQube | ✅ Via le plugin SARIF |
| Semgrep App | ✅ Compatible |

### Exemple de document SARIF (simplifié)

```json
{
  "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
  "version": "2.1.0",
  "runs": [
    {
      "tool": {
        "driver": {
          "name": "GoSAST",
          "version": "1.0.0",
          "informationUri": "https://github.com/baby-whales-pod/sast-scan",
          "rules": [
            {
              "id": "INJ-001",
              "name": "SqlInjectionByConcatenation",
              "shortDescription": {
                "text": "Injection SQL par concaténation"
              },
              "helpUri": "https://owasp.org/Top10/A03_2021-Injection/",
              "properties": {
                "tags": ["security", "correctness", "owasp:A03:2021"]
              },
              "defaultConfiguration": {
                "level": "error"
              }
            }
          ]
        }
      },
      "results": [
        {
          "ruleId": "INJ-001",
          "level": "error",
          "message": {
            "text": "Injection SQL potentielle détectée."
          },
          "locations": [
            {
              "physicalLocation": {
                "artifactLocation": {
                  "uri": "src/handlers/user.go",
                  "uriBaseId": "%SRCROOT%"
                },
                "region": {
                  "startLine": 42,
                  "startColumn": 16
                }
              }
            }
          ]
        }
      ]
    }
  ]
}
```

### Correspondance des gravités SARIF

| Gravité GoSAST | Niveau SARIF |
|---------------|--------------|
| `critical` | `error` |
| `high` | `error` |
| `medium` | `warning` |
| `low` | `note` |
| `informational` | `none` |

### Intégration avec GitHub Advanced Security

```bash
gosast scan --output sarif --output-file gosast.sarif .
```

Puis dans GitHub Actions :

```yaml
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: gosast.sarif
```

Les résultats apparaissent alors dans l'onglet **Security → Code scanning** de votre dépôt GitHub.

---

## HTML (html)

Le format HTML produit un rapport autonome (standalone) ne nécessitant aucune dépendance externe. Il inclut la coloration syntaxique du code source, les extraits de code contextuels et des filtres interactifs.

### Caractéristiques du rapport HTML

- **Rapport autonome** : un seul fichier HTML, aucune dépendance JavaScript externe (tout est embarqué)
- **Coloration syntaxique** : extraits de code colorés pour tous les langages supportés
- **Filtres interactifs** : filtrer par gravité, langage, catégorie directement dans le navigateur
- **Résumé visuel** : tableau de bord avec statistiques et graphiques
- **Exportable** : le rapport peut être partagé ou archivé facilement

### Générer un rapport HTML

```bash
gosast scan \
  --output html \
  --output-file rapport-securite.html \
  ./mon-projet

# Ouvrir le rapport dans le navigateur
open rapport-securite.html    # macOS
xdg-open rapport-securite.html  # Linux
```

---

## JUnit XML (junit)

Le format JUnit XML adapte les résultats d'analyse sous forme de cas de tests, permettant d'intégrer les résultats GoSAST dans les tableaux de bord CI qui supportent le format JUnit (Jenkins, CircleCI, GitLab, etc.).

### Structure du document JUnit XML

```xml
<?xml version="1.0" encoding="UTF-8"?>
<testsuites name="GoSAST" tests="3" failures="3" errors="0" time="1.234">
  <testsuite name="Injection" tests="1" failures="1">
    <testcase name="INJ-001: Injection SQL par concaténation" classname="src/handlers/user.go" time="0">
      <failure message="Injection SQL potentielle détectée à la ligne 42." type="critical">
        Fichier: src/handlers/user.go
        Ligne: 42
        Règle: INJ-001
        Gravité: critical
        Message: Une entrée non filtrée est concaténée dans une requête SQL.
        Correction: Utilisez des requêtes paramétrées.
      </failure>
    </testcase>
  </testsuite>
  <testsuite name="Cryptographie" tests="1" failures="1">
    <testcase name="CRYPTO-001: Utilisation de MD5" classname="src/auth/password.go" time="0">
      <failure message="Utilisation de MD5 pour le hachage à la ligne 18." type="high">
        Fichier: src/auth/password.go
        Ligne: 18
        Règle: CRYPTO-001
        Gravité: high
      </failure>
    </testcase>
  </testsuite>
</testsuites>
```

### Intégration Jenkins

```groovy
post {
    always {
        junit testResults: 'gosast-junit.xml', allowEmptyResults: true
    }
}
```

---

## Choisir le bon format

| Contexte | Format recommandé | Raison |
|----------|------------------|--------|
| Développement local | `text` | Lecture rapide dans le terminal |
| GitHub Actions + Advanced Security | `sarif` | Intégration native, annotations inline dans les PR |
| Scripts et automatisation | `json` | Structure exploitable programmatiquement |
| Rapport pour les parties prenantes | `html` | Lisible sans outil supplémentaire |
| Jenkins / tableaux de bord CI | `junit` | Intégration avec les rapports de tests |
| Audit et archivage | `sarif` ou `json` | Format standard, outils nombreux |

---

## Prochaine étape

→ [Contribuer](contribuer.md)
