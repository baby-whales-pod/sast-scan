# Configuration de GoSAST

> [Retour à l'accueil](../../README.fr.md) · [Documentation](.)

---

## Table des matières

- [Fichier de configuration `.gosast.yml`](#fichier-de-configuration-gosastyml)
- [Chargement de la configuration](#chargement-de-la-configuration)
- [Référence complète des options](#référence-complète-des-options)
- [Exemples de configurations](#exemples-de-configurations)

---

## Fichier de configuration `.gosast.yml`

GoSAST peut être configuré via un fichier YAML nommé `.gosast.yml` placé à la racine de votre projet. Toutes les options de la ligne de commande peuvent être définies dans ce fichier, et les options de la CLI ont priorité sur le fichier de configuration.

Voici un exemple complet de fichier de configuration :

```yaml
version: "1"

scan:
  workers: 8
  timeout: 10m
  exclude:
    - "vendor/**"
    - "**/*_test.go"
    - "node_modules/**"
    - ".git/**"

rules:
  directories:
    - ./regles-personnalisees
  disable:
    - AUTH-003
  severity_overrides:
    CRYPTO-001: critical

output:
  format: sarif
  file: resultats/gosast.sarif
  fail_on: high

taint:
  max_depth: 15
  timeout: 30s
```

---

## Chargement de la configuration

GoSAST recherche le fichier de configuration dans l'ordre suivant :

1. Chemin explicite passé via `--config <chemin>`
2. `.gosast.yml` dans le répertoire courant
3. `.gosast.yaml` dans le répertoire courant
4. `gosast.yml` dans le répertoire courant
5. `$HOME/.gosast.yml` (configuration globale utilisateur)

Si aucun fichier de configuration n'est trouvé, les valeurs par défaut s'appliquent.

```bash
# Utiliser un fichier de configuration spécifique
gosast scan --config ./configs/.gosast.ci.yml .

# Forcer l'ignorance du fichier de configuration (non supporté — utilisez les flags CLI pour surcharger)
gosast scan --workers 1 --timeout 2m .
```

---

## Référence complète des options

### Section `version`

```yaml
version: "1"
```

Numéro de version du schéma de configuration. Actuellement, seule la version `"1"` est supportée.

---

### Section `scan`

Contrôle le comportement général de l'analyse.

```yaml
scan:
  workers: 8          # Nombre de goroutines parallèles (défaut : 4)
  timeout: 10m        # Délai maximal global (défaut : 5m)
  exclude:            # Motifs glob de fichiers/répertoires à exclure
    - "vendor/**"
    - "**/*_test.go"
    - "*.pb.go"
```

| Clé | Type | Défaut | Description |
|-----|------|--------|-------------|
| `workers` | entier | `4` | Nombre de goroutines d'analyse en parallèle |
| `timeout` | durée | `5m` | Durée maximale de l'analyse complète. Formats acceptés : `30s`, `5m`, `1h30m` |
| `exclude` | liste de motifs glob | `[]` | Fichiers et répertoires à exclure de l'analyse. Les motifs suivent la syntaxe [doublestar](https://github.com/bmatcuk/doublestar) |

**Motifs d'exclusion courants :**

```yaml
scan:
  exclude:
    - "vendor/**"           # Dépendances Go
    - "node_modules/**"     # Dépendances Node.js
    - "**/*_test.go"        # Fichiers de test Go
    - "**/*.min.js"         # Fichiers JavaScript minifiés
    - "dist/**"             # Répertoire de build
    - ".git/**"             # Répertoire Git
    - "testdata/**"         # Données de test
```

---

### Section `rules`

Gestion des règles de détection.

```yaml
rules:
  directories:
    - ./regles-personnalisees
    - /chemin/absolu/vers/regles
  disable:
    - AUTH-003
    - INFO-001
    - INFO-002
  severity_overrides:
    CRYPTO-001: critical
    INFO-003: low
```

| Clé | Type | Description |
|-----|------|-------------|
| `directories` | liste de chemins | Répertoires contenant des règles personnalisées supplémentaires. Les règles intégrées sont toujours chargées. |
| `disable` | liste d'identifiants | Identifiants de règles intégrées à désactiver (ex. : `AUTH-003`) |
| `severity_overrides` | dictionnaire `id: gravité` | Surcharger la gravité d'une règle intégrée. Valeurs acceptées : `critical`, `high`, `medium`, `low`, `informational` |

---

### Section `output`

Configuration du rapport de sortie par défaut.

```yaml
output:
  format: sarif            # Format : text, json, sarif, html, junit
  file: resultats/gosast.sarif  # Fichier de sortie (défaut : sortie standard)
  fail_on: high            # Gravité déclenchant le code de sortie 1
```

| Clé | Type | Défaut | Description |
|-----|------|--------|-------------|
| `format` | chaîne | `text` | Format du rapport de sortie |
| `file` | chemin | _(sortie standard)_ | Chemin du fichier de rapport généré |
| `fail_on` | gravité | `high` | Gravité minimale déclenchant le code de sortie `1` (échec CI) |

**Formats disponibles :**

| Valeur | Description |
|--------|-------------|
| `text` | Résumé lisible en terminal, avec coloration ANSI |
| `json` | Sortie JSON structurée pour outillage personnalisé |
| `sarif` | SARIF 2.1 — compatible GitHub Advanced Security et VS Code |
| `html` | Rapport HTML autonome avec coloration syntaxique |
| `junit` | XML JUnit pour intégration CI (Jenkins, etc.) |

---

### Section `taint`

Configuration de l'analyse de flux de données (taint analysis), qui suit les données non fiables depuis leur source jusqu'à leur utilisation dangereuse.

```yaml
taint:
  max_depth: 15   # Profondeur maximale du graphe de flux (défaut : 10)
  timeout: 30s    # Délai maximal par fonction analysée (défaut : 10s)
```

| Clé | Type | Défaut | Description |
|-----|------|--------|-------------|
| `max_depth` | entier | `10` | Profondeur maximale du graphe d'appels lors du suivi des flux de données. Augmenter cette valeur améliore la détection mais ralentit l'analyse. |
| `timeout` | durée | `10s` | Délai maximal pour l'analyse taint d'une seule fonction |

---

## Exemples de configurations

### Configuration minimale

```yaml
version: "1"

scan:
  exclude:
    - "vendor/**"

output:
  fail_on: high
```

### Configuration pour un projet Go en production

```yaml
version: "1"

scan:
  workers: 8
  timeout: 15m
  exclude:
    - "vendor/**"
    - "**/*_test.go"
    - "**/*_mock.go"
    - "testdata/**"

rules:
  directories:
    - ./security/rules
  disable:
    - INFO-001  # Divulgation de version — acceptable en interne
  severity_overrides:
    CRYPTO-001: critical  # MD5 est critique dans notre contexte

output:
  format: sarif
  file: build/security/gosast.sarif
  fail_on: high

taint:
  max_depth: 20
  timeout: 60s
```

### Configuration pour un pipeline CI strict

```yaml
version: "1"

scan:
  workers: 4
  timeout: 10m
  exclude:
    - "vendor/**"
    - "node_modules/**"
    - "**/*_test.*"

output:
  format: sarif
  file: gosast-results.sarif
  fail_on: medium  # Échouer sur medium et au-delà en CI

taint:
  max_depth: 10
  timeout: 30s
```

### Configuration pour le développement local

```yaml
version: "1"

scan:
  workers: 2        # Moins de workers pour ne pas surcharger le poste
  timeout: 2m
  exclude:
    - "vendor/**"
    - "node_modules/**"

output:
  format: text       # Sortie lisible en terminal
  fail_on: critical  # N'échouer que sur les vulnérabilités critiques en local
```

---

## Prochaine étape

→ [Règles intégrées](regles.md)
