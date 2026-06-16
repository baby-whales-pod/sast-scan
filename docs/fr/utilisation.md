# Guide d'utilisation de GoSAST

> [Retour à l'accueil](../../README.fr.md) · [Documentation](.)

---

## Table des matières

- [Commande `scan`](#commande-scan)
- [Commande `rules`](#commande-rules)
- [Commande `report`](#commande-report)
- [Commande `version`](#commande-version)
- [Codes de sortie](#codes-de-sortie)
- [Exemples concrets](#exemples-concrets)

---

## Commande `scan`

La commande principale pour lancer une analyse statique de sécurité.

```
gosast scan [OPTIONS] <chemin>
```

### Arguments

| Argument  | Description |
|-----------|-------------|
| `<chemin>` | Répertoire ou fichier à analyser (défaut : `.`) |

### Options

| Option | Valeur par défaut | Description |
|--------|------------------|-------------|
| `--output`, `-o` | `text` | Format de sortie : `text`, `json`, `sarif`, `html`, `junit` |
| `--output-file`, `-f` | _(sortie standard)_ | Fichier de destination pour le rapport |
| `--rules` | _(règles intégrées)_ | Répertoire ou fichier de règles personnalisées supplémentaires |
| `--severity`, `-s` | `low` | Gravité minimale à signaler : `informational`, `low`, `medium`, `high`, `critical` |
| `--language`, `-l` | _(auto-détection)_ | Restreindre l'analyse à un langage : `go`, `python`, `javascript`, `java`, `php`, `ruby`, `rust`, `c`, `csharp`, `kotlin`, `swift`, `terraform`, `yaml`, `sql`, `dockerfile` |
| `--exclude`, `-e` | — | Motif(s) glob à exclure (répétable) |
| `--workers`, `-w` | `4` | Nombre de goroutines d'analyse en parallèle |
| `--timeout`, `-t` | `5m` | Délai maximal d'analyse (ex. : `30s`, `5m`, `1h`) |
| `--fail-on` | `high` | Retourner le code de sortie 1 si une vulnérabilité de cette gravité (ou supérieure) est détectée |
| `--config`, `-c` | `.gosast.yml` | Chemin vers le fichier de configuration |
| `--no-color` | `false` | Désactiver la colorisation de la sortie terminal |
| `--verbose`, `-v` | `false` | Afficher les détails de l'analyse (fichiers analysés, règles chargées, etc.) |

### Exemples d'utilisation de `scan`

```bash
# Analyser le répertoire courant avec la sortie texte par défaut
gosast scan .

# Analyser un sous-répertoire spécifique
gosast scan ./src

# Produire un rapport SARIF
gosast scan --output sarif --output-file rapport.sarif ./mon-projet

# Produire un rapport HTML
gosast scan --output html --output-file rapport.html ./mon-projet

# Analyser uniquement les vulnérabilités de gravité haute et critique
gosast scan --severity high ./mon-projet

# Analyser uniquement le code Go
gosast scan --language go ./mon-projet

# Exclure le répertoire vendor et les fichiers de test
gosast scan --exclude "vendor/**" --exclude "**/*_test.go" ./mon-projet

# Utiliser des règles personnalisées en plus des règles intégrées
gosast scan --rules ./mes-regles/ ./mon-projet

# Analyse silencieuse — échouer uniquement sur les vulnérabilités critiques
gosast scan --severity critical --fail-on critical ./mon-projet

# Analyse avec 8 workers et un délai d'attente de 10 minutes
gosast scan --workers 8 --timeout 10m ./mon-projet

# Désactiver les couleurs (utile dans les scripts CI)
gosast scan --no-color ./mon-projet

# Mode verbeux pour le débogage
gosast scan --verbose ./mon-projet
```

---

## Commande `rules`

Gestion des règles de détection.

### `rules list`

Affiche toutes les règles disponibles (intégrées et personnalisées).

```bash
gosast rules list
```

**Options :**

| Option | Description |
|--------|-------------|
| `--severity <gravité>` | Filtrer par gravité |
| `--language <langage>` | Filtrer par langage cible |
| `--rules <chemin>` | Inclure les règles personnalisées du répertoire spécifié |
| `--format json` | Sortie au format JSON |

**Exemples :**

```bash
# Lister toutes les règles intégrées
gosast rules list

# Lister uniquement les règles de gravité critique
gosast rules list --severity critical

# Lister les règles pour Go
gosast rules list --language go

# Lister les règles au format JSON (pour outillage)
gosast rules list --format json

# Inclure les règles personnalisées
gosast rules list --rules ./mes-regles/
```

### `rules validate`

Valide la syntaxe et la structure de fichiers de règles YAML personnalisées.

```bash
gosast rules validate <chemin-vers-les-regles>
```

**Exemples :**

```bash
# Valider un fichier de règle unique
gosast rules validate ./mes-regles/ma-regle.yml

# Valider tout un répertoire de règles
gosast rules validate ./mes-regles/
```

Exemple de sortie en cas d'erreur :

```
ERREUR mes-regles/ma-regle.yml:
  - champ 'id' manquant
  - 'severity' doit être l'une des valeurs suivantes : critical, high, medium, low, informational
```

---

## Commande `report`

Convertit ou reformate un rapport existant depuis un autre format.

```bash
gosast report [OPTIONS] <fichier-rapport>
```

**Options :**

| Option | Description |
|--------|-------------|
| `--output`, `-o` | Format de sortie cible : `text`, `json`, `sarif`, `html`, `junit` |
| `--output-file`, `-f` | Fichier de destination |
| `--severity` | Filtrer les résultats par gravité minimale |

**Exemples :**

```bash
# Convertir un rapport JSON en HTML
gosast report --output html --output-file rapport.html rapport.json

# Filtrer un rapport SARIF existant pour n'afficher que les vulnérabilités critiques
gosast report --output sarif --severity critical rapport.sarif
```

---

## Commande `version`

Affiche les informations de version de GoSAST.

```bash
gosast version
```

Exemple de sortie :

```
GoSAST v1.0.0
  Commit  : abc1234def5678
  Date    : 2024-01-15T10:30:00Z
  Go      : go1.22.1
  OS/Arch : linux/amd64
```

---

## Codes de sortie

GoSAST retourne les codes de sortie standard suivants :

| Code | Signification | Description |
|------|--------------|-------------|
| `0`  | Succès | Analyse terminée, aucune vulnérabilité au-delà du seuil `--fail-on` détectée |
| `1`  | Vulnérabilités détectées | Au moins une vulnérabilité dont la gravité est ≥ `--fail-on` a été trouvée |
| `2`  | Erreur | Une erreur interne est survenue pendant l'analyse |
| `3`  | Délai dépassé | L'analyse a dépassé le délai spécifié par `--timeout` |
| `4`  | Arguments invalides | Les options ou arguments fournis sont incorrects |

### Utilisation dans les scripts CI

```bash
gosast scan --fail-on high ./mon-projet
EXIT_CODE=$?

if [ $EXIT_CODE -eq 0 ]; then
  echo "✅ Aucune vulnérabilité haute ou critique détectée."
elif [ $EXIT_CODE -eq 1 ]; then
  echo "❌ Des vulnérabilités ont été détectées. Consultez le rapport."
  exit 1
elif [ $EXIT_CODE -eq 2 ]; then
  echo "⚠️  Erreur lors de l'analyse."
  exit 2
fi
```

---

## Exemples concrets

### Intégration dans un script de pré-commit

```bash
#!/bin/bash
# .git/hooks/pre-commit

gosast scan --severity medium --fail-on medium --no-color .
if [ $? -ne 0 ]; then
  echo "GoSAST a détecté des vulnérabilités. Commit annulé."
  exit 1
fi
```

### Analyse d'une application Python avec rapport HTML

```bash
gosast scan \
  --language python \
  --severity low \
  --output html \
  --output-file rapport-securite.html \
  --exclude "tests/**" \
  --exclude ".venv/**" \
  ./app
```

### Pipeline CI minimal (voir aussi [Intégration CI/CD](integration-ci.md))

```bash
# Étape d'analyse dans un pipeline CI
gosast scan \
  --output sarif \
  --output-file gosast.sarif \
  --fail-on high \
  --no-color \
  .
```

### Analyse avec configuration personnalisée

```bash
# Utiliser un fichier de configuration dédié
gosast scan --config .gosast.prod.yml ./mon-projet
```

---

## Prochaine étape

→ [Configuration](configuration.md)
