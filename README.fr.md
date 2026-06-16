# GoSAST — Analyseur Statique de Sécurité du Code Source

[![CI](https://github.com/baby-whales-pod/sast-scan/actions/workflows/ci.yml/badge.svg)](https://github.com/baby-whales-pod/sast-scan/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

GoSAST est un outil d'analyse statique de la sécurité du code source (SAST) open-source écrit en Go. Il détecte les vulnérabilités de sécurité directement dans votre code source avant qu'elles n'atteignent la production, en s'intégrant naturellement dans vos pipelines CI/CD.

> 🇬🇧 [English documentation](README.md)

---

## Table des matières

- [Présentation](#présentation)
- [Installation rapide](#installation-rapide)
- [Utilisation de base](#utilisation-de-base)
- [Langages supportés](#langages-supportés)
- [Documentation complète](#documentation-complète)

---

## Présentation

GoSAST analyse votre code source à la recherche de vulnérabilités de sécurité connues en appliquant un ensemble de règles statiques. Il prend en charge de nombreux langages de programmation et formats de configuration, produit des rapports dans plusieurs formats (SARIF, JSON, HTML, texte, JUnit XML) et peut être intégré facilement dans GitHub Actions, GitLab CI, Jenkins et d'autres pipelines CI/CD.

**Caractéristiques principales :**

- Analyse statique multi-langages depuis une seule commande
- Plus de 100 règles de sécurité intégrées couvrant les vulnérabilités OWASP Top 10
- Sortie SARIF 2.1 compatible GitHub Advanced Security et VS Code
- Règles personnalisables en YAML
- Analyse de flux de données (taint analysis) pour détecter les injections
- Rapports HTML autonomes avec coloration syntaxique
- Intégration native aux pipelines CI/CD

---

## Installation rapide

### Via `go install`

```bash
go install github.com/baby-whales-pod/sast-scan/cmd/gosast@latest
```

### Via Docker

```bash
docker run --rm -v $(pwd):/src ghcr.io/baby-whales-pod/sast-scan scan /src
```

### Via Homebrew (macOS / Linux)

```bash
brew install baby-whales-pod/tap/gosast
```

### Binaire téléchargeable

Téléchargez le binaire précompilé pour votre système depuis la [page des releases](https://github.com/baby-whales-pod/sast-scan/releases).

Pour plus de détails, consultez le [guide d'installation complet](docs/fr/installation.md).

---

## Utilisation de base

```bash
# Analyser le répertoire courant
gosast scan .

# Analyser un projet spécifique
gosast scan ./mon-projet

# Analyser avec sortie SARIF
gosast scan --output sarif --output-file resultats.sarif ./mon-projet

# Analyser uniquement les vulnérabilités de gravité élevée ou critique
gosast scan --severity high ./mon-projet

# Analyser un langage spécifique
gosast scan --language go ./mon-projet
```

Pour la référence complète de la CLI, consultez le [guide d'utilisation](docs/fr/utilisation.md).

---

## Langages supportés

| Langage                    | Extension(s)                  | Statut        |
|---------------------------|-------------------------------|---------------|
| Go                         | `.go`                         | ✅ Supporté   |
| Python                     | `.py`                         | ✅ Supporté   |
| JavaScript / TypeScript    | `.js`, `.ts`, `.jsx`, `.tsx`  | ✅ Supporté   |
| Java                       | `.java`                       | ✅ Supporté   |
| PHP                        | `.php`                        | ✅ Supporté   |
| Ruby                       | `.rb`                         | ✅ Supporté   |
| Rust                       | `.rs`                         | ✅ Supporté   |
| C / C++                    | `.c`, `.cpp`, `.h`, `.hpp`    | ✅ Supporté   |
| C#                         | `.cs`                         | ✅ Supporté   |
| Kotlin                     | `.kt`, `.kts`                 | ✅ Supporté   |
| Swift                      | `.swift`                      | ✅ Supporté   |
| Terraform / HCL            | `.tf`, `.hcl`                 | ✅ Supporté   |
| YAML / JSON / TOML         | `.yml`, `.yaml`, `.json`, `.toml` | ✅ Supporté |
| SQL                        | `.sql`                        | ✅ Supporté   |
| Dockerfile                 | `Dockerfile`, `.dockerfile`   | ✅ Supporté   |

---

## Documentation complète

La documentation complète en français est disponible dans le répertoire [`docs/fr/`](docs/fr/) :

| Document | Description |
|----------|-------------|
| [Installation](docs/fr/installation.md) | Installation et prérequis système |
| [Utilisation](docs/fr/utilisation.md) | Référence complète de la CLI |
| [Configuration](docs/fr/configuration.md) | Fichier `.gosast.yml` |
| [Règles intégrées](docs/fr/regles.md) | Catalogue des règles de sécurité |
| [Règles personnalisées](docs/fr/regles-personnalisees.md) | Écrire vos propres règles |
| [Intégration CI/CD](docs/fr/integration-ci.md) | GitHub Actions, GitLab CI, Jenkins |
| [Formats de sortie](docs/fr/formats-sortie.md) | SARIF, JSON, HTML, texte, JUnit XML |
| [Contribuer](docs/fr/contribuer.md) | Guide de contribution |

---

## Licence

GoSAST est distribué sous licence [MIT](LICENSE).
