# Règles personnalisées

> [Retour à l'accueil](../../README.fr.md) · [Documentation](.)

---

## Table des matières

- [Introduction](#introduction)
- [Structure YAML d'une règle](#structure-yaml-dune-règle)
- [Champs obligatoires et optionnels](#champs-obligatoires-et-optionnels)
- [Exemple complet — Injection SQL](#exemple-complet--injection-sql)
- [Niveaux de gravité](#niveaux-de-gravité)
- [Patterns de détection](#patterns-de-détection)
- [Tests de règles](#tests-de-règles)
- [Utilisation avec `--rules`](#utilisation-avec---rules)
- [Bonnes pratiques](#bonnes-pratiques)

---

## Introduction

GoSAST permet d'étendre les règles intégrées avec vos propres règles personnalisées écrites en YAML. Ces règles peuvent détecter des vulnérabilités spécifiques à votre organisation (utilisation d'une API interne non sécurisée, mauvaise configuration d'un framework propriétaire, etc.).

Les règles personnalisées sont combinées aux règles intégrées lors de l'analyse. Elles suivent exactement la même structure et les mêmes capacités que les règles intégrées.

---

## Structure YAML d'une règle

```yaml
# Identifiant unique de la règle (obligatoire)
id: MON-ORG-001

# Métadonnées (obligatoires)
metadata:
  name: "Nom lisible de la règle"
  description: "Description courte de la vulnérabilité détectée."
  severity: high                    # critical, high, medium, low, informational
  category: injection               # Catégorie libre (ex. : injection, auth, crypto)
  languages:                        # Langages cibles
    - go
  tags:                             # Tags libres pour le filtrage
    - owasp:A03
    - cwe:89

# Références externes (optionnel)
references:
  - https://owasp.org/Top10/A03_2021-Injection/
  - https://cwe.mitre.org/data/definitions/89.html

# Patterns de détection (obligatoire — au moins un bloc parmi pattern, patterns, taint)
pattern: |
  db.Query("SELECT ... " + $INPUT)

# Message affiché lors d'une détection
message: |
  Injection SQL potentielle : une entrée non filtrée est concaténée dans une requête SQL.
  Utilisez des requêtes préparées (db.Query avec des paramètres ? ou $1).

# Correction suggérée (optionnel)
fix: |
  Remplacez la concaténation par une requête paramétrée :
  db.Query("SELECT ... WHERE id = ?", userInput)
```

---

## Champs obligatoires et optionnels

### Champs obligatoires

| Champ | Type | Description |
|-------|------|-------------|
| `id` | chaîne | Identifiant unique de la règle. Doit être unique dans l'ensemble des règles chargées. Format recommandé : `PRÉFIXE-NNN` (ex. : `MON-001`) |
| `metadata.name` | chaîne | Nom court et lisible de la règle |
| `metadata.description` | chaîne | Description de la vulnérabilité détectée |
| `metadata.severity` | énumération | Niveau de gravité : `critical`, `high`, `medium`, `low`, `informational` |
| `metadata.languages` | liste | Langages cibles. Valeurs acceptées : `go`, `python`, `javascript`, `java`, `php`, `ruby`, `rust`, `c`, `csharp`, `kotlin`, `swift`, `terraform`, `yaml`, `sql`, `dockerfile` |
| `pattern` OU `patterns` OU `taint` | — | Au moins un mécanisme de détection doit être défini (voir ci-dessous) |
| `message` | chaîne | Message affiché à l'utilisateur lorsque la règle se déclenche |

### Champs optionnels

| Champ | Type | Description |
|-------|------|-------------|
| `metadata.category` | chaîne | Catégorie libre pour regrouper les règles |
| `metadata.tags` | liste | Tags de classification (OWASP, CWE, etc.) |
| `references` | liste d'URL | Liens vers la documentation de la vulnérabilité |
| `fix` | chaîne | Description de la correction à apporter |
| `metadata.cwe` | entier | Identifiant CWE associé |
| `metadata.owasp` | chaîne | Catégorie OWASP Top 10 (ex. : `A03:2021`) |

---

## Exemple complet — Injection SQL

Voici un exemple complet illustrant la détection d'une injection SQL en Go :

```yaml
id: MON-INJ-001

metadata:
  name: "Injection SQL par concaténation (Go)"
  description: >
    Une entrée utilisateur est directement concaténée dans une requête SQL,
    permettant à un attaquant de modifier la logique de la requête.
  severity: critical
  category: injection
  languages:
    - go
  tags:
    - owasp:A03:2021
    - cwe:89
  cwe: 89
  owasp: "A03:2021 — Injection"

references:
  - https://owasp.org/Top10/A03_2021-Injection/
  - https://cwe.mitre.org/data/definitions/89.html
  - https://pkg.go.dev/database/sql

# Pattern de détection : syntaxe simplifiée (correspondance de sous-expression)
# $INPUT représente n'importe quelle variable ou expression
pattern: |
  $DB.Query($SQL + $INPUT)

message: |
  Injection SQL potentielle détectée : une expression est concaténée dans une requête SQL.
  N'utilisez jamais de concaténation de chaînes pour construire des requêtes SQL.

fix: |
  Utilisez des requêtes paramétrées :

    // VULNÉRABLE
    rows, err := db.Query("SELECT * FROM users WHERE name = '" + name + "'")

    // SÉCURISÉ
    rows, err := db.Query("SELECT * FROM users WHERE name = ?", name)

# Fixtures de test (voir section "Tests de règles")
tests:
  vulnerable:
    - path: testdata/sqli_vuln.go
  safe:
    - path: testdata/sqli_safe.go
```

---

## Niveaux de gravité

| Niveau | Valeur YAML | Description |
|--------|-------------|-------------|
| Critique | `critical` | Exploitable directement, impact maximal (exécution de code, exfiltration) |
| Élevée | `high` | Vulnérabilité grave, exploitable avec peu de conditions |
| Moyenne | `medium` | Risque modéré, conditions particulières requises |
| Faible | `low` | Bonne pratique non respectée, risque limité |
| Informationnelle | `informational` | Observation sans impact direct |

---

## Patterns de détection

GoSAST supporte trois mécanismes de détection dans une règle :

### 1. Pattern simple (`pattern`)

Correspond à un seul motif dans le code source. Les métavariables (`$VAR`, `$EXPR`) correspondent à n'importe quelle expression ou valeur.

```yaml
pattern: |
  exec.Command("sh", "-c", $CMD)
```

### 2. Patterns multiples (`patterns`)

Permet de combiner plusieurs motifs avec des opérateurs logiques.

```yaml
patterns:
  - pattern: |
      $DB.Query($SQL)
  - pattern-not: |
      $DB.Query($CONST_SQL)
  - pattern-inside: |
      func $FUNC(...) {
        ...
      }
```

**Opérateurs disponibles :**

| Opérateur | Description |
|-----------|-------------|
| `pattern` | Motif à faire correspondre |
| `pattern-not` | Motif à exclure (anti-pattern) |
| `pattern-inside` | Le motif doit se trouver à l'intérieur de ce bloc |
| `pattern-not-inside` | Le motif ne doit pas se trouver à l'intérieur de ce bloc |
| `pattern-either` | L'un ou l'autre des motifs doit correspondre (OU logique) |

### 3. Analyse de flux de données (`taint`)

Suit les données depuis une source non fiable jusqu'à un point d'utilisation dangereux (sink).

```yaml
taint:
  sources:
    - pattern: |
        $R.URL.Query().Get($KEY)
    - pattern: |
        $R.FormValue($KEY)
  sinks:
    - pattern: |
        $DB.Query($SINK)
    - pattern: |
        $DB.Exec($SINK)
  sanitizers:
    - pattern: |
        html.EscapeString($INPUT)
    - pattern: |
        sqlx.Rebind($INPUT)
```

---

## Tests de règles

GoSAST inclut un système de tests de règles basé sur des fichiers de fixture. Pour chaque règle, vous pouvez fournir des exemples de code vulnérable et de code sécurisé.

### Structure des répertoires de tests

```
mes-regles/
├── mon-inj-001.yml          # Définition de la règle
└── testdata/
    ├── mon-inj-001-vuln.go  # Code devant déclencher la règle
    └── mon-inj-001-safe.go  # Code ne devant PAS déclencher la règle
```

### Fichier de fixture vulnérable (`mon-inj-001-vuln.go`)

```go
// gosast:expect MON-INJ-001
package main

import "database/sql"

func getUser(db *sql.DB, name string) {
    // La règle doit se déclencher sur cette ligne
    rows, _ := db.Query("SELECT * FROM users WHERE name = '" + name + "'")
    _ = rows
}
```

### Fichier de fixture sécurisé (`mon-inj-001-safe.go`)

```go
// gosast:safe
package main

import "database/sql"

func getUser(db *sql.DB, name string) {
    // La règle ne doit PAS se déclencher ici
    rows, _ := db.Query("SELECT * FROM users WHERE name = ?", name)
    _ = rows
}
```

### Lancer les tests de règles

```bash
# Tester toutes les règles dans un répertoire
gosast rules validate --test ./mes-regles/

# Tester un fichier de règle spécifique
gosast rules validate --test ./mes-regles/mon-inj-001.yml
```

Exemple de sortie :

```
✅ MON-INJ-001 : 1 cas vulnérable détecté, 1 cas sûr non détecté — OK
```

---

## Utilisation avec `--rules`

### Via la ligne de commande

```bash
# Utiliser un répertoire de règles personnalisées
gosast scan --rules ./mes-regles/ ./mon-projet

# Utiliser un fichier de règle unique
gosast scan --rules ./mes-regles/mon-inj-001.yml ./mon-projet

# Combiner plusieurs répertoires de règles
gosast scan --rules ./mes-regles/ --rules ./regles-equipe/ ./mon-projet
```

### Via le fichier de configuration

```yaml
# .gosast.yml
rules:
  directories:
    - ./mes-regles
    - ./regles-equipe
```

---

## Bonnes pratiques

1. **Préfixez vos identifiants** : Utilisez un préfixe propre à votre organisation pour éviter les conflits avec les règles intégrées (ex. : `ACME-001` plutôt que `INJ-001`).

2. **Fournissez toujours des tests** : Les fichiers de fixture permettent de valider que la règle détecte bien les cas vulnérables et ne génère pas de faux positifs sur le code sécurisé.

3. **Incluez un champ `fix`** : Les développeurs bénéficient d'un guide de correction directement dans le rapport.

4. **Utilisez `taint` pour les injections** : L'analyse de flux de données est plus précise que les patterns simples pour les vulnérabilités d'injection, car elle suit les données à travers plusieurs fonctions.

5. **Soyez précis dans les patterns** : Un pattern trop large génèrera de nombreux faux positifs. Utilisez `pattern-not` et `pattern-not-inside` pour affiner la détection.

6. **Documentez le contexte** : Le champ `description` doit expliquer pourquoi le code est vulnérable, pas seulement ce qu'il fait.

---

## Prochaine étape

→ [Intégration CI/CD](integration-ci.md)
