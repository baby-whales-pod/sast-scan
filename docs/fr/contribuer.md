# Guide de contribution

> [Retour à l'accueil](../../README.fr.md) · [Documentation](.)

---

## Table des matières

- [Prérequis](#prérequis)
- [Compiler et tester localement](#compiler-et-tester-localement)
- [Comment ajouter une règle](#comment-ajouter-une-règle)
- [Convention de nommage des règles](#convention-de-nommage-des-règles)
- [Soumettre une pull request](#soumettre-une-pull-request)
- [Code de conduite](#code-de-conduite)

---

## Prérequis

Pour contribuer à GoSAST, vous aurez besoin de :

- **Go** 1.22 ou supérieur — [télécharger Go](https://go.dev/dl/)
- **Git** 2.x ou supérieur
- Un compte **GitHub**

Outils optionnels mais recommandés :

- `golangci-lint` pour l'analyse statique du code Go
- `gopls` (serveur de langage Go) pour une meilleure expérience dans votre éditeur

---

## Compiler et tester localement

### Cloner le dépôt

```bash
git clone https://github.com/baby-whales-pod/sast-scan.git
cd sast-scan
```

### Installer les dépendances

```bash
go mod download
```

### Compiler le binaire

```bash
# Compilation simple
go build -o gosast ./cmd/gosast

# Compilation avec informations de version (recommandé)
VERSION=$(git describe --tags --always --dirty)
COMMIT=$(git rev-parse --short HEAD)
DATE=$(date -u +%Y-%m-%dT%H:%M:%SZ)

go build \
  -ldflags "-X main.Version=${VERSION} -X main.Commit=${COMMIT} -X main.Date=${DATE}" \
  -o gosast \
  ./cmd/gosast
```

### Lancer la suite de tests

```bash
# Lancer tous les tests
go test ./...

# Lancer les tests avec couverture de code
go test -cover ./...

# Lancer les tests avec rapport de couverture HTML
go test -coverprofile=coverage.out ./...
go tool cover -html=coverage.out -o coverage.html

# Lancer les tests d'un package spécifique
go test ./internal/rules/...

# Lancer un test spécifique
go test -run TestSQLInjectionRule ./internal/rules/injection/...

# Lancer les tests avec le détecteur de race conditions
go test -race ./...
```

### Vérifications de qualité du code

```bash
# Lancer le linter (nécessite golangci-lint)
golangci-lint run ./...

# Formater le code
gofmt -w .

# Vérifier les imports
goimports -w .

# Analyser avec go vet
go vet ./...
```

### Tester une règle personnalisée localement

```bash
# Valider une règle
./gosast rules validate ./mes-regles/ma-regle.yml

# Tester la règle sur un fichier
./gosast scan --rules ./mes-regles/ ./chemin/vers/code/de/test

# Lancer les fixtures de test de la règle
./gosast rules validate --test ./mes-regles/
```

---

## Comment ajouter une règle

### 1. Identifier la vulnérabilité

Avant d'écrire une règle, assurez-vous que :
- La vulnérabilité n'est pas déjà couverte par une règle existante (`gosast rules list`)
- La règle cible une problématique de sécurité réelle et documentée
- Vous avez un exemple de code vulnérable et un exemple de code sécurisé

### 2. Déterminer la catégorie et l'identifiant

Consultez le [catalogue des règles](regles.md) pour identifier la catégorie appropriée et choisir le prochain identifiant disponible.

Exemples de catégories : `INJ`, `AUTH`, `CRYPTO`, `XSS`, `PATH`, `DESER`, `SSRF`, `INFO`, `DEP`, `IAC`, `SEC`, `MEM`.

### 3. Créer le fichier de règle

Les règles intégrées se trouvent dans le répertoire `rules/` du dépôt, organisées par catégorie :

```
rules/
├── injection/
│   ├── inj-001-sql-concat.yml
│   ├── inj-002-sql-sprintf.yml
│   └── ...
├── auth/
├── crypto/
└── ...
```

Créez votre fichier de règle en respectant la [structure YAML décrite dans le guide des règles personnalisées](regles-personnalisees.md).

### 4. Écrire les fixtures de test

Pour chaque règle, créez au minimum :
- Un fichier de code **vulnérable** qui doit déclencher la règle
- Un fichier de code **sécurisé** qui ne doit PAS déclencher la règle

```
rules/injection/testdata/
├── inj-001-vuln.go   # Doit déclencher INJ-001
└── inj-001-safe.go   # Ne doit PAS déclencher INJ-001
```

### 5. Valider et tester

```bash
# Valider la syntaxe de la règle
go run ./cmd/gosast rules validate rules/injection/inj-001-sql-concat.yml

# Lancer les tests de la règle
go run ./cmd/gosast rules validate --test rules/injection/inj-001-sql-concat.yml

# Lancer tous les tests de règles
go test ./internal/rules/...
```

### 6. Documenter la règle

Ajoutez la règle au catalogue [docs/fr/regles.md](regles.md) et à son équivalent anglais `docs/rules.md`.

---

## Convention de nommage des règles

### Identifiants de règles

```
<CATÉGORIE>-<NNN>
```

- `<CATÉGORIE>` : préfixe en majuscules à 2-6 lettres (ex. : `INJ`, `AUTH`, `CRYPTO`)
- `<NNN>` : numéro séquentiel à trois chiffres, commençant à `001`

Exemples valides : `INJ-001`, `AUTH-042`, `CRYPTO-007`, `IAC-012`

### Noms de fichiers de règles

```
<catégorie-minuscule>-<nnn>-<description-courte>.yml
```

Exemples :
- `inj-001-sql-concat.yml`
- `auth-002-jwt-weak-alg.yml`
- `crypto-010-tls-skip-verify.yml`

### Règles de nommage des variables dans les patterns

- `$INPUT`, `$VAR`, `$EXPR` : expressions quelconques
- `$DB`, `$CLIENT`, `$CONN` : variables représentant une connexion ou un client
- `$SQL`, `$QUERY`, `$CMD` : chaînes représentant des requêtes ou commandes
- `$FUNC`, `$METHOD` : noms de fonctions
- `$CONST` : constantes (pour les anti-patterns)

---

## Soumettre une pull request

### Flux de travail

1. **Forker** le dépôt sur GitHub

2. **Créer une branche** à partir de `main` :
   ```bash
   git checkout -b feat/regle-inj-nouvelle origin/main
   ```
   Conventions de nommage des branches :
   - `feat/<description>` — nouvelle fonctionnalité ou règle
   - `fix/<description>` — correction de bogue
   - `docs/<description>` — documentation uniquement
   - `refactor/<description>` — refactorisation sans changement fonctionnel

3. **Implémenter** vos modifications en suivant les conventions décrites ci-dessus

4. **Vérifier** que tous les tests passent :
   ```bash
   go test ./...
   golangci-lint run ./...
   ```

5. **Committer** avec un message clair au format [Conventional Commits](https://www.conventionalcommits.org/) :
   ```bash
   git commit -m "feat(rules): ajouter règle INJ-011 pour l'injection NoSQL"
   git commit -m "fix(rules): corriger faux positif dans CRYPTO-009"
   git commit -m "docs: mettre à jour le guide de contribution"
   ```

6. **Pousser** votre branche :
   ```bash
   git push origin feat/regle-inj-nouvelle
   ```

7. **Ouvrir une pull request** sur GitHub vers la branche `main`

### Checklist avant soumission

Avant d'ouvrir une pull request, vérifiez les points suivants :

- [ ] Les tests unitaires passent (`go test ./...`)
- [ ] Le linter ne signale pas d'erreurs (`golangci-lint run ./...`)
- [ ] Les fixtures de test (code vulnérable et sécurisé) sont présentes pour toute nouvelle règle
- [ ] La règle est documentée dans le catalogue (`docs/fr/regles.md` et `docs/rules.md`)
- [ ] Le code est formaté (`gofmt -w .`)
- [ ] Le message de commit suit la convention Conventional Commits

### Ce que nous vérifions dans les revues de code

- **Précision de la règle** : la règle détecte-t-elle réellement la vulnérabilité visée sans trop de faux positifs ?
- **Couverture des tests** : les fixtures couvrent-elles les cas limites importants ?
- **Qualité de la documentation** : le `message` et le `fix` sont-ils clairs et exploitables ?
- **Cohérence** : la règle respecte-t-elle les conventions du projet ?

---

## Code de conduite

GoSAST s'engage à maintenir un environnement ouvert et accueillant. Tous les contributeurs sont tenus de respecter notre code de conduite (Code of Conduct, à venir).

En résumé :
- Soyez respectueux et bienveillant envers les autres contributeurs
- Les critiques doivent porter sur le code, jamais sur les personnes
- Tout type de harcèlement est inacceptable

---

## Obtenir de l'aide

- 💬 **Discussions** : [GitHub Discussions](https://github.com/baby-whales-pod/sast-scan/discussions)
- 🐛 **Signaler un bogue** : [Ouvrir une issue](https://github.com/baby-whales-pod/sast-scan/issues/new?template=bug_report.md)
- 💡 **Proposer une fonctionnalité** : [Ouvrir une issue](https://github.com/baby-whales-pod/sast-scan/issues/new?template=feature_request.md)
- 🔒 **Signaler une vulnérabilité de sécurité** : consultez la politique de sécurité du dépôt (SECURITY.md, à venir)

---

*Merci de contribuer à GoSAST !*
