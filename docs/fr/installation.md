# Installation de GoSAST

> [Retour à l'accueil](../../README.fr.md) · [Documentation](.)

---

## Table des matières

- [Prérequis système](#prérequis-système)
- [Via binaire téléchargeable](#via-binaire-téléchargeable)
- [Via Homebrew](#via-homebrew)
- [Via Docker](#via-docker)
- [Compilation depuis les sources](#compilation-depuis-les-sources)
- [Vérification de l'installation](#vérification-de-linstallation)

---

## Prérequis système

### Pour l'utilisation du binaire précompilé

| Système d'exploitation | Architecture | Version minimale |
|------------------------|--------------|-----------------|
| Linux                  | amd64, arm64 | Noyau 3.2+      |
| macOS                  | amd64, arm64 | macOS 11 (Big Sur) |
| Windows                | amd64        | Windows 10 / Server 2019 |

Aucune dépendance externe n'est requise pour le binaire précompilé.

### Pour la compilation depuis les sources

- **Go** 1.22 ou supérieur — [télécharger Go](https://go.dev/dl/)
- **Git** 2.x ou supérieur

### Pour l'utilisation via Docker

- **Docker Engine** 20.10 ou supérieur

---

## Via binaire téléchargeable

1. Rendez-vous sur la [page des releases](https://github.com/baby-whales-pod/sast-scan/releases) et téléchargez l'archive correspondant à votre système.

2. Extrayez l'archive :

   **Linux / macOS :**
   ```bash
   tar -xzf gosast_Linux_x86_64.tar.gz
   ```

   **Windows :**
   ```powershell
   Expand-Archive gosast_Windows_x86_64.zip -DestinationPath .
   ```

3. Déplacez le binaire dans un répertoire de votre `PATH` :

   **Linux / macOS :**
   ```bash
   sudo mv gosast /usr/local/bin/gosast
   sudo chmod +x /usr/local/bin/gosast
   ```

   **Windows :**
   Copiez `gosast.exe` dans un répertoire présent dans votre variable d'environnement `PATH` (par exemple `C:\Windows\System32` ou un répertoire personnel dédié).

4. Vérifiez l'installation :
   ```bash
   gosast version
   ```

---

## Via Homebrew

Homebrew est disponible sur macOS et Linux.

```bash
# Ajouter le tap GoSAST (première installation)
brew tap baby-whales-pod/tap

# Installer GoSAST
brew install gosast
```

Pour mettre à jour GoSAST ultérieurement :

```bash
brew update && brew upgrade gosast
```

---

## Via Docker

GoSAST est disponible en tant qu'image Docker officielle sur GitHub Container Registry.

### Utilisation de base

```bash
docker run --rm \
  -v $(pwd):/src \
  ghcr.io/baby-whales-pod/sast-scan scan /src
```

### Avec options avancées

```bash
# Sortie au format SARIF
docker run --rm \
  -v $(pwd):/src \
  ghcr.io/baby-whales-pod/sast-scan scan \
  --output sarif \
  --output-file /src/resultats.sarif \
  /src

# Utiliser une version spécifique
docker run --rm \
  -v $(pwd):/src \
  ghcr.io/baby-whales-pod/sast-scan:v1.0.0 scan /src
```

### Créer un alias pratique

Ajoutez ceci à votre `~/.bashrc` ou `~/.zshrc` pour utiliser `gosast` comme si c'était un binaire local :

```bash
alias gosast='docker run --rm -v $(pwd):/src ghcr.io/baby-whales-pod/sast-scan'
```

### Tags disponibles

| Tag       | Description                           |
|-----------|---------------------------------------|
| `latest`  | Dernière version stable               |
| `v1.x.x`  | Version spécifique                    |
| `main`    | Dernière version du code source (main) |

---

## Compilation depuis les sources

### Via `go install` (recommandé)

La méthode la plus simple pour installer la dernière version publiée :

```bash
go install github.com/baby-whales-pod/sast-scan/cmd/gosast@latest
```

Le binaire sera installé dans `$GOPATH/bin` (ou `$HOME/go/bin` par défaut). Assurez-vous que ce répertoire est dans votre `PATH` :

```bash
export PATH="$HOME/go/bin:$PATH"
```

### Compilation manuelle depuis le dépôt

```bash
# Cloner le dépôt
git clone https://github.com/baby-whales-pod/sast-scan.git
cd sast-scan

# Compiler
go build -o gosast ./cmd/gosast

# (Optionnel) Installer dans le PATH système
sudo mv gosast /usr/local/bin/gosast
```

### Exécuter les tests avant installation

```bash
# Lancer la suite de tests complète
go test ./...

# Lancer les tests avec couverture
go test -cover ./...
```

---

## Vérification de l'installation

Après installation, vérifiez que GoSAST fonctionne correctement :

```bash
# Afficher la version
gosast version

# Afficher l'aide
gosast --help

# Lancer une analyse rapide sur le répertoire courant
gosast scan .
```

Exemple de sortie attendue :

```
GoSAST v1.0.0 (commit: abc1234, built: 2024-01-15)
```

---

## Mise à jour

### Binaire / Homebrew

Retéléchargez le binaire depuis la [page des releases](https://github.com/baby-whales-pod/sast-scan/releases), ou via Homebrew :

```bash
brew upgrade gosast
```

### Via `go install`

```bash
go install github.com/baby-whales-pod/sast-scan/cmd/gosast@latest
```

### Via Docker

```bash
docker pull ghcr.io/baby-whales-pod/sast-scan:latest
```

---

## Prochaine étape

→ [Guide d'utilisation](utilisation.md)
