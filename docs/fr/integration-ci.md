# Intégration CI/CD

> [Retour à l'accueil](../../README.fr.md) · [Documentation](.)

---

## Table des matières

- [Stratégie d'intégration recommandée](#stratégie-dintégration-recommandée)
- [GitHub Actions](#github-actions)
- [GitLab CI](#gitlab-ci)
- [Jenkins](#jenkins)
- [Docker dans le pipeline CI](#docker-dans-le-pipeline-ci)
- [Gestion des faux positifs en CI](#gestion-des-faux-positifs-en-ci)

---

## Stratégie d'intégration recommandée

Pour une intégration CI/CD efficace, nous recommandons :

1. **Utiliser le format SARIF** pour bénéficier de l'intégration native avec les plateformes de gestion de code
2. **Définir un seuil `--fail-on`** adapté à votre contexte (généralement `high` pour la branche principale)
3. **Archiver les rapports** comme artefacts CI pour audit ultérieur
4. **Ne pas bloquer les PR** sur les vulnérabilités de gravité basse ou informationnelle

---

## GitHub Actions

### Workflow minimal

```yaml
# .github/workflows/gosast.yml
name: GoSAST Security Scan

on:
  push:
    branches: [main, develop]
  pull_request:
    branches: [main]

jobs:
  gosast:
    name: Analyse statique de sécurité
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write   # Requis pour l'upload SARIF

    steps:
      - name: Récupérer le code
        uses: actions/checkout@v4

      - name: Configurer Go
        uses: actions/setup-go@v5
        with:
          go-version: '1.22'

      - name: Installer GoSAST
        run: go install github.com/baby-whales-pod/sast-scan/cmd/gosast@latest

      - name: Lancer l'analyse
        run: |
          gosast scan \
            --output sarif \
            --output-file gosast.sarif \
            --fail-on high \
            --no-color \
            .
        continue-on-error: true  # Ne pas bloquer l'upload SARIF en cas d'échec

      - name: Uploader le rapport SARIF vers GitHub Advanced Security
        uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: gosast.sarif
          category: gosast
```

### Workflow avancé avec cache et règles personnalisées

```yaml
# .github/workflows/gosast-advanced.yml
name: GoSAST Security Scan (Avancé)

on:
  push:
    branches: [main]
  pull_request:
    branches: [main]
  schedule:
    - cron: '0 2 * * 1'  # Chaque lundi à 2h du matin

jobs:
  gosast:
    name: Analyse de sécurité
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write

    steps:
      - uses: actions/checkout@v4

      - uses: actions/setup-go@v5
        with:
          go-version: '1.22'
          cache: true

      - name: Cache du binaire GoSAST
        uses: actions/cache@v4
        with:
          path: ~/go/bin/gosast
          key: gosast-${{ runner.os }}-latest

      - name: Installer GoSAST
        run: |
          if [ ! -f ~/go/bin/gosast ]; then
            go install github.com/baby-whales-pod/sast-scan/cmd/gosast@latest
          fi

      - name: Analyse GoSAST
        run: |
          gosast scan \
            --output sarif \
            --output-file gosast.sarif \
            --fail-on high \
            --severity low \
            --exclude "vendor/**" \
            --exclude "testdata/**" \
            --no-color \
            .

      - name: Upload SARIF
        uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: gosast.sarif

      - name: Archiver le rapport SARIF
        uses: actions/upload-artifact@v4
        if: always()
        with:
          name: gosast-rapport-${{ github.run_id }}
          path: gosast.sarif
          retention-days: 30
```

### Utiliser l'image Docker dans GitHub Actions

```yaml
- name: Analyse avec Docker
  run: |
    docker run --rm \
      -v ${{ github.workspace }}:/src \
      ghcr.io/baby-whales-pod/sast-scan scan \
      --output sarif \
      --output-file /src/gosast.sarif \
      --fail-on high \
      /src
```

---

## GitLab CI

### Configuration de base

```yaml
# .gitlab-ci.yml (extrait)

gosast:
  stage: test
  image: golang:1.22-alpine
  before_script:
    - go install github.com/baby-whales-pod/sast-scan/cmd/gosast@latest
  script:
    - |
      gosast scan \
        --output sarif \
        --output-file gl-sast-report.sarif \
        --fail-on high \
        --no-color \
        .
  artifacts:
    when: always
    reports:
      sast: gl-sast-report.sarif
    paths:
      - gl-sast-report.sarif
    expire_in: 30 days
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
```

### Utiliser l'image Docker directement

```yaml
gosast-docker:
  stage: test
  image: docker:24
  services:
    - docker:24-dind
  script:
    - |
      docker run --rm \
        -v $CI_PROJECT_DIR:/src \
        ghcr.io/baby-whales-pod/sast-scan scan \
        --output sarif \
        --output-file /src/gosast.sarif \
        --fail-on high \
        /src
  artifacts:
    when: always
    reports:
      sast: gosast.sarif
```

### Pipeline GitLab complet avec plusieurs étapes

```yaml
stages:
  - build
  - test
  - security
  - deploy

# ... étapes build et test ...

gosast-analyse:
  stage: security
  image: golang:1.22
  variables:
    GOSAST_SEVERITY: high
  before_script:
    - go install github.com/baby-whales-pod/sast-scan/cmd/gosast@latest
  script:
    - |
      gosast scan \
        --output sarif \
        --output-file gosast.sarif \
        --fail-on $GOSAST_SEVERITY \
        --exclude "vendor/**" \
        --no-color \
        .
    - echo "Analyse GoSAST terminée"
  artifacts:
    when: always
    reports:
      sast: gosast.sarif
    paths:
      - gosast.sarif
    expire_in: 7 days
  allow_failure: false
  only:
    - main
    - merge_requests
```

---

## Jenkins

### Pipeline déclaratif (Jenkinsfile)

```groovy
pipeline {
    agent any

    environment {
        GOPATH = "${WORKSPACE}/go"
        PATH = "${GOPATH}/bin:${env.PATH}"
    }

    stages {
        stage('Checkout') {
            steps {
                checkout scm
            }
        }

        stage('Installer GoSAST') {
            steps {
                sh 'go install github.com/baby-whales-pod/sast-scan/cmd/gosast@latest'
            }
        }

        stage('Analyse de sécurité') {
            steps {
                sh '''
                    gosast scan \
                        --output sarif \
                        --output-file gosast.sarif \
                        --fail-on high \
                        --no-color \
                        .
                '''
            }
            post {
                always {
                    // Archiver le rapport SARIF
                    archiveArtifacts artifacts: 'gosast.sarif', allowEmptyArchive: true

                    // Publication des résultats JUnit (pour le tableau de bord Jenkins)
                    sh '''
                        gosast scan \
                            --output junit \
                            --output-file gosast-junit.xml \
                            --no-color \
                            . || true
                    '''
                    junit testResults: 'gosast-junit.xml', allowEmptyResults: true
                }
            }
        }
    }

    post {
        failure {
            echo 'GoSAST a détecté des vulnérabilités. Consultez le rapport.'
        }
    }
}
```

### Avec Docker dans Jenkins

```groovy
pipeline {
    agent {
        docker {
            image 'ghcr.io/baby-whales-pod/sast-scan:latest'
            args '-v /var/run/docker.sock:/var/run/docker.sock'
        }
    }

    stages {
        stage('Analyse de sécurité') {
            steps {
                sh '''
                    gosast scan \
                        --output sarif \
                        --output-file gosast.sarif \
                        --fail-on high \
                        /workspace
                '''
            }
        }
    }

    post {
        always {
            archiveArtifacts artifacts: 'gosast.sarif'
        }
    }
}
```

---

## Docker dans le pipeline CI

Quelle que soit la plateforme CI, vous pouvez utiliser l'image Docker officielle :

```bash
docker run --rm \
  -v $(pwd):/src \
  -e GOSAST_NO_COLOR=1 \
  ghcr.io/baby-whales-pod/sast-scan scan \
  --output sarif \
  --output-file /src/gosast.sarif \
  --fail-on high \
  /src
```

### Variables d'environnement supportées

| Variable | Équivalent CLI | Description |
|----------|---------------|-------------|
| `GOSAST_NO_COLOR` | `--no-color` | Désactiver les couleurs (`1` pour activer) |
| `GOSAST_SEVERITY` | `--severity` | Gravité minimale |
| `GOSAST_FAIL_ON` | `--fail-on` | Seuil d'échec |
| `GOSAST_OUTPUT` | `--output` | Format de sortie |
| `GOSAST_WORKERS` | `--workers` | Nombre de workers |
| `GOSAST_TIMEOUT` | `--timeout` | Délai maximal |

---

## Gestion des faux positifs en CI

### Supprimer une alerte dans le code

Ajoutez un commentaire `// gosast:ignore <ID>` sur la ligne concernée :

```go
// gosast:ignore CRYPTO-001 -- MD5 utilisé ici uniquement pour des checksums non sécuritaires
hash := md5.Sum(data)
```

### Désactiver une règle pour un bloc

```go
// gosast:disable CRYPTO-001
func legacyHash(data []byte) []byte {
    hash := md5.Sum(data)
    return hash[:]
}
// gosast:enable CRYPTO-001
```

### Désactiver des règles globalement

Dans `.gosast.yml` :

```yaml
rules:
  disable:
    - INFO-001  # Faux positif accepté en interne
```

---

## Prochaine étape

→ [Formats de sortie](formats-sortie.md)
