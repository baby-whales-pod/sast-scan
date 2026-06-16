# Catalogue des règles intégrées

> [Retour à l'accueil](../../README.fr.md) · [Documentation](.)

---

## Table des matières

- [Convention de nommage](#convention-de-nommage)
- [Niveaux de gravité](#niveaux-de-gravité)
- [INJ — Injection](#inj-injection)
- [AUTH — Authentification et sessions](#auth-authentification-et-sessions)
- [CRYPTO — Cryptographie](#crypto-cryptographie)
- [XSS — Cross-Site Scripting](#xss-cross-site-scripting)
- [PATH — Traversée de répertoires](#path-traversée-de-répertoires)
- [DESER — Désérialisation](#deser-désérialisation)
- [SSRF — SSRF et redirections ouvertes](#ssrf-ssrf-et-redirections-ouvertes)
- [INFO — Divulgation d'informations](#info-divulgation-dinformations)
- [DEP — Dépendances vulnérables](#dep-dépendances-vulnérables)
- [IAC — Infrastructure as Code](#iac-infrastructure-as-code)
- [SEC — Détection de secrets](#sec-détection-de-secrets)
- [MEM — Mémoire et concurrence](#mem-mémoire-et-concurrence)

---

## Convention de nommage

Les identifiants de règles suivent le format `<CATÉGORIE>-<NNN>` :

- `<CATÉGORIE>` : préfixe en majuscules de 2 à 6 lettres identifiant la famille de vulnérabilité
- `<NNN>` : numéro séquentiel à trois chiffres (ex. : `001`, `042`)

Exemple : `INJ-001` désigne la première règle de la catégorie Injection.

---

## Niveaux de gravité

| Niveau | Description |
|--------|-------------|
| `critical` | Vulnérabilité exploitable directement, impact maximal (RCE, exfiltration de données sensibles) |
| `high` | Vulnérabilité grave avec fort potentiel d'exploitation |
| `medium` | Vulnérabilité modérée nécessitant des conditions particulières |
| `low` | Faible risque, bonne pratique non respectée |
| `informational` | Observation sans impact direct sur la sécurité |

---

## INJ — Injection

Détection des injections dans les requêtes SQL, les commandes OS, les annuaires LDAP, les requêtes XPath et autres interpréteurs.

| Identifiant | Gravité | Description | Langages |
|-------------|---------|-------------|---------|
| `INJ-001` | critical | Injection SQL via concaténation de chaînes | Go, Python, Java, PHP, Ruby, C# |
| `INJ-002` | critical | Injection SQL via `fmt.Sprintf` ou équivalent | Go |
| `INJ-003` | critical | Injection de commande OS (`exec.Command`, `os.system`, `subprocess`) | Go, Python, Ruby, PHP |
| `INJ-004` | high | Injection LDAP — filtre non filtré | Java, C# |
| `INJ-005` | high | Injection XPath — expression construite depuis l'entrée utilisateur | Java, C#, PHP |
| `INJ-006` | medium | Injection NoSQL (MongoDB, Elasticsearch) | JavaScript, Python |
| `INJ-007` | high | Injection de template (SSTI) | Python, JavaScript, PHP, Ruby |
| `INJ-008` | critical | Injection de commande via `sh -c` avec données non filtrées | Go, Python, Ruby |
| `INJ-009` | medium | Injection Log — données utilisateur insérées dans les journaux sans assainissement | Tous |
| `INJ-010` | high | Injection CSV — données non échappées dans les exports | Go, Python, Java |

---

## AUTH — Authentification et sessions

Détection des failles d'authentification, de gestion de sessions et d'identifiants codés en dur.

| Identifiant | Gravité | Description | Langages |
|-------------|---------|-------------|---------|
| `AUTH-001` | critical | Identifiant codé en dur (mot de passe, clé API dans le code source) | Tous |
| `AUTH-002` | high | Jeton JWT signé avec un algorithme faible (`none`, `HS256` avec secret vide) | Go, Python, JavaScript, Java |
| `AUTH-003` | medium | Cookie de session sans attribut `HttpOnly` ou `Secure` | Go, Python, JavaScript, PHP, Ruby |
| `AUTH-004` | high | Absence de protection CSRF sur les requêtes mutantes | Go, Python, JavaScript, PHP, Ruby |
| `AUTH-005` | high | Génération de jeton aléatoire non cryptographiquement sûr | Go, Python, JavaScript, Java |
| `AUTH-006` | medium | Délai de session inexistant ou excessivement long | Go, Python, JavaScript, PHP |
| `AUTH-007` | high | Vérification de mot de passe par comparaison en temps non constant | Go, Python, Java, C# |
| `AUTH-008` | critical | Authentification contournable — condition toujours vraie | Tous |
| `AUTH-009` | medium | Nom d'utilisateur révélé dans les messages d'erreur | Tous |
| `AUTH-010` | high | Token OAuth2 stocké en clair dans le code | Tous |

---

## CRYPTO — Cryptographie

Détection des usages d'algorithmes cryptographiques faibles ou obsolètes.

| Identifiant | Gravité | Description | Langages |
|-------------|---------|-------------|---------|
| `CRYPTO-001` | high | Utilisation de MD5 pour le hachage | Tous |
| `CRYPTO-002` | high | Utilisation de SHA-1 pour le hachage | Tous |
| `CRYPTO-003` | critical | Utilisation de DES ou 3DES pour le chiffrement | Tous |
| `CRYPTO-004` | critical | Clé de chiffrement codée en dur | Tous |
| `CRYPTO-005` | high | Utilisation de RC4 | Tous |
| `CRYPTO-006` | high | Chiffrement AES en mode ECB | Go, Python, Java |
| `CRYPTO-007` | high | Vecteur d'initialisation (IV) constant ou nul | Go, Python, Java |
| `CRYPTO-008` | medium | Graine (seed) du générateur de nombres aléatoires prédictible | Go, Python, Java, C# |
| `CRYPTO-009` | medium | Utilisation de `math/rand` au lieu de `crypto/rand` | Go |
| `CRYPTO-010` | high | Certificat TLS avec validation désactivée (`InsecureSkipVerify`) | Go |
| `CRYPTO-011` | high | Version TLS insuffisante (TLS 1.0 ou 1.1) | Go, Java, Python |
| `CRYPTO-012` | medium | Hachage de mot de passe sans sel (salt) | Python, PHP, Ruby |

---

## XSS — Cross-Site Scripting

Détection des vulnérabilités XSS réfléchies, stockées et basées sur le DOM.

| Identifiant | Gravité | Description | Langages |
|-------------|---------|-------------|---------|
| `XSS-001` | high | Injection XSS réfléchie — données utilisateur insérées dans le HTML sans encodage | Go, Python, JavaScript, PHP, Ruby |
| `XSS-002` | high | Injection XSS dans un template HTML sans l'utilisation d'une fonction d'échappement | Go, Python, JavaScript, PHP |
| `XSS-003` | high | `innerHTML` défini avec des données non fiables | JavaScript |
| `XSS-004` | medium | `document.write()` avec des données non fiables | JavaScript |
| `XSS-005` | high | `dangerouslySetInnerHTML` dans React avec des données non fiables | JavaScript |
| `XSS-006` | medium | Désactivation de l'auto-échappement dans les templates (ex. : `template.HTML`, `safe` filter) | Go, Python |

---

## PATH — Traversée de répertoires

Détection des vulnérabilités permettant l'accès à des fichiers arbitraires hors des répertoires autorisés.

| Identifiant | Gravité | Description | Langages |
|-------------|---------|-------------|---------|
| `PATH-001` | high | Traversée de répertoire — chemin de fichier construit depuis l'entrée utilisateur sans validation | Go, Python, Java, PHP, Ruby |
| `PATH-002` | high | Inclusion de fichier distant (RFI) — `include`/`require` avec URL externe | PHP |
| `PATH-003` | medium | Inclusion de fichier local (LFI) via chemin contrôlé par l'utilisateur | PHP, Python |
| `PATH-004` | high | Extraction d'archive ZIP sans validation du chemin de destination (Zip Slip) | Go, Python, Java |
| `PATH-005` | medium | Accès à des fichiers de configuration sensibles depuis des chemins contrôlables | Tous |

---

## DESER — Désérialisation

Détection des désérialisations non sécurisées pouvant mener à l'exécution de code arbitraire.

| Identifiant | Gravité | Description | Langages |
|-------------|---------|-------------|---------|
| `DESER-001` | critical | Désérialisation Java native (`ObjectInputStream`) avec données non fiables | Java |
| `DESER-002` | critical | Désérialisation Python `pickle` avec données non fiables | Python |
| `DESER-003` | high | Désérialisation YAML sans schéma sécurisé (ex. : `yaml.load` sans `Loader=yaml.SafeLoader`) | Python |
| `DESER-004` | high | Désérialisation PHP (`unserialize`) avec données contrôlées par l'utilisateur | PHP |
| `DESER-005` | high | Désérialisation Ruby (`Marshal.load`) avec données non fiables | Ruby |
| `DESER-006` | medium | Désérialisation JSON vers des types génériques sans validation | Go, Java |

---

## SSRF — SSRF et redirections ouvertes

Détection des requêtes forgées côté serveur et des redirections non contrôlées.

| Identifiant | Gravité | Description | Langages |
|-------------|---------|-------------|---------|
| `SSRF-001` | high | SSRF — URL construite depuis l'entrée utilisateur dans une requête HTTP sortante | Go, Python, Java, PHP, Ruby |
| `SSRF-002` | high | Redirection ouverte — URL de redirection contrôlée par l'utilisateur | Go, Python, JavaScript, Java, PHP, Ruby |
| `SSRF-003` | medium | SSRF via résolution DNS avec données utilisateur | Go, Python, Java |
| `SSRF-004` | high | Accès aux métadonnées cloud depuis une URL contrôlable (ex. : `169.254.169.254`) | Go, Python, Java |

---

## INFO — Divulgation d'informations

Détection des fuites d'informations sensibles dans les réponses, les journaux ou les messages d'erreur.

| Identifiant | Gravité | Description | Langages |
|-------------|---------|-------------|---------|
| `INFO-001` | low | Version de l'application exposée dans les en-têtes HTTP | Go, Python, Java, PHP |
| `INFO-002` | medium | Trace de pile (stack trace) exposée dans la réponse HTTP | Go, Python, Java, PHP, Ruby |
| `INFO-003` | medium | Informations de débogage activées en production | Go, Python, JavaScript, Java, PHP |
| `INFO-004` | low | Commentaires contenant des informations sensibles dans le code | Tous |
| `INFO-005` | medium | Bannière de service exposant la version du serveur | Tous |
| `INFO-006` | high | Données personnelles (PII) enregistrées dans les journaux | Tous |
| `INFO-007` | high | Numéros de carte bancaire ou données financières non masquées dans les journaux | Tous |

---

## DEP — Dépendances vulnérables

Détection des dépendances connues comme vulnérables.

| Identifiant | Gravité | Description | Fichiers analysés |
|-------------|---------|-------------|------------------|
| `DEP-001` | variable | Dépendance avec CVE connue | `go.sum`, `requirements.txt`, `package.json`, `pom.xml`, `Gemfile.lock`, `Cargo.lock` |
| `DEP-002` | medium | Dépendance épinglée à une version ancienne (> 2 ans sans mise à jour) | Tous les manifestes |
| `DEP-003` | low | Dépendance sans version explicite | `requirements.txt`, `package.json` |

> **Note :** La gravité des règles `DEP-001` est héritée de la base de données de vulnérabilités (CVE/GHSA).

---

## IAC — Infrastructure as Code

Détection des mauvaises configurations dans les fichiers Terraform, HCL, Kubernetes YAML et Dockerfiles.

| Identifiant | Gravité | Description | Fichiers |
|-------------|---------|-------------|---------|
| `IAC-001` | high | Bucket S3 publiquement accessible | Terraform, HCL |
| `IAC-002` | high | Groupe de sécurité AWS avec règle entrante 0.0.0.0/0 sur des ports critiques | Terraform |
| `IAC-003` | medium | Chiffrement au repos désactivé sur un volume EBS ou RDS | Terraform |
| `IAC-004` | high | Secrets en clair dans les variables d'environnement Kubernetes | YAML |
| `IAC-005` | high | Conteneur Docker s'exécutant en tant que root | Dockerfile, YAML |
| `IAC-006` | medium | Image Docker sans tag de version (usage de `latest`) | Dockerfile |
| `IAC-007` | high | Capacités Linux dangereuses activées (`SYS_ADMIN`, `NET_ADMIN`) | Dockerfile, YAML |
| `IAC-008` | medium | Ports sensibles exposés dans un Dockerfile | Dockerfile |
| `IAC-009` | high | Clés ou mots de passe codés en dur dans un manifeste IaC | Terraform, YAML |
| `IAC-010` | medium | Journalisation désactivée pour un service cloud | Terraform |

---

## SEC — Détection de secrets

Détection de secrets, clés API et identifiants dans le code source ou les fichiers de configuration.

| Identifiant | Gravité | Description |
|-------------|---------|-------------|
| `SEC-001` | critical | Clé privée RSA/DSA/EC détectée |
| `SEC-002` | critical | Clé d'accès AWS (`AKIA...`) |
| `SEC-003` | critical | Clé secrète AWS |
| `SEC-004` | high | Jeton d'API GitHub (`ghp_...`, `github_pat_...`) |
| `SEC-005` | high | Jeton d'API GitLab |
| `SEC-006` | high | Clé API Stripe (`sk_live_...`) |
| `SEC-007` | high | Clé API Slack |
| `SEC-008` | high | Clé API Google |
| `SEC-009` | high | Jeton d'accès personnel npm |
| `SEC-010` | high | Jeton Heroku |
| `SEC-011` | medium | Mot de passe dans une URL de connexion à une base de données |
| `SEC-012` | high | Jeton JWT (complet, non vide) dans le code source |
| `SEC-013` | high | Clé privée SSH |
| `SEC-014` | medium | Identifiant générique de type `password = "..."` dans le code |

---

## MEM — Mémoire et concurrence

Détection des conditions de course, des accès mémoire non sécurisés et des fuites de ressources.

| Identifiant | Gravité | Description | Langages |
|-------------|---------|-------------|---------|
| `MEM-001` | high | Utilisation de `unsafe.Pointer` sans justification | Go |
| `MEM-002` | medium | Variable de boucle capturée dans une goroutine (data race potentielle) | Go |
| `MEM-003` | medium | Goroutine lancée sans mécanisme de récupération de panique | Go |
| `MEM-004` | medium | Fuite de ressource — `defer` manquant sur `Close()` | Go |
| `MEM-005` | high | Dépassement de tampon (buffer overflow) potentiel | C, C++ |
| `MEM-006` | high | Utilisation de mémoire après libération (use-after-free) | C, C++, Rust |
| `MEM-007` | medium | Double libération de mémoire | C, C++ |
| `MEM-008` | medium | Accès concurrent à une carte (map) sans synchronisation | Go |

---

## Prochaine étape

→ [Règles personnalisées](regles-personnalisees.md)
