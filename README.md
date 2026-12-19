# PharmaTrust

Signature biométrique des changements de dosage pour une usine pharmaceutique **fictive** (« Atlas Pharma »).
ENSET Mohammedia, module *Confiance Numérique et accès biométrique*.

Un changement de dose dans une formule maître doit être proposé puis approuvé par des personnes
**différentes**, identifiées et autorisées. Chaque étape prouve trois choses : ce que l'on possède
(certificat), ce que l'on est (visage + empreinte, 1:1, fusionnés) et ce que l'on a le droit de faire
(rôle). Tout est consigné dans un journal d'audit chaîné et signé.

| Niveau | Opération | Authentification |
|---|---|---|
| N1 | Lire une formule active | Compte + certificat |
| N2 | Modifier un paramètre non critique | Certificat + PIN (une personne, choix justifié dans `docs/report/01_use_case.md`) |
| N3 | Proposer un changement de dose | Certificat + visage + empreinte + motif + référence |
| N4 | Approuver et activer | Comme N3, par une **autre** personne |

## Ce qui est simulé ou non mesuré (à lire d'abord)
- **MES simulé**, formules et personnes fictives. **Aucun capteur d'empreinte** : images issues de fichiers.
- **Aucun jeu de données réel** : pas de FAR/FRR/EER, biais ou APCER/BPCER réels. Seuils et calibration
  sont des valeurs provisoires ; `evaluation/results/` est étiqueté *SYNTHETIC PIPELINE CHECK*.
- Matcher d'empreinte = baseline faible (implémentation maison). Visage = InsightFace `buffalo_sc` réel
  (licence recherche non commerciale).
- **PKI interne** : signatures avancées, non qualifiées (loi 43-20). Clé privée dans un fichier chiffré, pas un token.
- **Non exécuté** : GitHub Actions, l'évaluation sur données réelles, autorisation CNDP réelle.
  Points juridiques à vérifier sur cndp.ma et adala.justice.gov.ma.

Liste complète : `docs/report/07_limits_and_perspectives.md`.

## Démarrage rapide (Python 3.11+, Linux, macOS ou Windows)
```bash
python -m venv .venv
source .venv/bin/activate        # PowerShell : .venv\Scripts\Activate.ps1   cmd : .venv\Scripts\activate.bat
pip install -e ".[dev]"
pytest                           # 584 tests (8 ignorés sous Windows : modèle visage, branche Linux)
python scripts/demo.py           # 21 vérifications de bout en bout, sans réseau ni jeu de données
```
Serveur : `python scripts/seed_demo.py` (PKI, clé maître, formules, comptes, images de démo), puis
`python scripts/run_dev.py` → API `http://127.0.0.1:8000/docs`, interface `http://127.0.0.1:8000/ui/`.
Modèle visage réel : `python scripts/download_models.py` puis `PHARMATRUST_FACE_MODEL_DIR=models/buffalo_sc`.
Docker : `python scripts/smoke_compose.py` construit la pile compose + Caddy et vérifie TLS 1.3.

## Travail réalisé
**Base (étapes 1 à 16)** : monolithe FastAPI structuré, une base par module ; PKI interne (racine hors
ligne, CRL) ; coffre AES-GCM à enveloppe ; pipeline biométrique sans état (qualité, détection d'attaque,
vivacité par rotation de tête, extraction, images effacées en mémoire) ; décision par fusion z-score avec
plancher par modalité ; séparation des tâches ; assertions JWS ES256 ; journal d'audit chaîné ;
interface web avec crypto WebCrypto ; évaluation, campagne de sécurité, matrice de conformité, archive de rendu.

**Portabilité** (`602d2ab`) : même comportement sous Linux et Windows (droits des fichiers de clés 0600 /
ACL propriétaire, chemins, scripts `.py` équivalents aux `.sh`).

**Durcissement A1 à A20** (un commit par point, tests écrits d'abord) :

| Point | Correction | Statut |
|---|---|---|
| A1 | Limite de débit par client réel derrière un proxy de confiance | Corrigé |
| A2 | Refus de démarrer avec une base en mémoire hors développement | Corrigé |
| A3 | État partagé et persistant (défis, sessions, verrouillages, débit) | Corrigé |
| A4 | Échec de détection d'attaque : verrouillage + alerte ; récidive sous 24 h : suspension | Corrigé |
| A5 | Clés privées utilisateurs chiffrées (PBKDF2 600 000 + AES-GCM) | Corrigé |
| A6 | Rotation de la clé maître, re-chiffrement en une transaction | Corrigé |
| A7 | Ancre d'audit hors base : suppression de la fin du journal détectée | Corrigé |
| A8, A9 | Mesures biométriques réelles, biais | **Non corrigé** (pas de jeu de données) |
| A10 | Horodatage par l'horloge serveur (poste désynchronisé accepté) | Corrigé |
| A11 | Émission de défis non authentifiés bornée (429) | Corrigé |
| A12 | L'approbateur liste et vérifie les demandes avant de signer | Corrigé |
| A13 | Pas de contournement biométrique pour un changement critique | Décision maintenue, testée |
| A14 | Déploiement Docker vérifié de bout en bout (Caddy, TLS 1.3, clé en tmpfs) | Corrigé |
| A15 | Test de l'interface dans un vrai navigateur (Playwright + Chrome) | Corrigé |
| A16 | Alertes d'attaque poussées (webhook, e-mail) ; statistiques auditeur | Corrigé |
| A17 | Séquestre Shamir 3 sur 5 de la clé maître | Corrigé |
| A18 | Gabarit visage révocable (transformation orthogonale à clé) | Prototype, non mesuré |
| A19 | Vivacité à plusieurs consignes indépendantes | Partiel (cas synthétiques) |
| A20 | — | **Reporté** |

**Limites corrigées ensuite** :
- versions de formule signées et vérifiées à chaque lecture (une dose modifiée en base est refusée et alertée) ;
- approbateur verrouillé : méthode alternative seulement avec l'autorisation à usage unique d'un sec_admin indépendant ;
- ancre d'audit obligatoire hors développement, suppression de l'ancre détectée ;
- limiteur de débit qui oublie les clients inactifs ;
- empreinte des échantillons signés avec préfixe de longueur par image (Python et navigateur) ;
- choix N2 documenté avec ses risques résiduels.

**Revue `improvements.md`** (un commit par point, tests d'abord ; état complet au chapitre 7) :
- formule : retour à une version antérieure détecté et refusé ;
- journal d'audit en ajout seul dans la base (déclencheurs SQLite et PostgreSQL, compte restreint) ;
- PostgreSQL testé avec plusieurs instances concurrentes (défis, débit, verrouillages, audit) ;
- rotation de la clé maîtresse journalisée, rotation ratée sans effet, procédure sauvegarde/restauration ;
- écran de demande d'exception et d'autorisation sec_admin ;
- interface : états d'attente, erreurs réseau, délais, confirmations, français/anglais, contrôles
  d'accessibilité, caméra (refus, absence, occupation, libération) ;
- HTTPS forcé (redirection, HSTS) ; comptes de démo refusés hors développement ; galerie 1:N bornée ;
- provenance de chaque résultat d'évaluation, synthétique et réel séparés ;
- notice employés, procédure d'incident, migrations, preuves datées ; rapport final et diapositives.

## Preuves
Journaux bruts, commits et dates : `docs/evidence/` (chaque test ignoré y est expliqué).

| Vérification | Résultat |
|---|---|
| Windows 11 (Python 3.13, Chrome 158, PostgreSQL 16), commit `44ce6ef` | 646 réussis, 8 ignorés ; `ruff check` et `ruff format --check` propres |
| Linux (conteneur, installation neuve, PostgreSQL 16), commit `44ce6ef` | 626 réussis, 28 ignorés (22 tests navigateur sans Chrome) ; ruff propre |
| Pile Docker `scripts/smoke_compose.py`, commit `9fb5d8b` | 8/8 (TLS 1.3, TLS 1.2 refusé, HSTS, redirection HTTP, limitation de débit) |
| Campagne de sécurité `python scripts/run_security_campaign.py` | 25 tests sécurité réussis, analyse statique sans problème ouvert → `docs/security_campaign_results.md` |
| Matrice de conformité (chaque preuve citée existe, gardé par un test) | `docs/compliance_matrix.md` |
| Non fait | CI hébergée (dépôt non poussé), autres navigateurs, évaluation sur données réelles |

## Configuration (préfixe `PHARMATRUST_`, voir `.env.example`)
| Variable | Rôle |
|---|---|
| `PKI_DIR`, `VAULT_MASTER_KEY_FILE` | matériel de clés ; sans lui l'application refuse de démarrer, sauf `ALLOW_EPHEMERAL_KEYS=true` (développement) |
| `*_DB_URL`, `STATE_DB_URL` | une base par module + état partagé ; **obligatoires hors développement** (pas de base en mémoire). PostgreSQL : `pip install -e ".[postgres]"`, compte applicatif restreint `deploy/postgres/roles.sql` |
| `AUDIT_ANCHOR_PATH` | **obligatoire hors développement** : fichier d'ancrage du journal, sur un autre disque ou hôte |
| `FACE_MODEL_DIR`, `CALIBRATION_FILE`, `THRESHOLD_POLICY_FILE` | modèle visage, sorties de l'évaluation (sinon valeurs provisoires signalées dans l'audit) |
| `MAX_BIOMETRIC_ATTEMPTS`, `BIOMETRIC_LOCKOUT_SECONDS`, `CHALLENGE_TTL_SECONDS` | politique en mode dégradé |
| `PAD_REPEAT_WINDOW_SECONDS` | fenêtre de récidive d'attaque menant à la suspension (24 h) |
| `FALLBACK_AUTHORISATION_SECONDS` | durée de l'autorisation sec_admin pour un approbateur verrouillé (1800 s) |
| `LIVENESS_PROMPTS` | nombre de rotations de tête demandées en N3/N4 (1 à 3) |
| `MAX_ACTIVE_CHALLENGES`, `MAX_CHALLENGES_PER_CLIENT` | bornes d'émission de défis |
| `TRUSTED_PROXIES` | proxys dont `X-Forwarded-For` est cru |
| `ALERT_WEBHOOK_URL`, `ALERT_SMTP_*`, `ALERT_EMAIL_*` | destinataires des alertes (jamais de score ni de donnée biométrique) |
| `LAB_MODE`, `LAB_MAX_GALLERY_SIZE` | routes 1:N de laboratoire (jamais en production) ; taille maximale de galerie imposée (1000) |
| `ALLOW_DEMO_ACCOUNTS` | hors développement, l'application refuse de démarrer si des comptes de démo (`DEMO-*`) existent ; `run_dev.py` l'autorise pour la démo locale |

Clé maître : `scripts/split_master_key.py` / `restore_master_key.py` (Shamir 3 sur 5),
`scripts/rotate_master_key.py` (rotation, service arrêté). Clés utilisateur : `scripts/make_user_keys.py`.

## Règles du projet respectées
Données publiques uniquement ; images brutes en mémoire seulement, effacées aussitôt ; aucun score de
similarité renvoyé, journalisé ou stocké (accepté / refusé) ; même message pour toute cause de refus (la
cause exacte va au seul journal d'audit) ; aucun secret dans le dépôt ; chaque contre-mesure a un test ;
parties simulées déclarées comme telles.

## Documents
**Rapport final** : `docs/report/rapport_final_PharmaTrust.docx` (et `.pdf`). **Soutenance** :
`docs/presentation/PharmaTrust_soutenance.pptx` et `docs/presentation/script_demo.md`. Noms de
l'équipe et numéro de groupe à compléter. Notice employés : `docs/notice_information_employes.md` ;
exploitation : `docs/operations/` (incidents, sauvegarde et restauration, migrations, navigateurs).
`docs/report/` : rapport en 7 parties (cas d'usage, architecture et chaîne de confiance, pipeline,
sécurité et protection des données, évaluation, conformité et audit, limites). `docs/openapi.json` et
`docs/contracts.md` : contrat d'API et formats. `docs/final_checklist.md`,
`CONTRIBUTING.md`. Archive de rendu : `python scripts/build_release.py --group NUM`.
