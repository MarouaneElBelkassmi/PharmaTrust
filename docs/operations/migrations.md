# Bases de données : schéma, migrations, ce qui n'est pas une preuve

Improvements 7.3.

## Comment le schéma est créé

Chaque module a sa propre base (identity, template, audit, mes, pki, vault, state ; lab en
mode laboratoire). Au démarrage, chaque module appelle `Base.metadata.create_all` : les **tables
manquantes sont créées**, les tables existantes ne sont **pas modifiées**. Il n'y a pas d'outil
de migration (Alembic) dans ce prototype.

## Changements de schéma faits dans ce projet

| Version (commit) | Base | Changement | Type |
|---|---|---|---|
| `b1eb9c7` (3.3) | audit | déclencheurs « append-only » (SQLite) / fonction + déclencheurs (PostgreSQL) | ajout, installé au démarrage, idempotent |
| `7f9fbe4` (3.4) | vault | table `master_key_rotations` | ajout de table |
| `7db5350` (4.2) | mes | table `fallback_requests` | ajout de table |
| `2c14bc2` (4.4) | audit | numéro de version dans les détails des événements de formule | aucun changement de colonne (détails JSON) |

Tous ces changements sont **additifs** : une base créée par une version antérieure reçoit les
nouvelles tables au redémarrage et garde ses données
(**testé** : `tests/test_config.py::test_a_database_from_an_earlier_version_gains_the_new_tables_and_keeps_its_data`).

## Mettre à jour une installation

1. Sauvegarder toutes les bases, l'ancre d'audit et les clés
   (`docs/operations/sauvegarde_restauration.md`).
2. Arrêter l'application, déployer la nouvelle version, redémarrer.
3. Vérifier `GET /audit/verify` (rôle auditeur) et les journaux de démarrage.
4. En PostgreSQL avec un compte restreint (`deploy/postgres/roles.sql`, fourni pour la base
   d'audit ; à décliner pour les autres bases) : les nouvelles tables
   doivent être créées **une fois par le propriétaire** du schéma (démarrage avec le compte
   propriétaire, ou script SQL), puis les droits du compte applicatif accordés. Le compte
   applicatif n'a pas le droit de créer des tables.

## Ce qui n'est pas couvert

- **Renommer ou supprimer une colonne, changer un type** : `create_all` ne le fait pas. Il
  faudrait un outil de migration versionné (Alembic) avec une migration testée sur une copie
  des bases. Aucun changement de ce genre n'a été nécessaire jusqu'ici.
- **Retour arrière** d'une version : non outillé ; on restaure la sauvegarde de l'étape 1. Pour
  une formule, la détection de retour arrière (4.4) signale une restauration qui ramènerait une
  version plus ancienne que celle inscrite au journal d'audit.

## Les bases locales ne sont pas une preuve

- Les fichiers SQLite de `data/` (créés par `scripts/run_dev.py` et `scripts/seed_demo.py`)
  servent à la démo : ils contiennent des comptes `DEMO-*`, refusés hors développement (3.5).
- Ils sont exclus de l'archive de livraison (`.db`, `.sqlite`, `data/` ;
  `tests/test_release.py::test_forbidden_files_are_left_out_of_a_project_tree`).
- Hors développement, l'application refuse de démarrer avec une base en mémoire
  (`tests/test_config.py`).
- Les tests de concurrence multi-instances sont faits sur PostgreSQL (`tests/test_postgres.py`,
  job CI `postgres`), pas sur SQLite.
