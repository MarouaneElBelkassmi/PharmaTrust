# Preuves d'exécution (improvements 7.1 et 7.2)

Sorties brutes, non retouchées (seules les lignes d'en-tête « browser » et « images » ont été
complétées juste après l'exécution, avec des valeurs lues sur la machine). Aucun secret : le mot
de passe de la base PostgreSQL de test n'apparaît dans aucun fichier (vérifié par recherche).

| Fichier | Commit | Date (UTC) | Plateforme | Résultat |
|---|---|---|---|---|
| `windows_pytest.txt` | `44ce6ef` | 2026-12-11 11:01 | Windows 11 (NT 10.0.26300), Python 3.13.7, Chrome 158, PostgreSQL 16 | **646 passés, 8 ignorés** ; ruff propre |
| `linux_pytest.txt` | `44ce6ef` | 2026-12-11 11:06 | Linux (conteneur, noyau WSL2 6.6), installation neuve, PostgreSQL 16 | **626 passés, 28 ignorés** ; ruff propre |
| `docker_smoke.txt` | `9fb5d8b` | 2026-12-11 11:17 | Docker 28.4.0, Compose 2.39.4, images épinglées par empreinte | **8/8 vérifications** |

Entre `44ce6ef` et `9fb5d8b`, seul le port de la vérification HTTP du script de smoke test a
changé (`git diff 44ce6ef 9fb5d8b`). Les commits suivants ne modifient que la documentation.

Commandes :
- tests : `python -m pytest -p no:cacheprovider -o addopts= -v -rs`, puis `ruff check .` et
  `ruff format --check .` ;
- PostgreSQL : conteneur jetable `postgres:16-alpine`, URL passée par
  `PHARMATRUST_TEST_POSTGRES_URL` ;
- Linux : `docker run ... pharmatrust-linux-test` sur une copie des fichiers suivis par git,
  `pip install -e ".[dev,postgres]"` ;
- Docker : `python scripts/smoke_compose.py` (construit l'image, démarre app + Caddy, vérifie,
  détruit tout).

## Pourquoi des tests sont ignorés (chaque cas)

| Tests | Windows | Linux | Raison |
|---|---|---|---|
| `tests/test_biometric.py` (5 tests du modèle de visage réel) | ignorés | ignorés | Le modèle InsightFace `buffalo_sc` n'est pas téléchargé : licence de recherche non commerciale (improvements 2.3). Les mêmes chemins sont testés avec un moteur factice. Pour les lancer : `python scripts/download_models.py`. |
| `tests/test_deploy.py` (2 tests de l'entrypoint Docker) | ignorés | **exécutés** | Ils ont besoin d'un `sh` POSIX et des droits de fichiers Unix. |
| `tests/test_portable.py` (1 branche par système) | branche POSIX ignorée | branche Windows ignorée | Chaque système exécute sa propre branche. |
| `tests/e2e/test_ui_e2e.py` (22 tests navigateur) | **exécutés** (Chrome 158) | ignorés | L'image Linux n'a pas Chrome. |
| `tests/test_postgres.py` (12 tests) | **exécutés** | **exécutés** | Ignorés seulement si `PHARMATRUST_TEST_POSTGRES_URL` n'est pas défini (lancement par défaut sans base). |

Donc : 646 + 8 = 654 = 626 + 28 tests collectés sur chaque plateforme.

## Ce qui n'est pas prouvé ici

- La CI hébergée (GitHub Actions) n'a pas tourné : le dépôt n'a pas été poussé (improvements 1.4).
- Aucun autre navigateur que Chrome 158.
- Le chemin d'évaluation `real` (pas de jeu de données).
