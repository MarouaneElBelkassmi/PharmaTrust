# Sauvegarde, restauration et rotation de la clé maître

Procédure pour l'exploitation de PharmaTrust (improvements 3.4). Chaque étape marquée **[testé]**
est vérifiée par le test cité. Les autres sont des consignes d'exploitation qui n'ont pas été
exercées sur une vraie infrastructure.

## 1. Ce qu'il faut sauvegarder

| Élément | Où | Remarque |
|---|---|---|
| Bases des modules (identity, template, audit, mes, pki, vault, state) | `*_DB_URL` | La base `vault` contient les clés de données **chiffrées** par la clé maître. |
| Ancre d'audit | `AUDIT_ANCHOR_PATH` | Sur un autre disque ou hôte que la base d'audit ; sauvegardée **séparément**. |
| Clé maître | `VAULT_MASTER_KEY_FILE` | **Jamais** avec les bases. Sauvegardée sous forme de 5 parts Shamir (3 suffisent), une par dépositaire. |
| Racine de la PKI | hors ligne (`pki/out/root`) | Coffre physique ; seule l'intermédiaire est en ligne. |

Une sauvegarde des bases sans la clé maître ne révèle aucun gabarit : les clés de données sont
chiffrées (**[testé]** `tests/test_security_campaign.py::test_07_the_template_database_is_unreadable_without_the_keys`).

## 2. Restaurer

1. Arrêter le service.
2. Restaurer les bases **et** l'ancre d'audit prises au même moment.
3. Reconstituer la clé maître avec 3 parts :
   `python scripts/restore_master_key.py --out secrets/master.key part-a.txt part-b.txt part-c.txt`
   (**[testé]** `tests/test_key_escrow.py` ; 2 parts ne suffisent pas.)
4. Démarrer, puis vérifier `GET /audit/verify` (rôle auditeur) : `valid: true`.

Si l'ancre est plus récente que la base d'audit restaurée, la vérification signale `truncated`.
C'est normal après une restauration : consigner l'incident, puis repartir d'une ancre neuve en
conservant l'ancienne comme preuve.

Une base de formules restaurée **plus ancienne** que le journal d'audit est refusée
(`formula_rolled_back`, **[testé]** `tests/test_formula_integrity.py`). Restaurer la base MES et
la base d'audit **ensemble**.

## 3. Rotation de la clé maître

1. Arrêter le service.
2. `python scripts/rotate_master_key.py --db <vault_db_url> --old secrets/master.key --new secrets/master-2.key`
   - Tout est rechiffré **en une seule transaction** : une coupure ne change rien
     (**[testé]** `tests/test_key_rotation.py::test_an_interrupted_rotation_leaves_everything_on_the_old_key`).
   - Avec une mauvaise ancienne clé, la rotation est refusée, rien ne change et aucune nouvelle
     clé n'est laissée sur le disque
     (**[testé]** `tests/test_key_rotation.py::test_a_rotation_with_the_wrong_old_key_changes_nothing_and_leaves_no_new_key`).
3. Faire pointer `PHARMATRUST_VAULT_MASTER_KEY_FILE` sur la nouvelle clé et redémarrer.
   La rotation, enregistrée dans la base du coffre dans la même transaction, est copiée dans le
   journal d'audit ancré (`master_key_rotated`, **[testé]**
   `tests/test_key_rotation.py::test_the_next_start_puts_the_rotation_in_the_audit_log`).
4. Redécouper la nouvelle clé en 5 parts (`scripts/split_master_key.py`) et les remettre aux
   dépositaires.

## 4. Retirer une ancienne clé

Une sauvegarde de la base du coffre prise **avant** une rotation reste chiffrée avec l'ancienne
clé. Restaurée, elle refuse la nouvelle clé en nommant celle qu'il faut (`mk-1`), et s'ouvre avec
l'ancienne (**[testé]** `tests/test_key_rotation.py::test_a_backup_taken_before_a_rotation_needs_the_old_key`).

Donc :
- garder les parts **scellées** de l'ancienne clé tant que des sauvegardes antérieures à la
  rotation sont conservées ;
- à l'expiration de la dernière de ces sauvegardes, détruire les parts de l'ancienne clé et
  consigner la destruction (date, dépositaires, témoin) ;
- ne jamais réutiliser une clé retirée.

## 5. Droits

- Restaurer et faire tourner la clé : rôle d'exploitation, à deux personnes (deux dépositaires
  au moins sont nécessaires de toute façon pour reconstituer la clé).
- Le compte applicatif de la base d'audit ne peut ni modifier ni supprimer de ligne
  (`deploy/postgres/roles.sql`, **[testé]** `tests/test_postgres.py`).

## Non testé ici

La restauration complète sur une infrastructure réelle (PostgreSQL managé, ancre sur un autre
hôte), la fréquence des sauvegardes et leur chiffrement au repos sont à définir et à exercer par
l'exploitant.
