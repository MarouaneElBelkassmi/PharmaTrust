# Script de la démonstration (8 minutes)

Accompagne la diapositive 9 de `PharmaTrust_soutenance.pptx`. Tout est local ; aucune donnée
réelle (images : portrait du domaine public et empreintes synthétiques).

## Avant la séance (10 minutes, la veille ou juste avant)

Depuis la racine du projet, dans l'environnement Python du projet :

1. `python scripts/seed_demo.py` : PKI, clé maîtresse, formules fictives, comptes privilégiés de
   démonstration, images de démo. Les numéros de série, fichiers de clé, phrase de passe et PIN
   sont écrits dans `demo/accounts.txt` (fichier local, jamais livré ni projeté).
2. `python scripts/run_dev.py` : l'interface est sur `http://127.0.0.1:8000/ui/`.
3. Dans un second terminal, lancer une fois `python scripts/demo.py` pour vérifier qu'il se
   termine par « ALL DEMO CHECKS PASSED ».
4. Ouvrir l'interface dans Chrome (seul navigateur testé, `docs/operations/navigateurs.md`).

## Partie 1 : l'interface (3 minutes)

| Action | À dire |
|---|---|
| Écran **Login** : choisir le fichier de clé de l'**auditeur**, saisir son numéro de série et la phrase de passe, **Sign in** | « La clé privée ne quitte jamais le navigateur : elle signe un défi unique de 60 secondes. » |
| Bouton **Français** | « L'interface est bilingue ; chaque texte a sa traduction, c'est testé. » |
| Écran **Audit** : **Load events**, puis **Verify the chain** | « Chaque événement est chaîné et signé ; aucun score ni image n'y figure. » |
| Montrer qu'aucun écran ne montre de score | « Le système répond seulement accepté ou refusé, avec le même message pour toute cause. » |

## Partie 2 : la console (5 minutes)

Lancer `python scripts/demo.py` et commenter chaque bloc au fil de l'affichage :

1. **Inscription à quatre yeux** : l'inscripteur crée, un validateur différent valide ;
   connexion par certificat.
2. **Niveaux N1 à N4** : lecture sans biométrie, N2 avec PIN, proposition N3 et approbation N4
   par une autre personne.
3. **Attaques et situations dégradées** : rejeu refusé, auto-approbation refusée, trois refus
   verrouillent la biométrie, attaque de présentation détectée.
4. **Audit, révocation** : la base refuse de modifier une ligne d'audit ; une falsification par
   le propriétaire de la base est détectée ; le gabarit d'une personne révoquée ne peut plus être
   déchiffré.

Fin attendue : `ALL DEMO CHECKS PASSED` (22 vérifications).

## Si quelque chose échoue

- L'interface ne répond pas : passer directement à la partie 2 (la console seule suffit).
- La caméra est refusée ou occupée : l'interface l'explique ; on peut utiliser les fichiers
  d'images de `demo/`.
- `demo.py` échoue : montrer `docs/evidence/` (journaux bruts des tests) et
  `docs/security_campaign_results.md`.

## Questions probables

- *Pourquoi pas une vraie mesure FAR/FRR ?* Aucun jeu de données autorisé n'était accessible ;
  le protocole est prêt (`evaluation/`), les courbes montrées sont synthétiques et l'indiquent.
- *Que se passe-t-il si la biométrie est en panne ?* Approbation avec certificat + PIN +
  contresignature, après autorisation d'un sec_admin indépendant ; pas de contournement pour
  proposer (décision A13).
- *Un administrateur peut-il effacer le journal ?* La base refuse UPDATE et DELETE ; un
  propriétaire qui retire cette protection est détecté par la chaîne, les points signés et
  l'ancre externe.
