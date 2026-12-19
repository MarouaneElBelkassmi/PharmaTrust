# Guide : scénario de test complet de PharmaTrust

Ce guide permet de tester **toute** l'application à la main, dans l'interface web, du premier démarrage
jusqu'à l'audit. Chaque étape indique **quoi faire** et **le résultat attendu**. Comptez environ 45 minutes.

> Le scénario principal (parties 3 à 8) a été joué de bout en bout dans Chrome, avec le vrai modèle de
> visage, le 18/12/2026 : 25 étapes sur 25 réussies.

---

## Sommaire
0. [Prérequis](#0-prérequis)
1. [Installation (une seule fois)](#1-installation-une-seule-fois)
2. [Démarrer le serveur](#2-démarrer-le-serveur)
3. [Connexion et écran de démarrage](#3-connexion-et-écran-de-démarrage)
4. [Enrôlement d'un auteur et d'un approbateur (quatre yeux)](#4-enrôlement-quatre-yeux)
5. [Auteur : lecture N1, changement N2, proposition N3](#5-auteur--n1-n2-n3)
6. [Approbateur : approbation N4](#6-approbateur--approbation-n4)
7. [Auditeur : journal et vérification de la chaîne](#7-auditeur)
8. [sec_admin : demandes d'exception](#8-sec_admin--exceptions)
9. [Tests négatifs (attaques et refus)](#9-tests-négatifs)
10. [Méthode alternative (approbateur verrouillé)](#10-méthode-alternative)
11. [Interface : langue, thème, téléphone, caméra](#11-interface)
12. [Vérifications automatiques](#12-vérifications-automatiques)
13. [Dépannage](#13-dépannage)
14. [Fiche de résultats](#14-fiche-de-résultats)

---

## 0. Prérequis
- Windows 10/11 (ou Linux/macOS), **Python 3.11 ou plus**, **Google Chrome**.
- Le dossier du projet : `C:\Users\Kenza\Downloads\projet_ouguid`.
- Au moins **3 Go de mémoire libre** : fermez les onglets Chrome inutiles et Docker Desktop.
- Toutes les commandes se tapent **dans le dossier du projet**, dans PowerShell :
  ```powershell
  cd C:\Users\Kenza\Downloads\projet_ouguid
  ```

## 1. Installation (une seule fois)
```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -e ".[dev]"
```
Le projet contient déjà la PKI, la clé maître, les comptes de démo (`demo\accounts.txt`) et le modèle
de visage (`models\buffalo_sc`). Si l'un d'eux manque : `.venv\Scripts\python scripts\seed_demo.py`
(comptes, formules, images) et `.venv\Scripts\python scripts\download_models.py` (modèle de visage).

## 2. Démarrer le serveur
```powershell
.venv\Scripts\python scripts\run_dev.py --no-reload
```
**Attendu :** `Uvicorn running on http://127.0.0.1:8000`. Ouvrez **http://127.0.0.1:8000/ui/** dans Chrome.
Le modèle de visage est chargé automatiquement s'il est présent dans `models\buffalo_sc`.
Laissez cette fenêtre ouverte. Pour arrêter : `Ctrl+C`.

### Les comptes de démo (`demo\accounts.txt`)
| Compte | Fichier de clé | Rôle |
|---|---|---|
| sec_admin | `demo\sec_admin.key.json` | sécurité, exceptions |
| auditor | `demo\auditor.key.json` | audit |
| enroller | `demo\enroller.key.json` | crée les employés |
| validator | `demo\validator.key.json` | valide les enrôlements (enroll_validator) |

Le **numéro de série** de chaque compte est sur sa ligne dans `accounts.txt`. La **phrase secrète**
(commune à tous) et le **PIN** sont sur la dernière ligne.

Les comptes **auteur** et **approbateurs** n'existent pas encore : on les crée à la partie 4, comme
dans une vraie usine.

### Les images de test (`demo\`)
| Fichier | Usage |
|---|---|
| `face_real.jpg` | visage **de face** (enrôlement et capture) — *photo personnelle, voir l'encadré* |
| `pic_right.jpg` | tête tournée : satisfait la consigne **`turn_left`** — *idem* |
| `pic_left.jpg` | tête tournée : satisfait la consigne **`turn_right`** — *idem* |
| `finger_synthetic_1.png` | empreinte de référence de l'**auteur** |
| `finger_synthetic_1_second_capture.png` | deuxième capture de la même empreinte (auteur) |

> 🔒 **Le dossier `demo\` n'est jamais envoyé sur GitHub** (clés, phrase secrète, photos de visage).
> Après un `git clone`, lancez `scripts\seed_demo.py` pour recréer les comptes et images de démo, puis
> ajoutez **vos propres photos** dans `demo\` : `face_real.jpg` (de face, bonne lumière), `pic_left.jpg`
> et `pic_right.jpg` (même personne, tête tournée de chaque côté). Vérifiez-les avec
> `scripts\diagnose_biometrics.py` ci-dessous avant de les utiliser.

> ⚠️ **Piège :** la consigne décrit le mouvement du **nez dans l'image**, pas le côté vers lequel on
> tourne. `turn_left` → `pic_right.jpg` ; `turn_right` → `pic_left.jpg`.
> **Une erreur de photo compte comme une attaque** (`pad_failed`) : la biométrie est verrouillée et une
> alerte part ; une **deuxième en 24 h suspend le compte**. Pour vérifier vos propres photos sans aucun
> risque (rien n'est envoyé au serveur) :
> `.venv\Scripts\python scripts\diagnose_biometrics.py --face demo\face_real.jpg --moved demo\pic_left.jpg --finger demo\finger_synthetic_1_second_capture.png`

Les approbateurs ont besoin d'une **autre empreinte**. Créez-la une fois :
```powershell
.venv\Scripts\python -c "import cv2; from evaluation.synthetic import synth_fingerprint, impression; b=synth_fingerprint(2); cv2.imwrite('demo/finger_2.png', b); cv2.imwrite('demo/finger_2_second_capture.png', impression(b, rotation_deg=4, shift=(3,-2), noise_std=5, seed=2))"
```

---

## 3. Connexion et écran de démarrage
| # | Action | Résultat attendu |
|---|---|---|
| 3.1 | Ouvrir http://127.0.0.1:8000/ui/ | **Seule la carte de connexion** est visible. Aucun onglet. Pastille « Not signed in ». |
| 3.2 | Clé `demo\auditor.key.json`, phrase secrète **fausse**, numéro de série de l'auditor → **Sign in** | « Sign-in refused: … ». Le champ phrase secrète est vidé. Toujours aucun onglet. |
| 3.3 | Recommencer avec la **bonne** phrase secrète | Pastille verte « Signed in, roles: auditor ». Onglets **Mes événements** et **Audit** seulement. L'écran **Audit** s'ouvre. Bouton **Sign out** visible. |
| 3.4 | Cliquer **Sign out** | Retour à la carte de connexion, onglets masqués. |

Onglets visibles selon le rôle :

| Rôle | Onglets | Écran ouvert à la connexion |
|---|---|---|
| author, reader | Formula and change, My events | Formula |
| qa_approver, qp_approver | Formula and change, Approve, My events | Formula |
| enroller, enroll_validator | Enrol, My events | Enrol |
| sec_admin | Exceptions, My events | Exceptions |
| auditor | My events, Audit | Audit |

> Masquer un onglet ne sert qu'au confort. Le serveur vérifie toujours le rôle à chaque requête.

## 4. Enrôlement (quatre yeux)

### 4.0 Créer la clé de chaque nouvel employé
Dans un **deuxième** PowerShell (le serveur tourne dans le premier), pour l'auteur :
```powershell
.venv\Scripts\python scripts\make_user_keys.py --out mes_cles\author --name "Test author"
```
Tapez deux fois une phrase secrète d'**au moins 12 caractères** et notez-la. Le script crée
`mes_cles\author\user.key.json` (clé privée chiffrée) et `mes_cles\author\user.csr.pem` (demande de certificat).
Faites de même avec `--out mes_cles\approver` puis `--out mes_cles\approver2` (le second approbateur sert à la partie 10).
Le dossier `mes_cles\` est ignoré par Git : les clés privées ne partent jamais sur GitHub.

### 4.1 L'enrôleur crée l'auteur
Connexion avec `demo\enroller.key.json`. L'écran **Enrol** s'ouvre.

| # | Action | Résultat attendu |
|---|---|---|
| 4.1.1 | Employee number `T-AUTH-01` (pas de préfixe `DEMO-`), Name, Function, Role **author**, date de fin dans le futur, PIN de 6 à 12 chiffres (notez-le) → **Create** | Résultat `"state": "pending_enrolment"`. Le champ **Subject ID** est rempli automatiquement. |
| 4.1.2 | Face : `face_real.jpg`, Fingerprint : `finger_synthetic_1.png` → **Enrol references** | Le panneau affiche les deux réponses `face` et `fingerprint`, bord vert. |

Recommencez 4.1.1 et 4.1.2 pour **l'approbateur** : `T-APPR-01`, Role **qp_approver**, empreinte
`finger_2.png`. Notez chaque Subject ID. Puis **Sign out**.

### 4.2 Le validateur valide (une autre personne)
Connexion avec `demo\validator.key.json`. L'écran **Enrol** s'ouvre.

| # | Action | Résultat attendu |
|---|---|---|
| 4.2.1 | Subject ID de l'auteur ; coller tout le contenu de `mes_cles\author\user.csr.pem` dans **Certificate request** ; Reason → **Approve** → confirmer | `"state": "active"` et un **`certificate_serial`** : notez-le, c'est le numéro de série de l'auteur. |
| 4.2.2 | Même chose pour l'approbateur avec `mes_cles\approver\user.csr.pem` | `"state": "active"` + numéro de série de l'approbateur. |

**Test négatif :** l'enrôleur ne peut pas valider son propre enrôlement (il n'a pas le rôle
enroll_validator). Le bouton **Refuse** d'un enrôlement en attente supprime la personne.

## 5. Auteur : N1, N2, N3
Connexion : `mes_cles\author\user.key.json`, sa phrase secrète, son `certificate_serial`.

| # | Action | Résultat attendu |
|---|---|---|
| 5.1 | — | L'écran **Formula and change** s'ouvre. **Pas** d'onglet Approve. |
| 5.2 | **N1 :** Formula `F-001` → **Load** | Tableau : active_ingredient_dose (500 mg sur une base neuve), tablet_weight, mixing_time, label_text. Notez la dose actuelle. |
| 5.3 | **N2 :** Parameter `label_text`, New value `v4`, Reason, Change reference `CC-N2-01`, PIN de l'auteur → **1. Start** | Consigne « Level N2: certificate and PIN only ». |
| 5.4 | **2. Sign and submit** | Bord vert, `"status": "applied"` : un paramètre non critique est appliqué sans approbation. |
| 5.5 | **N3 :** **Load** à nouveau, Parameter `active_ingredient_dose`, New value `510`, Reason, Change reference `CC-N3-01` → **1. Start** | Consigne « Level N3 … turn your head: **turn_left** » (ou turn_right, tiré au hasard). |
| 5.6 | Face image files : 1er champ `face_real.jpg` ; 2e champ l'image qui correspond à la consigne (voir 2) ; Fingerprint `finger_synthetic_1_second_capture.png` → **2. Sign and submit** | Bord vert, `"status": "pending_approval"`. La dose n'est **pas** encore changée. |

Si la consigne a plusieurs rotations (réglage `PHARMATRUST_LIVENESS_PROMPTS=2`), sélectionnez
plusieurs fichiers **dans l'ordre** de la consigne.

## 6. Approbateur : approbation N4
**Sign out**, puis connexion avec `mes_cles\approver\user.key.json`.

| # | Action | Résultat attendu |
|---|---|---|
| 6.1 | Onglet **Approve** → **Load pending changes** | Ligne `CC-N3-01` : dose actuelle → 510 mg, colonne Hash **« verified »**. |
| 6.2 | **Review** | Change request ID et Request hash remplis. |
| 6.3 | **1. Start** | Consigne de rotation de tête. |
| 6.4 | Face `face_real.jpg`, rotation selon la consigne, Fingerprint **`finger_2_second_capture.png`** → **2. Sign and approve** → confirmer | Bord vert, `"status": "approved_active"`. |
| 6.5 | Onglet **Formula and change** → **Load** | active_ingredient_dose vaut maintenant **510 mg**. |
| 6.6 | Refaire 6.4 mais **Annuler** la confirmation (sur une autre demande) | « Signature cancelled: nothing was signed. » Aucune requête envoyée. |

## 7. Auditeur
Connexion avec `demo\auditor.key.json`.

| # | Action | Résultat attendu |
|---|---|---|
| 7.1 | **Load events** | Les événements des parties 3 à 6 : connexions, enrôlements, N2, N3, N4. **Aucun score** de similarité, aucun numéro d'employé en clair. |
| 7.2 | **Verify the chain** | `"valid": true`, `"first_broken_seq": null`, `"anchor_missing": false`. |
| 7.3 | Onglet **My events** → **Load** | Les événements de l'auditeur lui-même. |

## 8. sec_admin : exceptions
Connexion avec `demo\sec_admin.key.json`. L'écran **Exceptions** s'ouvre.

| # | Action | Résultat attendu |
|---|---|---|
| 8.1 | **Load requests** | Tableau (vide tant que personne n'a demandé d'exception, voir partie 10). |

## 9. Tests négatifs
> ⚠️ Ils verrouillent des comptes. Faites-les **après** les parties 3 à 8.

| # | Scénario | Résultat attendu |
|---|---|---|
| 9.1 | Auteur : nouvelle proposition N3, mais avec l'empreinte **`finger_2_second_capture.png`** (celle de l'approbateur) | Refus avec un **message unique**, sans dire quelle modalité a échoué (la cause exacte va seulement dans l'audit). |
| 9.2 | Répéter 9.1 trois fois | Après **3 refus**, la biométrie de l'auteur est **verrouillée 15 minutes**. Le compte reste actif. |
| 9.3 | Auteur : N3 avec la **mauvaise** photo de rotation (ex. `pic_left.jpg` pour `turn_left`). **Une seule fois.** | Refus avec le même message unique. Côté audit : `pad_failed` + **alerte d'attaque**, biométrie verrouillée. Une deuxième fois en 24 h **suspend** le compte. |
| 9.4 | Approbateur : approuver une demande sans avoir cliqué **Review** | « load the pending list and review the change before signing ». |
| 9.5 | Auteur : la même personne ne peut pas approuver sa propre demande | Pas d'onglet Approve. Côté serveur, le refus est couvert par `scripts\demo.py` (« approving your own change is refused »). |
| 9.6 | Rejouer une approbation déjà faite | Refus (défi à usage unique). Couvert par `scripts\demo.py`. |
| 9.7 | Couper le serveur (`Ctrl+C`) puis cliquer **Load** | « Network error: check the connection and try again. » Le bouton redevient cliquable. |

Une attaque détectée (photo d'écran, image retouchée, mauvaise rotation) verrouille et alerte ; une
**deuxième en 24 h suspend le compte**. Pour réactiver un compte en test local, **serveur arrêté** :
`.venv\Scripts\python scripts\reactivate_subject.py <subject_id> --forget-attack-history`
(outil de démo uniquement : il contourne l'authentification sec_admin).

## 10. Méthode alternative
Quand la biométrie d'un approbateur est verrouillée. Pour le provoquer : l'approbateur tente **3 fois**
d'approuver avec l'empreinte de l'auteur (`finger_synthetic_1_second_capture.png`), ce qui donne 3 refus
normaux, sans attaque.

| # | Qui | Action | Résultat attendu |
|---|---|---|---|
| 10.1 | Auteur | Nouvelle proposition N3 (`CC-N3-02`) | `pending_approval`. |
| 10.2 | Approbateur verrouillé | Approve → Load → **Review** `CC-N3-02` → ouvrir **Alternative method** → Why → **Request an exception** | Demande enregistrée. |
| 10.3 | sec_admin | Exceptions → **Load requests** | Ligne avec Biometrics **« locked »**. |
| 10.4 | sec_admin | Reason for your decision → **Authorise** → confirmer | Autorisation à **usage unique**, valable 30 min. |
| 10.5 | Approbateur verrouillé | Alternative method → son PIN + clé, phrase secrète, numéro de série et PIN du **second approbateur** (`mes_cles\approver2`, enrôlé comme en partie 4) + Reason → **Approve without biometrics** → confirmer | `approved_active`, marqué **EXCEPTION** dans l'audit. |
| 10.6 | sec_admin | Essayer d'autoriser une demande d'un approbateur **non** verrouillé | Bouton **Authorise** désactivé (« NOT locked »). |

Ce parcours est aussi testé automatiquement dans un vrai navigateur (`tests\e2e\test_ui_e2e.py`).

## 11. Interface
| # | Action | Résultat attendu |
|---|---|---|
| 11.1 | Bouton **Français** | Toute l'interface en français, bouton « English ». Le retour en anglais fonctionne. |
| 11.2 | Choisir le français, se connecter puis **Se déconnecter** | La page de connexion reste en français. |
| 11.3 | Windows en mode sombre (Paramètres → Personnalisation → Couleurs) puis Ctrl+F5 | Thème sombre lisible. |
| 11.4 | Chrome : F12 → icône téléphone (largeur 390 px) | Page lisible, onglets défilants. |
| 11.5 | Navigation au clavier : Tab / Entrée sur la page de connexion | Contour de focus visible, connexion possible sans souris. |
| 11.6 | N3 → **Camera on** (refuser l'autorisation) | « Camera permission refused: allow it in the browser, or use image files. » |
| 11.7 | **Camera on** (autoriser), puis changer d'onglet | « Camera off (released) » : la caméra est libérée. |
| 11.8 | Pendant une requête | Bouton désactivé et « Working… » dans la barre du haut. |

## 12. Vérifications automatiques
```powershell
.venv\Scripts\python -m pytest                       # toute la suite
.venv\Scripts\python -m pytest tests\test_frontend.py tests\test_frontend_accessibility.py tests\e2e   # interface seule
$env:PHARMATRUST_FACE_MODEL_DIR="models/buffalo_sc"; .venv\Scripts\python -m pytest tests\test_biometric.py   # avec le vrai modèle
.venv\Scripts\python scripts\demo.py                 # 22 vérifications de bout en bout, sans navigateur
.venv\Scripts\python -m ruff check . ; .venv\Scripts\python -m ruff format --check .
```
Résultats obtenus le 18/12/2026 (Windows 11, Python 3.13, Chrome) :

| Vérification | Résultat |
|---|---|
| Suite complète | 656 réussis, 0 échec, 20 ignorés (PostgreSQL non configuré, tests Linux seulement, 5 tests du modèle lancés à part ci-dessous) |
| Interface (statique, accessibilité, navigateur) | 79 réussis |
| Biométrie avec le vrai modèle | 42 réussis |
| `scripts\demo.py` | 22/22 |
| Scénario manuel 3 à 8 dans Chrome (vrai modèle) | 25/25 |
| ruff | propre |

## 13. Dépannage
| Problème | Cause et solution |
|---|---|
| Le serveur refuse de démarrer : « master.key is readable by other accounts » | Le fichier de clé a hérité des droits du dossier lors de la décompression. Corriger : `.venv\Scripts\python -c "from pathlib import Path; from app.portable import restrict_to_owner; [restrict_to_owner(p) for p in [Path('secrets/master.key'), *Path('pki/out').rglob('*.key'), *Path('demo').glob('*.key.json')]]"` |
| La page ne s'affiche pas | Le serveur est-il lancé ? Ouvrir `http://127.0.0.1:8000/ui/` (pas `https`). |
| Ancienne interface affichée | `Ctrl+F5` pour vider le cache. |
| Serveur arrêté tout seul | Mémoire insuffisante : fermer Chrome / Docker / VS Code, puis relancer. |
| Enrôlement ou N3 toujours refusés | Modèle de visage absent : vérifier `models\buffalo_sc\w600k_mbf.onnx` ou lancer `scripts\download_models.py`. |
| Refus N3/N4 avec de bonnes images | Mauvaise photo de rotation (voir le piège en partie 2 : cela verrouille), mauvaise empreinte, ou biométrie verrouillée (attendre 15 min). Tester les fichiers avec `scripts\diagnose_biometrics.py`. |
| « Sign-in refused » | Mauvaise phrase secrète, mauvais numéro de série, ou certificat d'un autre fichier de clé. |
| Compte suspendu | Deux attaques détectées en 24 h. Serveur arrêté : `.venv\Scripts\python scripts\reactivate_subject.py <subject_id> --forget-attack-history`. |

## 14. Fiche de résultats
| Partie | Étapes | OK / KO | Remarques |
|---|---|---|---|
| 3 Connexion | 3.1 – 3.4 | | |
| 4 Enrôlement | 4.1 – 4.2 | | |
| 5 Auteur N1/N2/N3 | 5.1 – 5.6 | | |
| 6 Approbateur N4 | 6.1 – 6.6 | | |
| 7 Auditeur | 7.1 – 7.3 | | |
| 8 sec_admin | 8.1 | | |
| 9 Tests négatifs | 9.1 – 9.7 | | |
| 10 Méthode alternative | 10.1 – 10.6 | | |
| 11 Interface | 11.1 – 11.8 | | |
| 12 Automatique | | | |

Testé par : ____________ Date : ____________ Version / commit : ____________
