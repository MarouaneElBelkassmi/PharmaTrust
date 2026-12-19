# Navigateurs pris en charge et accessibilité de l'interface

État au 11/12/2026 (improvements 4.5 et 4.6).

## Navigateurs

| Navigateur | Statut | Preuve |
|---|---|---|
| Google Chrome 158 (Windows 11) | **Testé** de bout en bout | `tests/e2e/test_ui_e2e.py`, Playwright 1.65, caméra simulée par Chrome (`--use-fake-device-for-media-stream`) |
| Node.js 22 (pas un navigateur) | La cryptographie `frontend/trust.js` est testée | `tests/test_frontend.py` |
| Microsoft Edge, Firefox, Safari | **Non testés** | Les API utilisées sont standard, mais rien n'a été exécuté dessus |
| Mobile (Android, iOS) | **Non testés** | — |

Ce dont la page a besoin :
- **WebCrypto** (`crypto.subtle`) : uniquement dans un **contexte sécurisé**, c'est-à-dire en
  HTTPS ou sur `localhost`. En HTTP simple, la connexion est impossible. En production, la page
  est servie en HTTPS par Caddy (TLS 1.3, `scripts/smoke_compose.py`).
- les modules JavaScript (`<script type="module">`) et l'API File (lecture des fichiers de clé et
  des images) ;
- la **caméra** est facultative (`getUserMedia`) : elle demande l'autorisation du navigateur et un
  contexte sécurisé. Sans elle, on fournit des fichiers image.

## Caméra

- Autorisation refusée, aucune caméra, ou page hors HTTPS : un message l'explique et propose les
  fichiers image (**testé**, refus simulé).
- Caméra occupée (par une autre application, ou pas encore libérée) : 3 essais à 0,5 s
  d'intervalle, puis un message (observé avec la caméra simulée de Chrome lors des tests).
- Le bouton « Camera off » arrête le flux et libère la caméra ; quitter l'écran la libère aussi
  (**testé**).
- Les images capturées restent dans la mémoire de la page et sont effacées après chaque envoi ;
  rien n'est écrit sur le disque ni dans le stockage du navigateur. Côté serveur, elles sont
  traitées en mémoire et effacées (`app/biometric/service.py`).

## États de l'interface

- Pendant une requête, le bouton est désactivé (pas de double envoi) et « Working… / En cours… »
  est annoncé (**testé**).
- Panne réseau ou pas de réponse en 20 secondes : message clair, le bouton redevient utilisable
  (**testé** pour la panne réseau ; le délai de 20 s utilise le même chemin, non testé
  séparément).
- Signer une approbation, approuver sans biométrie, autoriser une exception et valider une
  inscription demandent une **confirmation** ; refuser n'envoie rien (**testé**).

## Accessibilité

Vérifié automatiquement (`tests/test_frontend_accessibility.py`, `tests/e2e`) :
- langue de la page déclarée et mise à jour (`lang="en"` / `lang="fr"`) ;
- chaque champ a une étiquette ;
- les résultats, l'état « en cours » et l'identité connectée sont annoncés (`aria-live`) ;
- focus clavier visible ; connexion faisable au clavier seul ;
- contrastes du texte ≥ 4,5:1 (WCAG AA), calculés sur les couleurs de `frontend/style.css` ;
- zoom non bloqué.

**Non fait** : session réelle avec un lecteur d'écran (NVDA, JAWS, VoiceOver), audit complet
WCAG par un spécialiste, tests à 200 % et 400 % de zoom, tests avec des utilisateurs.

## Langues

Interface en anglais ou en français (bouton en haut à droite). Chaque texte fixe de la page a une
traduction (vérifié par test). Les réponses du serveur (JSON) restent telles quelles.
