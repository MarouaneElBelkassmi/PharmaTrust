# Réponse aux incidents de sécurité

Procédure d'exploitation (improvements 3.7). PharmaTrust **détecte** et **pousse** les alertes ;
l'organisation doit les **traiter**. Aucun SIEM ni astreinte n'est configuré dans ce prototype :
cette page dit comment les brancher et quoi faire de chaque alerte.

## 1. D'où viennent les alertes

Chaque alerte est un événement `ATTACK_ALERT` du journal d'audit chaîné, et elle est envoyée en
même temps :
- au journal applicatif `pharmatrust.alerts` (toujours) ;
- à un **webhook** (`ALERT_WEBHOOK_URL`) : c'est le point d'entrée d'un SIEM (Wazuh, Splunk,
  Sentinel…) ou d'un outil d'astreinte ;
- par **e-mail** (`ALERT_SMTP_*`, `ALERT_EMAIL_*`).

Le message ne contient que : la cause, l'identifiant **pseudonyme** de la personne, le numéro de
l'événement d'audit et l'heure. **Jamais** d'image, de gabarit ni de score (**testé**,
`tests/test_alerts.py::test_the_alert_has_only_whitelisted_fields`). Un destinataire en panne ne
bloque jamais l'application (**testé**).

## 2. Que faire de chaque alerte

| Cause | Ce que le système a déjà fait | Action humaine |
|---|---|---|
| `biometric_locked` (échec de détection d'attaque) | Biométrie de la personne verrouillée | Contacter la personne ; vérifier sur place s'il s'agit d'une erreur ou d'une tentative |
| `presentation_attack_suspected` (2ᵉ échec en 24 h) | **Compte suspendu** | Enquête : poste de travail, caméra, témoins ; réactivation par un sec_admin après entretien |
| `pin_guessing_suspected` | **Compte suspendu** | Vérifier si le fichier de clé a pu être volé ; si oui, révoquer le certificat et en émettre un nouveau |
| `enrolment_pad_failed` | Inscription refusée | Refaire l'inscription en présence du validateur |
| `tampered_change_request` | Signature refusée | Incident grave : la base a été modifiée. Geler les changements, préserver les preuves (§ 3) |
| `formula_tampered` / `formula_rolled_back` | Lecture de la formule refusée (503) | Incident grave : arrêter la production concernée, comparer avec le journal d'audit et la dernière sauvegarde (`docs/operations/sauvegarde_restauration.md`) |
| `audit_anchor_missing` | Ancrage repris | Incident grave : l'ancre du journal a disparu. Vérifier `GET /audit/verify`, retrouver la copie de l'ancre |

Dans les trois incidents graves, **ne rien corriger directement en base** : les preuves seraient
perdues.

## 3. Préserver les preuves

1. Exporter le journal d'audit (`GET /audit/events`, rôle auditeur) et le résultat de
   `GET /audit/verify`.
2. Copier l'ancre d'audit (`AUDIT_ANCHOR_PATH`) et les bases concernées **avant** toute
   restauration ; calculer et noter leur SHA-256.
3. Conserver les messages d'alerte reçus (webhook, e-mail) : ils sont indépendants de la base.
4. Noter qui a fait quoi, quand, dans une main courante datée.

## 4. Horloges

Les heures des alertes, du journal d'audit et des preuves signées viennent de l'horloge du
serveur. Les serveurs doivent être synchronisés par NTP sur une source fiable ; vérifier l'écart
lors de chaque incident. (Les postes de travail peuvent être décalés : les preuves sont
horodatées avec l'heure du serveur, A10.)

## 5. Rôles

- **Auditeur** : lit le journal et les statistiques d'alertes (`GET /audit/stats`), ouvre
  l'incident.
- **sec_admin** : suspend, réactive, révoque ; autorise les exceptions.
- **Exploitation** : préserve les preuves, restaure si nécessaire (à deux).
- **DPO** : informé de tout incident touchant des données personnelles ; décide de la
  notification à la CNDP (délais à vérifier).

## Non fait ici

Pas de SIEM branché, pas d'astreinte, pas d'exercice de crise réalisé. Ce sont des actions de
l'organisation qui déploie.
