# Notice d'information des employés : signature biométrique des changements de dosage

> **Modèle à valider.** Ce texte décrit ce que fait le prototype PharmaTrust (usine fictive
> « Atlas Pharma »). Avant tout usage réel, il doit être relu par le DPO et un juriste, et les
> références légales (loi 09-08, délibérations de la CNDP) vérifiées sur cndp.ma et
> adala.justice.gov.ma (improvements 5.1, 5.2, 5.4). Les durées de conservation sont des
> **propositions** (`docs/report/04_security_and_data_protection.md`).

## 1. Pourquoi ce traitement

Un changement de dose dans une formule de médicament doit être proposé puis approuvé par **deux
personnes différentes**, identifiées et autorisées. Pour ces deux opérations seulement, le
système vérifie votre visage et votre empreinte digitale, en plus de votre certificat.

**Finalité unique** : prouver qui a proposé et qui a approuvé un changement critique. Aucune
autre utilisation n'est permise (voir § 6).

**Pourquoi la biométrie.** Un certificat et un PIN peuvent être prêtés ou volés. Pour les
changements critiques, la biométrie garantit que c'est bien la personne habilitée qui signe.
Elle n'est **pas** utilisée pour lire une formule (N1) ni pour les changements non critiques
(N2), où certificat et PIN suffisent.

## 2. Ce qui est collecté, ce qui ne l'est pas

| Donnée | Conservée ? | Où et comment |
|---|---|---|
| Images du visage et de l'empreinte | **Non** | Traitées en mémoire, effacées immédiatement après la comparaison |
| Gabarits biométriques (vecteurs de caractéristiques, pas des photos) | Oui | Base dédiée, chiffrés, une clé par gabarit |
| Score de similarité | **Jamais** | Seule la décision « accepté / refusé » existe |
| Identifiant pseudonyme, rôles | Oui | Base d'identité ; votre matricule est dans une table séparée |
| Journal des opérations (qui, quand, quelle décision, cause d'un refus) | Oui | Journal d'audit chaîné et signé, sans image ni score |

## 3. Combien de temps (propositions à valider)

- Gabarits : jusqu'à la fin de votre habilitation. Ensuite, leur clé est **détruite** : ils
  deviennent illisibles, y compris dans les sauvegardes.
- Journal d'audit : 12 mois.
- Données d'identité : la durée de votre poste.
- Enregistrements de fabrication : selon les exigences BPF (à vérifier).

## 4. Si vous ne pouvez pas ou ne voulez pas utiliser la biométrie

- **Méthode alternative** pour approuver : votre certificat et votre PIN, plus la contresignature
  d'un second approbateur. Si votre biométrie est verrouillée, un administrateur de sécurité
  indépendant doit d'abord l'autoriser, une fois, pour ce changement. Chaque utilisation est
  journalisée comme exception et revue par l'assurance qualité.
- **Limite actuelle** : il n'existe pas d'alternative sans biométrie pour **proposer** un
  changement critique (décision A13 du projet). Un collègue habilité peut le proposer à votre
  place. Si cette limite pose problème pour votre situation (handicap, raison médicale),
  signalez-le au DPO : une solution doit être définie avant tout déploiement réel.

## 5. Si le système vous refuse

Le message est volontairement le même pour toutes les causes (« refusé ») : cela empêche un
fraudeur d'apprendre ce qui a échoué. Mais **vous** pouvez demander un examen humain :
- l'auditeur voit la cause exacte dans le journal d'audit (qualité d'image, vivacité,
  comparaison…) et peut vous l'expliquer ;
- trois refus verrouillent la biométrie pendant 15 minutes ; vous pouvez alors utiliser la
  méthode alternative (§ 4) ;
- un refus n'est **jamais** une sanction et n'est pas versé à votre dossier.

## 6. Ce qui est interdit

- Surveiller la présence, les horaires ou les déplacements.
- Mesurer la productivité ou classer les employés.
- Rechercher une personne dans la base à partir d'une image (identification 1:N) : cette
  fonction n'existe pas en production (`tests/test_lab.py`).
- Transmettre les gabarits à un tiers.

## 7. Vos droits

Conformément à la loi 09-08 (à vérifier) : droit d'accès, de rectification et d'opposition pour
motif légitime. Vous pouvez consulter vos propres événements dans l'interface (« Mes
événements »). Pour exercer vos droits ou poser une question : **DPO : [nom et contact à
compléter]**.

Responsable du traitement : **[à compléter]**. Autorisation CNDP : **[n° à compléter, aucune
n'a été obtenue pour ce prototype]**.
