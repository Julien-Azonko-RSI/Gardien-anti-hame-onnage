# Barème de score

Le score est un outil de priorisation et non une probabilité statistique.

| Catégorie | Plafond |
|---|---:|
| Expéditeur | 25 |
| URL | 35 |
| Langage | 15 |
| Pièce jointe | 15 |
| Authentification déclarée | 10 |
| **Total maximal** | **100** |

Les indicateurs sont dédupliqués par identifiant. Le plafond de chaque catégorie empêche une multiplication de signaux similaires d'augmenter indéfiniment le score.

## Seuils indicatifs

- 0–29 : risque faible selon les signaux détectés.
- 30–59 : à examiner.
- 60–100 : risque élevé.

Ces seuils sont provisoires. Ils devront être calibrés sur un corpus de courriels légitimes et malveillants étiquetés, avec mesure des faux positifs et faux négatifs.
