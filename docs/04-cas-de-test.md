# Cas de test

Les fichiers du dossier `samples/` sont des exemples synthétiques créés pour les tests. Ils ne représentent pas des campagnes réelles.

| Cas | Résultat attendu |
|---|---|
| Courriel texte simple | Extraction des champs principaux, score bas |
| Reply-To différent du From | Signal d'incohérence d'expéditeur |
| URL avec adresse IP | Signal URL correspondant |
| URL HTTP | Signal de transport non chiffré |
| Pièce jointe | Métadonnées et SHA-256 uniquement |
| En-tête SPF/DMARC en échec | Signal déclaré, sans validation indépendante |
| Répétition d'un indicateur | Un seul ajout au score |
| Multiples indicateurs URL | Plafond de catégorie respecté |

Lancer les tests depuis la racine du dépôt :

```bash
python -m unittest discover -s tests -v
```
