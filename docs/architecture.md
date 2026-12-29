# Architecture de PhishGuard

## Flux d'analyse

1. L'interface reçoit un fichier EML.
2. `core/analyzer.py` le décode avec la bibliothèque standard `email`.
3. Les en-têtes, corps textuels, liens et pièces jointes sont extraits statiquement.
4. Les indicateurs sont transmis au moteur de score `core/scoring.py`.
5. L'interface affiche les résultats et permet l'export JSON.

## Séparation des responsabilités

- `app.py` : interface Streamlit.
- `core/analyzer.py` : parsing et détection de signaux.
- `core/scoring.py` : pondération, déduplication et plafonnement.
- `reporting/export.py` : sérialisation du rapport.
- `tests/` : tests unitaires.
- `samples/` : courriels synthétiques pour les essais.

## Sécurité

Aucun navigateur n'est utilisé pour afficher le HTML. Les URL sont extraites comme chaînes de caractères. Les pièces jointes sont décodées en mémoire uniquement pour calculer taille et SHA-256 ; elles ne sont pas écrites sur disque, ouvertes ou exécutées.
