# Architecture de PhishGuard

## Flux d'analyse

1. L'utilisateur importe un fichier EML.
2. `core/analyzer.py` analyse les parties MIME et les en-têtes.
3. Le HTML est parcouru avec `HTMLParser` : aucun navigateur, rendu, script ou ressource distante.
4. Les pièces jointes sont représentées par leurs métadonnées, leur taille et leur empreinte SHA-256 ; elles ne sont pas exécutées.
5. `core/scoring.py` déduplique les indicateurs et applique un plafond par catégorie.
6. `reporting/export.py` produit un rapport JSON sans inclure le corps complet du message.
7. `app.py` présente les quatre vues Streamlit.

## Modules

- `core/analyzer.py` : parsing EML et extraction statique.
- `core/scoring.py` : score heuristique explicable.
- `reporting/export.py` : export JSON.
- `app.py` : interface utilisateur.
- `tests/` : tests unitaires.
