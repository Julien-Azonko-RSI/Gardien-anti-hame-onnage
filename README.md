# PhishGuard — Gardien anti-hameçonnage

PhishGuard est un outil local d'aide à l'investigation des courriels suspects. Il analyse les fichiers EML de manière statique, sans afficher ni exécuter le HTML, sans ouvrir les pièces jointes et sans dépendre d'une API externe.

## Fonctionnalités

- Extraction des en-têtes, du texte, des URL et des métadonnées des pièces jointes.
- Détection de signaux : divergence From/Reply-To, URL utilisant une adresse IP, punycode, raccourcisseur, langage d'urgence et extensions potentiellement exécutables.
- Calcul d'un score explicable sur 100, avec déduplication et plafonnement par catégorie.
- Export d'un rapport JSON.
- Interface Streamlit organisée en quatre vues : investigation, authentification, indicateurs et rapport.

## Installation

Python 3.10 ou supérieur est recommandé.

```bash
git clone https://github.com/Julien-Azonko-RSI/Gardien-anti-hame-onnage.git
cd Gardien-anti-hame-onnage
python -m venv .venv
```

Sous Windows :

```powershell
.venv\\Scripts\\Activate.ps1
```

Sous Linux :

```bash
source .venv/bin/activate
```

Puis :

```bash
pip install -r requirements.txt
streamlit run app.py
```

## Tests

```bash
pip install pytest
pytest -q
```

## Structure

```text
phishguard/
├── app.py
├── core/
│   ├── analyzer.py
│   └── scoring.py
├── reporting/
│   └── export.py
├── samples/
├── tests/
└── docs/
```

## Principes de sécurité et limites

- Le HTML est analysé comme du texte ; aucun JavaScript, pixel de suivi ou contenu distant n'est exécuté.
- Les pièces jointes ne sont jamais lancées ni écrites sur disque ; seules leurs métadonnées et empreintes SHA-256 sont extraites.
- Les en-têtes d'authentification sont affichés comme déclarations non vérifiées ; aucune validation cryptographique DKIM n'est effectuée.
- L'analyse est locale. Aucun service DNS ou de réputation externe n'est contacté.
- Le score est heuristique : il aide au triage mais ne constitue pas une preuve de phishing ou de légitimité.

Consulter [docs/limitations.md](docs/limitations.md) avant toute utilisation opérationnelle.

## Licence

MIT.
