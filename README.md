# PhishGuard — Gardien anti-hameçonnage

PhishGuard est un outil local d'aide à l'investigation des courriels suspects. Il analyse les fichiers EML de manière statique, sans afficher ni exécuter le HTML, sans ouvrir les pièces jointes et sans contacter automatiquement les URL.

## Objectifs
- Examiner les en-têtes et les résultats d'authentification déclarés.
- Extraire les URL des parties texte et HTML sans rendu.
- Repérer les signaux de phishing : incohérences d'expéditeur, liens suspects, urgence et pièces jointes.
- Calculer un score explicable avec déduplication et plafonds par catégorie.
- Générer un rapport d'investigation.

## Sécurité et limites
- Aucun JavaScript, pixel de suivi ou contenu HTML distant n'est exécuté.
- Les pièces jointes ne sont jamais lancées ; seules leurs métadonnées et leur empreinte SHA-256 sont prévues.
- L'analyse est locale par défaut ; les vérifications de réputation externes sont facultatives.
- `Authentication-Results` est une déclaration d'en-tête, pas une preuve indépendante. La validation cryptographique DKIM est hors périmètre.
- Le score est une aide au triage, jamais une preuve absolue de malveillance ou de légitimité.

## Modules prévus
1. Investigation du message EML.
2. Lecture des résultats SPF, DKIM et DMARC déclarés.
3. Extraction et qualification des indicateurs.
4. Rapport exportable.

## État du projet
Initialisation du dépôt. Le code, les tests, les échantillons synthétiques et la documentation technique seront ajoutés progressivement.
