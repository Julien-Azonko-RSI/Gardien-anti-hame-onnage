# Limites connues

- Le score est heuristique et doit être interprété comme une aide au triage, pas comme une probabilité.
- Les règles lexicales peuvent produire des faux positifs et des faux négatifs.
- Les en-têtes `Authentication-Results` et `Received-SPF` sont affichés comme données déclaratives ; leur authenticité n'est pas vérifiée.
- La validation cryptographique DKIM n'est pas implémentée.
- Aucun contrôle DNS, WHOIS, sandbox ou service de réputation n'est appelé.
- La réputation et l'âge des domaines ne sont donc pas évalués.
- Les extensions de fichiers ne suffisent pas à déterminer la dangerosité d'une pièce jointe.
- Les résultats dépendent de la qualité et de la complétude du fichier EML fourni.

Ne jamais considérer un score faible comme une garantie de légitimité.
