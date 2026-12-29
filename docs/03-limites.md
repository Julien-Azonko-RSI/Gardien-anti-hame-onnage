# Limites et hypothèses

- Les en-têtes d'authentification sont des données fournies par le message et peuvent être falsifiés hors d'une chaîne de confiance.
- L'application ne valide pas cryptographiquement DKIM.
- Elle ne réalise pas de requête DNS ni de consultation obligatoire d'une base de réputation.
- Les URL sont extraites et inspectées syntaxiquement ; elles ne sont jamais visitées.
- Le HTML est analysé statiquement. Les scripts, pixels et ressources distantes ne sont pas exécutés.
- Les pièces jointes ne sont ni lancées ni ouvertes par un logiciel associé. Leur contenu n'est pas analysé ; seule l'empreinte du contenu binaire et les métadonnées sont conservées.
- Les listes de termes urgents, raccourcisseurs et heuristiques sont incomplètes et peuvent produire des faux positifs.
- Un score faible n'est pas une garantie de sûreté. Un score élevé n'est pas une preuve.
