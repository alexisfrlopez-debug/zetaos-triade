"""constantes — les noms partagés de la boucle de démonstration (charges utiles, jamais le format) · the shared names of the demo loop (payloads, never the format).

Rien ici ne touche au format 2 du journal, aux vecteurs gelés de `conformity/`, aux domaines `triale-` ni au schéma `triade/proposal/v1`.
"""

VERSION = "1.0.0"
SCHEMA_INTENTION = "zetaos-demo/intention/v1"
SCHEMA_PATCH = "zetaos-demo/patch/v1"
SCHEMA_VERDICT = "zetaos-demo/verdict/v1"
TYPE_INTENTION = "code.intention"
TYPE_PATCH = "code.patch"
TYPE_VERDICT = "code.verdict"
AGENT_GENERATEUR = "generateur"
AGENT_EXECUTEUR = "executeur"
QUOTA_CHARGE = 64 * 1024          # le quota par défaut d'un agent inscrit · an agent's default payload quota
MOTIF_MAX = 512                   # la borne d'un motif de refus du journal · the journal's rejection-reason bound
