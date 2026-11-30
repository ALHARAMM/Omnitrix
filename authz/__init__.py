"""Deep authentication / authorization testing: JWT attacks, BFLA (function-level
authorization), and authentication bypass."""
from .jwt_attacks import (  # noqa: F401
    decode, sign_hs256, forge_none, forge_claims_hs256, brute_secret,
    alg_confusion_hs256, kid_injection_tokens, JWTAttacker, COMMON_SECRETS,
)
from .bfla import BFLATester  # noqa: F401
from .auth_bypass import AuthBypassTester  # noqa: F401
