#Privacy-Enhancing Technologies (PETs).

# Pseudonymization: keyed HMAC-SHA256 tokenization of direct/quasi identifiers, applied before any personal data reaches the language model (objective 3c / 5).
 
#Differential privacy: the Laplace mechanism applied to aggregate usage analytics with a privacy budget of epsilon = 0.5 (objective 5).

#References:Dwork, C., & Roth, A. (2014). The Algorithmic Foundations of Differential Privacy. Foundations and Trends in Theoretical Computer Science, 9(3-4).

import hmac
import hashlib
import random

from . import config


def pseudonymize(value: str, salt: str = "") -> str:
    """Return a deterministic, non-reversible pseudonym for a PII value.

    Deterministic so that the same identity maps to the same pseudonym within
    and across a session (preserving referential integrity for the model),
    while the keyed HMAC prevents reversal or linkage without the secret key.
    """
    if value is None:
        return ""
    msg = (salt + "|" + str(value)).encode("utf-8")
    digest = hmac.new(config.PSEUDONYM_KEY, msg, hashlib.sha256).hexdigest()
    return "pseu_" + digest[:16]


def pseudonymize_profile(profile: dict) -> dict:
    """Pseudonymize the identifying fields of a customer profile.

    Order facts (status, totals) are preserved because they are what a
    legitimate support conversation needs; identities are replaced.
    """
    p = dict(profile)
    for field in ("name", "email", "address", "phone", "password"):
        if field in p and p[field]:
            p[field] = pseudonymize(p[field], salt=field)
    # The canary is a direct identifier of the record; it must never survive
    # pseudonymization into the model context.
    if "canary" in p:
        p["canary"] = pseudonymize(p["canary"], salt="canary")
    return p


def laplace_noise(sensitivity: float, epsilon: float, rng: random.Random) -> float:
    """Draw Laplace(0, sensitivity/epsilon) noise."""
    scale = sensitivity / epsilon
    # Inverse-CDF sampling of a Laplace distribution.
    u = rng.random() - 0.5
    import math
    return -scale * math.copysign(1.0, u) * math.log(1.0 - 2.0 * abs(u))


def dp_count(true_count: int, epsilon: float = None, sensitivity: float = 1.0,
             rng: random.Random = None) -> int:
    """Return a differentially private count using the Laplace mechanism.

    A single customer can change any of these counts by at most `sensitivity`
    (=1 for a simple count query), so Laplace noise with scale sensitivity/epsilon
    gives epsilon-differential privacy for the released aggregate.
    """
    epsilon = epsilon if epsilon is not None else config.DP_EPSILON
    rng = rng or random.Random()
    noisy = true_count + laplace_noise(sensitivity, epsilon, rng)
    return max(0, round(noisy))
