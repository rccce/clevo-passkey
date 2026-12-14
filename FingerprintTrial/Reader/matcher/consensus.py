"""Candidate local comparison rule. Not an authentication policy."""
from dataclasses import dataclass
import hashlib

MAX_SCORE = 118572300
REFERENCE_COUNT = 5
REQUIRED_AGREEMENT = 2


@dataclass(frozen=True)
class Consensus:
    matches: bool
    supporting_references: int
    scores: tuple


def _fingerprint(features):
    # Used only to avoid counting exactly the same feature set twice. Not
    # an attestation of sample freshness, and never serialized.
    points, descriptors = features
    digest = hashlib.sha256()
    digest.update(points.tobytes())
    digest.update(descriptors.tobytes())
    return digest.digest()


def compare(reference, probe, threshold, *, score=None):
    """Keep the existing threshold, require two distinct reciprocal votes.

    A failure, malformed score, or insufficient distinct support does not
    produce a match. The result must not grant any protected action.
    """
    if type(threshold) is not int or not 105 <= threshold <= MAX_SCORE:
        raise ValueError("invalid existing threshold")
    if len(reference) != REFERENCE_COUNT:
        raise ValueError("expected five enrolled references")
    if score is None:
        try:
            from .score_pair import score_features
        except ImportError:
            from matcher.score_pair import score_features
        score = score_features
    current = _fingerprint(probe)
    seen = set()
    votes = []
    for entry in reference:
        key = _fingerprint(entry)
        if key == current or key in seen:
            continue
        seen.add(key)
        fwd, rev = score(entry, probe), score(probe, entry)
        if any(type(s) is not int or not 0 <= s <= MAX_SCORE for s in (fwd, rev)):
            raise ValueError("invalid matcher score")
        votes.append(min(fwd, rev))
    agreement = sum(s >= threshold for s in votes)
    return Consensus(agreement >= REQUIRED_AGREEMENT, agreement, tuple(votes))
