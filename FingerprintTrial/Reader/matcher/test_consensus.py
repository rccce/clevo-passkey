"""Regression tests and offline SIGFM plumbing check using synthetic textures."""
import argparse
import dataclasses
import random
import unittest

from .consensus import compare


@dataclasses.dataclass
class FakeArray:
    value: int
    def tobytes(self):
        return bytes([self.value])


def fake(value):
    return FakeArray(value), FakeArray(value)


def rules(forward, reverse):
    def score(a, b):
        return (reverse if a[0].value == 0 else forward).get(
            b[0].value if a[0].value == 0 else a[0].value, 0)
    return score


class AgreementTest(unittest.TestCase):
    def setUp(self):
        self.refs = tuple(fake(i) for i in range(1, 6))
        self.probe = fake(0)

    def test_single_outlier_cannot_match(self):
        trial = compare(self.refs, self.probe, 105, score=rules({1: 900000}, {1: 900000}))
        self.assertFalse(trial.matches)
        self.assertEqual(trial.supporting_references, 1)

    def test_asymmetric_outliers_do_not_vote(self):
        trial = compare(self.refs, self.probe, 105, score=rules({1: 120, 2: 130}, {1: 150, 2: 10}))
        self.assertFalse(trial.matches)
        self.assertEqual(trial.supporting_references, 1)

    def test_distinct_reciprocal_votes_can_match(self):
        trial = compare(self.refs, self.probe, 105, score=rules({1: 105, 2: 1000}, {1: 105, 2: 120}))
        self.assertTrue(trial.matches)

    def test_duplicates_and_exact_probe_do_not_vote(self):
        repeated = (fake(0), fake(1), fake(1), fake(2), fake(3))
        trial = compare(repeated, self.probe, 105, score=rules({1: 120}, {1: 150}))
        self.assertFalse(trial.matches)
        self.assertEqual(trial.supporting_references, 1)
        self.assertEqual(len(trial.scores), 3)

    def test_bad_matcher_output_fails_closed(self):
        for score in (True, -1, 118572301, float("nan")):
            with self.subTest(score=score), self.assertRaises(ValueError):
                compare(self.refs, self.probe, 105, score=rules({1: score}, {}))


def actual_matcher_smoke():
    from .score_pair import extract, score_features
    rng = random.Random(2026)
    a, b, c, d, e = [rng.randbytes(8064) for _ in range(5)]

    def variant(source, step, offset=0):
        return bytes(127 if (i + offset) % step == 0 else x for i, x in enumerate(source))

    probe = extract(variant(a, 17))
    expected = tuple(extract(variant(a, step, offset=1)) for step in (13, 15, 19, 21, 23))
    unrelated = tuple(extract(x) for x in (b, c, d, e))
    contaminated = (expected[0], *unrelated)

    def good(reference):
        return max(score_features(x, probe) for x in reference) >= 105

    assert good(expected) and compare(expected, probe, 105).matches
    assert good(contaminated) and not compare(contaminated, probe, 105).matches
    negative = extract(rng.randbytes(8064))
    assert not compare(expected, negative, 105).matches
    print("SIGFM offline: coherent set passes; single-reference outlier and independent texture rejected.")
    print("Synthetic program check only: not a measured false-match or false-reject rate.")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--with-matcher", action="store_true")
    args = p.parse_args()
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(AgreementTest))
    if not result.wasSuccessful():
        raise SystemExit(1)
    if args.with_matcher:
        actual_matcher_smoke()
