# SPDX-License-Identifier: LGPL-2.1-or-later
# 2026-12-14: Python front end derived from rsd/libfprint SIGFM, commit f9c60a25.
# Copyright 2022 Matthieu Charette, Natasha England-Elbro, Timur Mangliev.
"""Offline scoring only. Raw row-major frames: 56 rows x 144 columns."""
import ctypes
from functools import lru_cache
import sys
from pathlib import Path

W, H = 144, 56
N = W * H

class LowQuality(Exception):
    """At least one image did not meet the upstream 25-keypoint gate."""

def extract(raw):
    import cv2 as cv
    import numpy as np
    if len(raw) != N:
        raise ValueError("expected exactly 8064 bytes")
    cv.setNumThreads(1)
    image = np.frombuffer(raw, dtype=np.uint8).reshape(H, W)
    image = image.repeat(2, axis=0).repeat(2, axis=1)
    pts, descs = cv.SIFT_create().detectAndCompute(image, np.ones_like(image))
    if len(pts) < 25:
        raise LowQuality()
    return np.array([p.pt for p in pts], dtype=np.float32), descs


@lru_cache(maxsize=1)
def geometry():
    lib = ctypes.CDLL(str(Path(__file__).resolve().with_name("geometry.so")))
    fn = lib.sigfm_geometry
    fn.argtypes = [ctypes.POINTER(ctypes.c_int), ctypes.c_int]
    fn.restype = ctypes.c_int
    return fn


def score_features(reference, probe):
    import cv2 as cv
    a, ac = reference
    b, bc = probe
    # fpi_print_sigfm_match uses the gallery as k-NN query, probe as train.
    unique = {}
    raw_count = 0
    for row in cv.BFMatcher(cv.NORM_L2).knnMatch(ac, bc, k=2):
        if len(row) != 2 or not row[0].distance < 0.75 * row[1].distance:
            continue
        raw_count += 1
        m = row[0]
        # cv::Point2f -> Point2i uses cvRound (nearest, ties to even on x86).
        points = tuple(round(float(x)) for x in (*a[m.queryIdx], *b[m.trainIdx]))
        unique.setdefault(points, m.distance)
    # The function has a minimum of five raw matches and five usable angles.
    # A nonzero score requires at least four unique matches.
    if raw_count < 5:
        return 0
    pairs = sorted(unique, key=unique.get)[:176]
    points = (ctypes.c_int * (len(pairs) * 4))(*(i for p in pairs for i in p))
    score = geometry()(points, len(pairs))
    if score < 0:
        raise RuntimeError("geometry error")
    return score

def score_pair(reference, probe):
    return score_features(extract(reference), extract(probe))


def main():
    data = sys.stdin.buffer.read(2*N+1)
    if len(sys.argv) != 1 or len(data) != 2*N:
        print("expected two 8064-byte frames on stdin", file=sys.stderr)
        return 2
    try:
        print(score_pair(memoryview(data)[:N], memoryview(data)[N:]))
    except LowQuality:
        print("low quality; recapture", file=sys.stderr)
        return 3
    except Exception:
        print("matcher unavailable", file=sys.stderr)
        return 4
    return 0

if __name__ == "__main__":
    sys.exit(main())
