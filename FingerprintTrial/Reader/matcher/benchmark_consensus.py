"""Offline comparison on deterministic artificial ridge textures, no user data."""
import argparse
import json
from pathlib import PurePosixPath
import re
import zipfile
import cv2 as cv
import numpy as np

from .consensus import compare
from .score_pair import H, W, LowQuality, extract, score_features

THRESHOLD = 105
REFERENCES = 5


def artificial(seed, count):
    rng = np.random.default_rng(seed)
    yy, xx = np.indices((128, 208), dtype=np.float32)
    x, y = (xx - 104) / 45, (yy - 64) / 45
    images = []
    for kind in range(count):
        tilt = rng.uniform(-0.55, 0.55)
        bend = rng.uniform(-0.66, 0.66)
        region = cv.resize(rng.standard_normal((9, 14)).astype("float32"), (208, 128),
                           interpolation=cv.INTER_CUBIC)
        amplitude = cv.resize(rng.uniform(.45, 1, (14, 22)).astype("float32"), (208, 128),
                              interpolation=cv.INTER_CUBIC)
        phase = 2 * np.pi * (rng.uniform(7, 10) * (y + tilt * x + bend * x*x) + .40*region)
        base = (128 + 72 * amplitude * np.sin(phase) + region * 13).clip(0, 255).astype("uint8")
        imaging = []
        for i in range(8):
            # The passes are fixed before scoring. 0–4 references, 5–7 probes.
            matrix = cv.getRotationMatrix2D((104, 64), float(rng.uniform(-5, 5)), 1)
            matrix[:, 2] += rng.uniform(-4, 4, 2)
            changed = cv.warpAffine(base, matrix, (208, 128), borderMode=cv.BORDER_REFLECT101)
            changed = cv.GaussianBlur(changed, (3, 3), float(rng.uniform(.2, 1)))
            changed = (changed.astype("float32") + rng.normal(0, 5, changed.shape)).clip(0,255).astype("uint8")
            offset = int(rng.integers(-4, 5)) if i < 7 else 15
            imaging.append(changed[36+offset:36+offset+H, 32:32+W].tobytes())
        images.append((str(kind), imaging))
    return images


def fvc_db4b(path):
    """Optional user-provided official DB4-B archive. Decode only in memory."""
    groups = {}
    with zipfile.ZipFile(path) as doc:
        if len(doc.infolist()) > 100:
            raise ValueError("unexpected DB4-B archive size")
        for item in doc.infolist():
            name = PurePosixPath(item.filename).name
            match = re.fullmatch(r"(10[1-9]|110)_([1-8])\.tif{1,2}", name, re.IGNORECASE)
            if not match:
                continue
            if not 1 <= item.file_size <= 1024*1024:
                raise ValueError("unexpected TIFF size")
            who, shot = match.groups()
            captures = groups.setdefault(who, {})
            i = int(shot) - 1
            if i in captures:
                raise ValueError("duplicate shot")
            img = cv.imdecode(np.frombuffer(doc.read(item), np.uint8), cv.IMREAD_GRAYSCALE)
            if img is None or img.shape != (384, 288):
                raise ValueError("expected FVC2002/2004 DB4-B portrait image")
            # Center-cropped to the Clevo reader's pixel dimensions, no
            # claim about matching its optics or finger placement.
            captures[i] = img[164:164+H,72:72+W].tobytes()
    if len(groups) != 10 or any(len(shots) != 8 for shots in groups.values()):
        raise ValueError("expected ten synthetic identities and eight impressions each")
    return [(key, [items[i] for i in range(8)]) for key, items in sorted(groups.items())]


def measure(images):
    def extract_frame(frame):
        try:
            return extract(frame)
        except LowQuality:
            return None

    decoded = [(k, tuple(map(extract_frame, frames))) for k, frames in images]
    counts = {label: dict(pairs=0, unavailable=0, legacy_wrong=0, candidate_wrong=0, lost_hits=0)
              for label in ("same", "different")}
    for identity, frames in decoded:
        gallery = frames[:REFERENCES]
        for probe_identity, input_frames in decoded:
            label = "same" if probe_identity == identity else "different"
            good = label == "same"
            for probe in input_frames[REFERENCES:]:
                row = counts[label]
                row["pairs"] += 1
                if probe is None or any(x is None for x in gallery):
                    # No five-reference enrollment or usable probe, counted
                    # separately from the matcher errors rather than ignored.
                    row["unavailable"] += 1
                    continue
                forward = {id(r): score_features(r, probe) for r in gallery}
                legacy = max(forward.values()) >= THRESHOLD
                def scores(a, b):
                    if b is probe:
                        return forward[id(a)]
                    if forward[id(b)] < THRESHOLD:
                        return 0  # reciprocal vote is already impossible
                    return score_features(a, b)
                candidate = compare(gallery, probe, THRESHOLD, score=scores).matches
                row["legacy_wrong"] += int(legacy != good)
                row["candidate_wrong"] += int(candidate != good)
                row["lost_hits"] += int(legacy and not candidate)
    return counts


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--seed", type=int, default=780142)
    p.add_argument("--identities", type=int, default=20, choices=range(2, 41), metavar="2..40")
    p.add_argument("--fvc-synthetic-db4b", help="Official FVC2002 or FVC2004 synthetic DB4-B ZIP if available")
    args = p.parse_args()
    dataset = fvc_db4b(args.fvc_synthetic_db4b) if args.fvc_synthetic_db4b else artificial(args.seed, args.identities)
    print(json.dumps({"dataset": "FVC DB4-B cropped" if args.fvc_synthetic_db4b else "procedural artificial ridges",
                      "threshold": THRESHOLD, "identities": len(dataset),
                      "counts": measure(dataset)}, indent=2), flush=True)
