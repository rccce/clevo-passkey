"""Strict, versioned feature payload for use only inside the encrypted vault."""
import struct
from dataclasses import dataclass

import numpy as np

DIMENSIONS = 128
MIN_POINTS, MAX_POINTS = 25, 1024
REFERENCE_COUNT = 5
MAX_SCORE = 118572300
# Format: 8-byte magic, 1-byte reference count, 4-byte diagnostic threshold,
# then each group's 2-byte length, n pairs of f32 coordinates, n×128 f32 descriptors.
# The schema binds this payload to the Mac 0078 implementation and the verified SIGFM preprocessor.
MAGIC = b"C78SIFT1"
HEADER = struct.Struct("<8sBI")
MAX_PAYLOAD = HEADER.size + REFERENCE_COUNT * (2 + MAX_POINTS * (2 + DIMENSIONS) * 4)

@dataclass(frozen=True, repr=False)
class Profile:
    threshold: int
    reference: tuple

def checked_arrays(coords, descriptors):
    pts = np.asarray(coords, dtype="<f4")
    desc = np.asarray(descriptors, dtype="<f4")
    if pts.ndim != 2 or pts.shape[1:] != (2,):
        raise ValueError("坐标形状无效")
    n = len(pts)
    if not MIN_POINTS <= n <= MAX_POINTS or desc.shape != (n, DIMENSIONS):
        raise ValueError("指纹特征长度无效")
    if (not np.all(np.isfinite(pts)) or not np.all(np.isfinite(desc))
            or np.any(pts < 0) or np.any(pts[:,0] > 288) or np.any(pts[:,1] > 112)
            or np.any(desc < 0) or np.any(desc > 255)):
        raise ValueError("指纹特征数值无效")
    return pts, desc

def choose_threshold(genuine, unrelated):
    """A conservative experimental separation for these samples, not a security threshold."""
    if len(genuine) != 2 or len(unrelated) != 2 or any(
            type(s) is not int or not 0 <= s <= MAX_SCORE for s in (*genuine, *unrelated)):
        raise ValueError("需要完整的 2 次同指和 2 次异指分数")
    threshold = max(105, max(unrelated) + 1)
    if min(genuine) < threshold:
        raise ValueError("本次校验没有把同指和异指分开，没有保存模板。")
    return threshold

def encode(profile):
    if (type(profile.threshold) is not int or not 105 <= profile.threshold <= MAX_SCORE
            or len(profile.reference) != REFERENCE_COUNT):
        raise ValueError("无有效的实验参考组")
    out = bytearray(HEADER.pack(MAGIC, REFERENCE_COUNT, profile.threshold))
    for group in profile.reference:
        pts, desc = checked_arrays(*group)
        out.extend(struct.pack("<H", len(pts)))
        out.extend(pts.tobytes())
        out.extend(desc.tobytes())
    return bytes(out)

def decode(data):
    if not isinstance(data, bytes) or not HEADER.size <= len(data) <= MAX_PAYLOAD:
        raise ValueError("模板长度无效")
    magic, count, threshold = HEADER.unpack_from(data)
    if magic != MAGIC or count != REFERENCE_COUNT or not 105 <= threshold <= MAX_SCORE:
        raise ValueError("此工具不支持该模板版本")
    result, pos = [], HEADER.size
    for _ in range(count):
        if pos + 2 > len(data):
            raise ValueError("模板已截断")
        n = struct.unpack_from("<H", data, pos)[0]
        pos += 2
        max_pos = pos + n * (2 + DIMENSIONS) * 4
        if not MIN_POINTS <= n <= MAX_POINTS or max_pos > len(data):
            raise ValueError("模板特征数量无效")
        pts = np.frombuffer(data, dtype="<f4", count=n*2, offset=pos).reshape(n, 2)
        pos += n*2*4
        desc = np.frombuffer(data, dtype="<f4", count=n*DIMENSIONS, offset=pos).reshape(n, DIMENSIONS)
        pos = max_pos
        result.append(checked_arrays(pts, desc))
    if pos != len(data):
        raise ValueError("模板包含多余数据")
    return Profile(threshold, tuple(result))
