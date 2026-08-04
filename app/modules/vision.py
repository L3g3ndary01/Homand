"""Lightweight local vision helpers: face detection (Haar cascade), perceptual
hashing and LBPH similarity. No ML model or external API required."""
import io
from pathlib import Path

import numpy as np

try:
    import cv2
    _CV2_OK = True
except Exception:  # noqa
    cv2 = None
    _CV2_OK = False

try:
    from PIL import Image
    _PIL_OK = True
except Exception:  # noqa
    Image = None
    _PIL_OK = False

_HAAR_CANDIDATES = [
    "/usr/share/opencv4/haarcascades/haarcascade_frontalface_alt2.xml",
    "/usr/share/opencv4/haarcascades/haarcascade_frontalface_default.xml",
    "/usr/share/opencv4/haarcascades/haarcascade_frontalface_alt.xml",
    "/usr/share/opencv4/haarcascades/haarcascade_frontalface_alt_tree.xml",
]
_cascade_cache = {}


def available():
    return _CV2_OK and _PIL_OK


def _cascade():
    if not _CV2_OK:
        return None
    if _cascade_cache:
        return _cascade_cache.get("cascade")
    cascade = None
    for p in _HAAR_CANDIDATES:
        if Path(p).exists():
            c = cv2.CascadeClassifier(str(p))
            if not c.empty():
                cascade = c
                break
    _cascade_cache["cascade"] = cascade
    return cascade


def load_rgb(data):
    """Load image from bytes or a file path into a BGR numpy array (or None)."""
    if not (_CV2_OK and _PIL_OK):
        return None
    try:
        if isinstance(data, (str, Path)):
            img = Image.open(str(data))
        else:
            img = Image.open(io.BytesIO(data))
        img = img.convert("RGB")
        return cv2.cvtColor(np.asarray(img), cv2.COLOR_RGB2BGR)
    except Exception:  # noqa
        return None


def detect_face(bgr, max_size=512):
    """Largest detected face crop (BGR). Returns None when no face found."""
    if bgr is None:
        return None
    cascade = _cascade()
    if cascade is None:
        return None
    if bgr.shape[1] > max_size:
        scale = max_size / bgr.shape[1]
        bgr = cv2.resize(bgr, (int(bgr.shape[1] * scale), int(bgr.shape[0] * scale)))
    try:
        gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY)
        gray = cv2.equalizeHist(gray)
        faces = cascade.detectMultiScale(gray, scaleFactor=1.1, minNeighbors=5,
                                         minSize=(48, 48))
        if len(faces) == 0:
            return None
        x, y, w, h = max(faces, key=lambda f: f[2] * f[3])
        return bgr[y:y + h, x:x + w]
    except Exception:  # noqa
        return None


def _std_gray(bgr, size=100):
    """Face-cropped (falling back to full image), resized grayscale image."""
    if bgr is None:
        return None
    face = detect_face(bgr)
    if face is None:
        face = bgr
    gray = cv2.cvtColor(face, cv2.COLOR_BGR2GRAY)
    return cv2.resize(gray, (size, size))


def dhash(gray, size=16):
    """64-bit perceptual hash of a grayscale image (or None)."""
    if gray is None:
        return None
    small = cv2.resize(gray, (size + 1, size))
    diff = small[:, 1:] > small[:, :-1]
    return sum(1 << i for i, b in enumerate(diff.flatten()) if b)


def hamming(a, b):
    return bin(a ^ b).count("1")


def lbph_confidence(ref_gray, cand_gray):
    """LBPH distance (lower = closer). Trains the recognizer on the reference
    face, then predicts on the candidate. Returns None on failure."""
    try:
        rec = cv2.face.LBPHFaceRecognizer_create(radius=1, neighbors=8,
                                                 grid_x=8, grid_y=8)
        rec.train([ref_gray], np.array([0]))
        _, confidence = rec.predict(cand_gray)
        return float(confidence)
    except Exception:  # noqa
        return None


def face_similarity(upload_bgr, cand_bgr):
    """Combined 0..1 similarity between a reference photo and a candidate
    photo. Both images are face-cropped when a face is detectable."""
    if not (_CV2_OK and _PIL_OK):
        return None
    ref = _std_gray(upload_bgr)
    cand = _std_gray(cand_bgr)
    if ref is None or cand is None:
        return None
    h1, h2 = dhash(ref), dhash(cand)
    if h1 is None or h2 is None:
        return None
    sim_hash = 1.0 - hamming(h1, h2) / 64.0
    conf = lbph_confidence(ref, cand)
    if conf is None:
        return sim_hash
    sim_lbp = max(0.0, 1.0 - conf / 160.0)
    return 0.4 * sim_hash + 0.6 * sim_lbp
