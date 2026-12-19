"""LOCAL DIAGNOSTIC: why would my photos fail the attack check (pad_failed)?

    python scripts/diagnose_biometrics.py --face front.jpg --moved turned.jpg \
        --finger demo/finger_synthetic_1_second_capture.png [--instruction turn_left]

It runs the SAME checks as the server (quality, screen-replay check, head-turn liveness,
fingerprint attack check) on your files and prints the measured values next to the thresholds.
It talks to no server, writes nothing, and cannot lock or suspend anybody: nothing is recorded.
The audit log only says "pad_failed"; this tells you which check, and by how much.

Run it from the project root, in the project's virtual environment. The face model is read from
PHARMATRUST_FACE_MODEL_DIR, or models/buffalo_sc by default.
"""

import argparse
import base64
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

THRESHOLD_NOTES = {
    "face_too_small": "the face is smaller than 80 pixels on its shortest side",
    "blurry": "sharpness below 40 (out of focus, motion blur, or a very small face)",
    "too_dark": "average brightness below 50",
    "too_bright": "average brightness above 215",
    "low_contrast": "contrast below 20 (flat lighting)",
    "face_not_frontal": "the first photo is not frontal enough (|yaw| above 0.35)",
    "no_face": "no face found",
    "multiple_faces": "more than one face found",
}


def load(path: str):
    from app.biometric.images import decode_image

    return decode_image(base64.b64encode(Path(path).read_bytes()).decode())


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--face", required=True, help="front-facing photo")
    parser.add_argument("--moved", required=True, help="photo with the head turned")
    parser.add_argument("--finger", required=True, help="fingerprint image")
    parser.add_argument("--instruction", choices=["turn_left", "turn_right"], default=None)
    parser.add_argument("--model-dir", default=os.environ.get("PHARMATRUST_FACE_MODEL_DIR"))
    args = parser.parse_args()
    os.chdir(ROOT)

    from app.biometric.face import InsightFaceBackend
    from app.biometric.face_checks import (
        MAX_YAW,
        MOVEMENT_MIN_DELTA,
        SAME_PERSON_MIN_COSINE,
        SCREEN_PEAK_RATIO,
        face_liveness,
        face_pad_baseline,
        face_quality,
        yaw_ratio,
    )
    from app.biometric.fingerprint import (
        MIN_MINUTIAE,
        FingerprintExtractor,
        fingerprint_pad,
        fingerprint_quality,
    )

    model_dir = Path(args.model_dir or "models/buffalo_sc")
    if not (model_dir / "w600k_mbf.onnx").exists():
        print(f"Face model not found in {model_dir}. Run scripts/download_models.py first.")
        return 2
    backend = InsightFaceBackend(model_dir)
    problems = 0

    print("== 1. FRONT PHOTO ==")
    front = load(args.face)
    detections = backend.detect(front)
    print(f"faces found: {len(detections)}")
    quality = face_quality(front, detections)
    for name, value in quality.metrics.items():
        print(f"  {name}: {value:.3f}")
    print(
        f"  limits: sharpness >= 40, brightness 50..215, contrast >= 20, |yaw| <= {MAX_YAW}, "
        "face side >= 80 px"
    )
    if not quality.ok:
        problems += 1
        print("  QUALITY: REFUSED (a bad capture; it would NOT count as an attack):")
        for reason in quality.reasons:
            print(f"    - {reason}: {THRESHOLD_NOTES.get(reason, '')}")
    else:
        print("  QUALITY: ok")
        face = max(detections, key=lambda d: (d.box[2] - d.box[0]) * (d.box[3] - d.box[1]))
        pad = face_pad_baseline(front, face)
        print(
            f"  screen-replay peak ratio: {pad.metrics['peak_ratio']:.1f}"
            f" (must be < {SCREEN_PEAK_RATIO})"
        )
        if pad.ok:
            print("  SCREEN-REPLAY CHECK: ok")
        else:
            problems += 1
            print(
                "  SCREEN-REPLAY CHECK: FAILED -> this is a pad_failed. The photo shows a strong "
                "periodic pattern (a screen, moire, fine fabric or heavy sharpening/compression). "
                "Use a fresh, unprocessed photo of your real face in plain light."
            )

    print("\n== 2. TURNED PHOTO (head-turn liveness) ==")
    moved = load(args.moved)
    second = backend.detect(moved)
    print(f"faces found: {len(second)}")
    if len(detections) == 1 and len(second) == 1:
        y1, y2 = yaw_ratio(detections[0].kps), yaw_ratio(second[0].kps)
        delta = y2 - y1
        similarity = float(backend.embed(front, detections[0]) @ backend.embed(moved, second[0]))
        print(f"  yaw front: {y1:+.3f}   yaw turned: {y2:+.3f}   change: {delta:+.3f}")
        print(
            f"  needed: change <= -{MOVEMENT_MIN_DELTA} for turn_left,"
            f" >= +{MOVEMENT_MIN_DELTA} for turn_right"
        )
        print(f"  same-person similarity: {similarity:.3f} (must be >= {SAME_PERSON_MIN_COSINE})")
        direction = (
            "turn_left"
            if delta <= -MOVEMENT_MIN_DELTA
            else "turn_right"
            if delta >= MOVEMENT_MIN_DELTA
            else None
        )
        if direction is None:
            problems += 1
            print("  This pair satisfies NEITHER instruction: the head did not turn enough.")
        else:
            print(f"  This pair satisfies: {direction}")
        wanted = args.instruction or direction
        if args.instruction:
            live = face_liveness(backend, args.instruction, front, moved)
            if live.ok:
                print(f"  LIVENESS for {args.instruction}: ok")
            else:
                problems += 1
                print(f"  LIVENESS for {args.instruction}: FAILED -> {', '.join(live.reasons)}")
        elif direction is not None:
            print("  (Pass --instruction to test a specific one; the server draws it at random.)")
        if similarity < SAME_PERSON_MIN_COSINE:
            problems += 1
            print("  -> different_person: the two photos do not look like the same face.")
        _ = wanted
    else:
        problems += 1
        print("  liveness_face_not_found: exactly ONE face must be found in both photos.")

    print("\n== 3. FINGERPRINT ==")
    finger = load(args.finger)
    fq = fingerprint_quality(finger)
    print(f"  quality: {'ok' if fq.ok else 'REFUSED ' + ', '.join(fq.reasons)}")
    fp = fingerprint_pad(finger)
    print(
        f"  attack check: {'ok' if fp.ok else 'FAILED ' + ', '.join(fp.reasons)}"
        f" (ridge peak ratio {fp.metrics['peak_ratio']:.1f}, needs >= 3.0)"
    )
    count = len(FingerprintExtractor().extract(finger))
    print(f"  minutiae found: {count} (needs >= {MIN_MINUTIAE})")
    if not (fq.ok and fp.ok and count >= MIN_MINUTIAE):
        problems += 1

    print("\n== RESULT ==")
    if problems == 0:
        print("These files should get past the quality and attack checks.")
        print(
            "(The face and fingerprint MATCH against your enrolled references is a separate step.)"
        )
        return 0
    print(f"{problems} problem(s) above. Fix them BEFORE trying the server again.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
