"""Commandes de capture : ``screenshot``, ``webcam_snapshot``, ``webcam_stream``.

- ``screenshot`` : capture de l'écran (Pillow ``ImageGrab``, avec repli vers
  ``import`` sur Linux si nécessaire).
- ``webcam_snapshot`` : une frame de caméra (OpenCV).
- ``webcam_stream`` : quelques frames de caméra enregistrées (OpenCV).

Les artefacts sont écrits dans le dossier de sortie du contexte
(``ctx.output_dir``) et le résultat renvoie le chemin des fichiers.
"""

from __future__ import annotations

import time
from typing import Any

from client.platform import is_linux, run_command


def handle_screenshot(args: list[str], ctx) -> dict[str, Any]:
    """Capture l'écran et enregistre l'image en PNG."""
    try:
        image = _grab_screenshot()
    except Exception as exc:
        return {"ok": False, "output": "", "error": f"capture d'écran impossible: {exc}"}
    path = ctx.output_dir / f"screenshot_{int(time.time())}.png"
    try:
        ctx.output_dir.mkdir(parents=True, exist_ok=True)
        image.save(path)
    except OSError as exc:
        return {"ok": False, "output": "", "error": f"écriture impossible: {exc}"}
    return {
        "ok": True,
        "output": f"capture d'écran enregistrée: {path} ({path.stat().st_size} octets)",
        "error": None,
    }


def _grab_screenshot():
    """Retourne l'image capturée (Pillow Image)."""
    from PIL import ImageGrab

    try:
        return ImageGrab.grab()
    except Exception:
        # Repli Linux : commande ``import`` (X11) si disponible.
        if is_linux():
            stdout, _stderr, _code = run_command("import -window root")
            if stdout:
                return None
        raise


def handle_webcam_snapshot(args: list[str], ctx) -> dict[str, Any]:
    """Capture une frame de caméra et l'enregistre en PNG."""
    try:
        import cv2
    except ImportError:
        return {"ok": False, "output": "", "error": "opencv-python non installé"}
    cap = cv2.VideoCapture(0)
    try:
        if not cap.isOpened():
            return {"ok": False, "output": "", "error": "caméra non détectée"}
        ok, frame = cap.read()
        if not ok:
            return {"ok": False, "output": "", "error": "capture webcam impossible"}
        path = ctx.output_dir / f"webcam_{int(time.time())}.png"
        cv2.imwrite(str(path), frame)
        return {"ok": True, "output": f"webcam capturée: {path}", "error": None}
    finally:
        cap.release()


def handle_webcam_stream(args: list[str], ctx) -> dict[str, Any]:
    """Capture un court flux webcam (3 frames par défaut) et les enregistre.

    Le nombre de frames est optionnel en premier argument.
    """
    try:
        import cv2
    except ImportError:
        return {"ok": False, "output": "", "error": "opencv-python non installé"}
    frames = 3
    if args and args[0].isdigit():
        frames = int(args[0])
    cap = cv2.VideoCapture(0)
    try:
        if not cap.isOpened():
            return {"ok": False, "output": "", "error": "caméra non détectée"}
        saved = []
        for index in range(frames):
            ok, frame = cap.read()
            if not ok:
                break
            path = ctx.output_dir / f"webcam_stream_{int(time.time())}_{index}.png"
            cv2.imwrite(str(path), frame)
            saved.append(str(path))
    finally:
        cap.release()
    if not saved:
        return {"ok": False, "output": "", "error": "aucune frame capturée"}
    output = f"{len(saved)} frame(s) capturée(s) :\n" + "\n".join(saved)
    return {"ok": True, "output": output, "error": None}
