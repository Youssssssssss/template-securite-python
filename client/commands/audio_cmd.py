"""Commande ``record_audio`` : enregistrement audio d'une durée donnée.

Utilise ``sounddevice`` (back-end PortAudio). La durée (secondes) est
optionnelle en premier argument (défaut : 5 s). L'enregistrement est écrit en
``.wav`` dans le dossier de sortie du contexte.
"""

from __future__ import annotations

import time
from typing import Any


def handle_record_audio(args: list[str], ctx) -> dict[str, Any]:
    """Enregistre l'audio pendant ``duration`` secondes et écrit un .wav."""
    duration = 5.0
    if args and args[0].isdigit():
        duration = float(args[0])
    try:
        import sounddevice as sd
    except ImportError:
        return {"ok": False, "output": "", "error": "sounddevice non installé"}
    sample_rate = 44100
    try:
        frames = int(duration * sample_rate)
        recording = sd.rec(frames, samplerate=sample_rate, channels=1, dtype="float32")
        sd.wait()
        path = ctx.output_dir / f"audio_{int(time.time())}.wav"
        sd.wavfile.write(str(path), sample_rate, recording)
        return {
            "ok": True,
            "output": f"audio enregistrée: {path} ({duration}s, {len(recording)} échantillons)",
            "error": None,
        }
    except Exception as exc:
        return {"ok": False, "output": "", "error": f"enregistrement impossible: {exc}"}
