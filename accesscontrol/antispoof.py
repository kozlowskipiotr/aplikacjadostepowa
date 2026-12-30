"""Passive RGB presentation-attack detection; scores are not calibrated probabilities."""
import hashlib
import threading
from pathlib import Path
import cv2
import numpy as np

MODEL_NAME = 'MiniFASNetV2.onnx'
MODEL_SHA256 = 'b32929adc2d9c34b9486f8c4c7bc97c1b69bc0ea9befefc380e4faae4e463907'
SECOND_MODEL_NAME = 'MiniFASNetV1SE.onnx'
SECOND_MODEL_SHA256 = 'ebab7f90c7833fbccd46d3a555410e78d969db5438e169b6524be444862b3676'
MODEL_URL = 'https://github.com/yakhyo/face-anti-spoofing/releases/download/weights/' + MODEL_NAME


def face_blob(frame, box, crop_scale=2.7):
    """V2 export expects an unnormalized BGR 80x80 crop at scale 2.7."""
    height, width = frame.shape[:2]
    x, y, w, h = box
    if w <= 0 or h <= 0 or not np.isfinite(box).all():
        raise ValueError('Niepoprawny obszar twarzy do weryfikacji antyspoofingowej.')
    scale = min((height-1)/h, (width-1)/w, crop_scale)
    cx, cy = x+w/2, y+h/2
    left, top = max(0, int(cx-w*scale/2)), max(0, int(cy-h*scale/2))
    right, bottom = min(width-1, int(cx+w*scale/2)), min(height-1, int(cy+h*scale/2))
    crop = frame[top:bottom+1, left:right+1]
    if crop.size == 0:
        raise ValueError('Twarz poza kadrem.')
    return cv2.dnn.blobFromImage(crop, 1.0, (80,80), swapRB=False, crop=False)


class AntiSpoofEngine:
    """Ensemble of two MiniFASNet models that must agree a face is live."""
    def __init__(self, path):
        """Load both ONNX models after verifying their pinned SHA-256 checksums.

        path points at the V2 model; the V1SE model is expected in the same folder.
        Raises ValueError when a file is missing or altered.
        """
        path = Path(path)
        self.models=[]
        for model_path,expected,scale in [(path,MODEL_SHA256,2.7),(path.parent/SECOND_MODEL_NAME,SECOND_MODEL_SHA256,4.0)]:
            if not model_path.is_file():
                raise ValueError(f'Brak modelu: {model_path}. Rozpakuj cały folder models obok aplikacji.')
            if hashlib.sha256(model_path.read_bytes()).hexdigest()!=expected:
                raise ValueError(f'Niepoprawna suma kontrolna modelu: {model_path}. Przywróć plik z paczki aplikacji.')
            self.models.append((cv2.dnn.readNetFromONNX(str(model_path)),scale,model_path.name,expected))
        self.lock=threading.Lock()
        self.identifier='MiniFASNetV2+V1SE'

    def evaluate(self, frame, box, threshold):
        """Classify one detected face as 'live', 'spoof' or 'uncertain'.

        Returns the state together with the combined and per-model scores for
        diagnostics.
        """
        results=[]
        with self.lock:
            for net,scale,name,digest in self.models:
                net.setInput(face_blob(frame,box,scale))
                logits=net.forward().reshape(-1)
                if logits.size!=3 or not np.isfinite(logits).all():
                    raise ValueError('Niepoprawny wynik modelu antyspoofingowego: '+name)
                # Softmax; class 1 is "live", classes 0 and 2 are attack types.
                scores=np.exp(logits-logits.max())
                scores/=scores.sum()
                results.append(dict(model=name,sha256=digest,live_score=float(scores[1]),attack_score=float(scores[[0,2]].max())))
        # Pessimistic combination: the least convinced model decides about "live" and the most
        # suspicious one about "spoof".
        live=min(r['live_score'] for r in results)
        attack=max(r['attack_score'] for r in results)
        state='live' if live>=threshold else ('spoof' if attack>=threshold else 'uncertain')
        return dict(state=state,live_score=live,attack_score=attack,threshold=threshold,model=self.identifier,model_results=results)


class FrameGate:
    """Require fresh, consecutive live samples from the same camera and candidate."""
    def __init__(self):
        """Start with no samples; state is kept separately for each camera."""
        self.samples = {}

    def update(self, observation, timestamp):
        """Record one observation and return True once its camera is verified as live.

        Verification needs at least five live samples spread over 0.6 s. A gap above
        0.75 s or a different matched person restarts the count; any non-live result
        clears it.
        """
        cid = observation['camera_id']
        pad = observation.get('antispoof', {})
        previous = self.samples.get(cid)
        if observation['result'] != 'face' or pad.get('state') != 'live':
            self.samples.pop(cid, None)
            return False
        identity = observation.get('user_id')
        if previous and timestamp <= previous['last']:
            return False
        if not previous or previous['identity'] != identity or timestamp-previous['last'] > 0.75:
            previous = dict(identity=identity, first=timestamp, last=timestamp, count=0)
        previous['last'] = timestamp
        previous['count'] += 1
        self.samples[cid] = previous
        pad['samples'] = previous['count']
        return previous['count'] >= 5 and timestamp-previous['first'] >= 0.6
