"""Passive liveness inference for the bundled MiniFASNetV2-SE ONNX model."""
from pathlib import Path

import cv2
import numpy as np
import onnxruntime as ort


class LivenessDetector:
    """Classify an expanded YuNet face crop as live or spoof."""

    def __init__(self, model_path):
        model_path = Path(model_path)
        if not model_path.is_file():
            raise FileNotFoundError(f"Liveness model not found: {model_path}")

        self.session = ort.InferenceSession(str(model_path), providers=["CPUExecutionProvider"])
        model_input = self.session.get_inputs()[0]
        self.input_name = model_input.name
        input_shape = model_input.shape
        if len(input_shape) != 4 or input_shape[1] not in (3, "3"):
            raise ValueError(f"Expected an NCHW RGB model input, got {input_shape}")
        height, width = input_shape[2:]
        if not isinstance(height, int) or not isinstance(width, int) or height != width:
            raise ValueError(f"Expected a fixed square model input, got {input_shape}")
        self.input_size = width

    @staticmethod
    def _expanded_crop(frame, bbox, expansion=1.5):
        x, y, width, height = bbox
        if width <= 0 or height <= 0:
            raise ValueError("Face bounding box must have positive dimensions")

        side = max(1, int(round(max(width, height) * expansion)))
        center_x = x + width / 2
        center_y = y + height / 2
        left = int(round(center_x - side / 2))
        top = int(round(center_y - side / 2))
        right = left + side
        bottom = top + side

        frame_height, frame_width = frame.shape[:2]
        crop = frame[max(0, top):min(frame_height, bottom),
                     max(0, left):min(frame_width, right)]
        if crop.size == 0:
            raise ValueError("Face bounding box does not overlap the frame")

        crop = cv2.copyMakeBorder(
            crop,
            max(0, -top),
            max(0, bottom - frame_height),
            max(0, -left),
            max(0, right - frame_width),
            cv2.BORDER_REFLECT_101,
        )
        return crop

    def _preprocess(self, frame, bbox):
        crop = self._expanded_crop(frame, bbox)
        crop = cv2.cvtColor(crop, cv2.COLOR_BGR2RGB)

        height, width = crop.shape[:2]
        scale = self.input_size / max(height, width)
        resized_width = max(1, int(width * scale))
        resized_height = max(1, int(height * scale))
        interpolation = cv2.INTER_LANCZOS4 if scale > 1 else cv2.INTER_AREA
        crop = cv2.resize(crop, (resized_width, resized_height), interpolation=interpolation)

        pad_width = self.input_size - resized_width
        pad_height = self.input_size - resized_height
        left = pad_width // 2
        top = pad_height // 2
        crop = cv2.copyMakeBorder(
            crop,
            top,
            pad_height - top,
            left,
            pad_width - left,
            cv2.BORDER_REFLECT_101,
        )
        tensor = crop.transpose(2, 0, 1).astype(np.float32) / 255.0
        return tensor[np.newaxis, ...]

    def predict(self, frame, bbox):
        """Return (is_live, confidence_of_predicted_class) for one frame."""
        tensor = self._preprocess(frame, bbox)
        logits = self.session.run(None, {self.input_name: tensor})[0]
        logits = np.asarray(logits).reshape(-1)
        if logits.size != 2:
            raise ValueError(f"Expected Real/Spoof logits, received shape {logits.shape}")

        probabilities = np.exp(logits - np.max(logits))
        probabilities /= probabilities.sum()
        is_live = bool(logits[0] >= logits[1])
        predicted_index = 0 if is_live else 1
        return is_live, float(probabilities[predicted_index])