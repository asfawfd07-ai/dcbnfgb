"""
NSFW Detection Module
---------------------
Uses AdamCodd/vit-base-nsfw-detector - a ViT model specifically trained
to detect sexual/pornographic content. Much lower false positive rate than
generic NSFW classifiers (won't flag animals, food, skin-tone objects, etc.)

Categories: sfw, nsfw
The model classifies "sexy" content as NSFW, focusing on actual sexual imagery.
"""

import asyncio
import logging
from abc import ABC, abstractmethod
from dataclasses import dataclass
from io import BytesIO
from typing import Optional

from PIL import Image

logger = logging.getLogger(__name__)


@dataclass
class DetectionResult:
    """Result of an NSFW detection scan."""
    is_nsfw: bool
    score: float
    labels: list[str]
    error: Optional[str] = None


class BaseDetector(ABC):
    """Abstract base for NSFW detectors. Implement to swap providers."""

    @abstractmethod
    async def detect_nsfw(self, image_bytes: bytes, threshold: float) -> DetectionResult:
        ...


class AdamCoddNSFWDetector(BaseDetector):
    """
    Uses AdamCodd/vit-base-nsfw-detector.
    Specifically trained on sexual content detection with low false positive rate.
    Won't flag random animals, objects, or skin-tone colored things.
    Labels: sfw, nsfw
    """

    def __init__(self):
        self._pipeline = None

    def load_model(self):
        """Load the model at startup. Fails fast if something is wrong."""
        from transformers import pipeline as hf_pipeline
        logger.info("Loading NSFW model: AdamCodd/vit-base-nsfw-detector ...")
        self._pipeline = hf_pipeline(
            "image-classification",
            model="AdamCodd/vit-base-nsfw-detector",
        )
        # Sanity check
        test_img = Image.new("RGB", (64, 64), (128, 128, 128))
        test_result = self._pipeline(test_img)
        logger.info(f"Model self-test: {test_result}")
        logger.info("NSFW model loaded and verified OK.")

    async def detect_nsfw(self, image_bytes: bytes, threshold: float) -> DetectionResult:
        """Classify image as sfw or nsfw."""
        try:
            if self._pipeline is None:
                return DetectionResult(
                    is_nsfw=False, score=0.0, labels=[],
                    error="Model not loaded.",
                )

            # Open image
            img = Image.open(BytesIO(image_bytes))

            # Animated GIF -> first frame
            if getattr(img, "is_animated", False):
                img.seek(0)

            # Convert to RGB
            if img.mode != "RGB":
                img = img.convert("RGB")

            # Upscale tiny images
            if img.width < 224 or img.height < 224:
                scale = max(224 / img.width, 224 / img.height)
                new_w = int(img.width * scale)
                new_h = int(img.height * scale)
                img = img.resize((new_w, new_h), Image.LANCZOS)

            # Run in thread
            results = await asyncio.to_thread(self._pipeline, img)

            logger.info(f"  Model output: {results}")

            # Parse - model outputs [{'label': 'nsfw'/'sfw', 'score': ...}]
            nsfw_score = 0.0
            labels_found = []
            for r in results:
                label = r.get("label", "").lower()
                score = r.get("score", 0.0)
                labels_found.append(f"{label}: {score:.4f}")
                if label == "nsfw":
                    nsfw_score = score

            is_nsfw = nsfw_score >= threshold
            logger.info(f"  -> nsfw_score={nsfw_score:.4f}, threshold={threshold}, flagged={is_nsfw}")

            return DetectionResult(
                is_nsfw=is_nsfw,
                score=round(nsfw_score, 4),
                labels=labels_found,
            )

        except Exception as e:
            logger.error(f"Detection error: {e}", exc_info=True)
            return DetectionResult(is_nsfw=False, score=0.0, labels=[], error=str(e))


# Singleton
_detector: Optional[AdamCoddNSFWDetector] = None


def get_detector() -> AdamCoddNSFWDetector:
    """Get the detector instance."""
    global _detector
    if _detector is None:
        _detector = AdamCoddNSFWDetector()
    return _detector
