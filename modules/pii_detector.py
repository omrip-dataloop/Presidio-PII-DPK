"""
Presidio PII Detector for Dataloop
https://github.com/microsoft/presidio
"""

import dtlpy as dl
from presidio_analyzer import AnalyzerEngine
from presidio_anonymizer import AnonymizerEngine
import logging

logger = logging.getLogger(__name__)


class PIIDetector(dl.BaseServiceRunner):
    """Detect PII (Personally Identifiable Information) in text items."""

    def __init__(self, language: str = "en", score_threshold: float = 0.5):
        """
        Initialize the PII Detector.
        
        Args:
            language: Language code for analysis (default: "en")
            score_threshold: Minimum confidence score (0.0-1.0)
        """
        self.language = language
        self.score_threshold = score_threshold
        self.analyzer = AnalyzerEngine()
        self.anonymizer = AnonymizerEngine()
        logger.info(f"PIIDetector initialized: language={language}, threshold={score_threshold}")

    def _extract_text(self, item: dl.Item) -> str:
        """Extract text content from an item."""
        local_path = item.download()
        
        if item.name.endswith('.txt'):
            with open(local_path, 'r', encoding='utf-8') as f:
                return f.read()
        
        elif item.name.endswith('.json'):
            import json
            with open(local_path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            for field in ['text', 'content', 'body', 'message']:
                if field in data:
                    return str(data[field])
            return str(data)
        
        elif item.name.endswith('.pdf'):
            try:
                import fitz  # PyMuPDF
                doc = fitz.open(local_path)
                text = ""
                for page in doc:
                    text += page.get_text()
                return text
            except ImportError:
                logger.warning("PyMuPDF not installed")
                return ""
        
        try:
            with open(local_path, 'r', encoding='utf-8') as f:
                return f.read()
        except:
            return ""

    def detect_pii(self, item: dl.Item) -> dl.Item:
        """Detect PII and add as annotations."""
        logger.info(f"Detecting PII in: {item.name}")
        
        text = self._extract_text(item)
        if not text:
            logger.warning(f"No text found: {item.name}")
            return item
        
        results = self.analyzer.analyze(
            text=text,
            language=self.language,
            score_threshold=self.score_threshold
        )
        
        logger.info(f"Found {len(results)} PII entities")
        
        builder = item.annotations.builder()
        for result in results:
            detected_text = text[result.start:result.end]
            builder.add(
                annotation_definition=dl.Classification(label=result.entity_type),
                model_info={'name': 'presidio', 'confidence': result.score},
                attributes={
                    'detected_text': detected_text,
                    'start': result.start,
                    'end': result.end,
                    'score': result.score
                }
            )
        
        if results:
            item.annotations.upload(builder)
        
        if 'user' not in item.metadata:
            item.metadata['user'] = {}
        item.metadata['user']['pii_detection'] = {
            'total_entities': len(results),
            'entity_types': list(set(r.entity_type for r in results))
        }
        item.update()
        
        return item

    def detect_and_redact(self, item: dl.Item) -> dl.Item:
        """Detect PII and store redacted text in metadata."""
        logger.info(f"Detecting and redacting PII in: {item.name}")
        
        text = self._extract_text(item)
        if not text:
            return item
        
        results = self.analyzer.analyze(
            text=text,
            language=self.language,
            score_threshold=self.score_threshold
        )
        
        anonymized = self.anonymizer.anonymize(text=text, analyzer_results=results)
        
        if 'user' not in item.metadata:
            item.metadata['user'] = {}
        item.metadata['user']['pii_redaction'] = {
            'redacted_text': anonymized.text,
            'entities_redacted': len(results),
            'entity_types': list(set(r.entity_type for r in results))
        }
        item.update()
        
        return item
