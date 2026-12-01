'''Lazy loaders for the two Hugging Face models (downloaded on first use).'''
from __future__ import annotations

import os
from functools import lru_cache

URL_MODEL_ID = os.getenv('HOOKGUARD_URL_MODEL', 'najla45/phishing_detection_fine_tuned_bert')
EMAIL_MODEL_ID = os.getenv('HOOKGUARD_EMAIL_MODEL',
                           'cybersectony/phishing-email-detection-distilbert_v2.4.1')
# Which label of the URL model means phishing. Verify with check_labels.py!
URL_PHISH_LABEL = os.getenv('HOOKGUARD_URL_PHISH_LABEL', 'LABEL_1')
# Email model classes that mean phishing (the original project's mapping:
# 0 legit email, 1 phishing url, 2 legit url, 3 phishing url alt).
EMAIL_PHISH_INDEXES = (1, 3)


@lru_cache(maxsize=1)
def url_classifier():
    from transformers import pipeline

    return pipeline('text-classification', model=URL_MODEL_ID, top_k=None, truncation=True)


@lru_cache(maxsize=1)
def _email_bundle():
    from transformers import AutoModelForSequenceClassification, AutoTokenizer

    tok = AutoTokenizer.from_pretrained(EMAIL_MODEL_ID)
    model = AutoModelForSequenceClassification.from_pretrained(EMAIL_MODEL_ID)
    model.eval()
    return tok, model


def url_phish_probability(text: str) -> float:
    out = url_classifier()(text)
    if out and isinstance(out[0], list):  # some transformers versions nest the list
        out = out[0]
    scores = {d['label'].upper(): d['score'] for d in out}
    return float(scores.get(URL_PHISH_LABEL.upper(), 0.0))


def email_phish_probability(text: str) -> float:
    import torch

    tok, model = _email_bundle()
    inputs = tok(text, return_tensors='pt', truncation=True, max_length=512)
    with torch.no_grad():
        probs = torch.softmax(model(**inputs).logits, dim=-1)[0].tolist()
    if len(probs) <= max(EMAIL_PHISH_INDEXES):
        raise RuntimeError(f'unexpected class count from email model: {len(probs)}')
    return float(sum(probs[i] for i in EMAIL_PHISH_INDEXES))
