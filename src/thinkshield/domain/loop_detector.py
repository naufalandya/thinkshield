from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass

_WORD_RE = re.compile(r"[a-zA-Z0-9_]+")
_SENT_SPLIT_RE = re.compile(r"[.!?\n]+")


@dataclass(frozen=True)
class LoopAnalysis:
    loop_detected: bool
    max_ngram_repeats: int
    max_sentence_repeats: int
    repeated_sample: str = ""


def detect_reasoning_loop(
    thinking_text: str,
    *,
    window_words: int = 8,
    ngram_threshold: int = 3,
    sentence_threshold: int = 3,
) -> LoopAnalysis:
    """Detect degenerate repetitive n-gram or self-correction oscillation loops in O(n) time."""
    if not thinking_text or len(thinking_text) < 40:
        return LoopAnalysis(False, 0, 0, "")

    words = [w.lower() for w in _WORD_RE.findall(thinking_text)]
    max_ng = 0
    ng_sample = ""
    if len(words) >= window_words * ngram_threshold:
        # Count non-overlapping-stride n-grams to avoid inflated counts from single repeated tokens
        counts: Counter[tuple[str, ...]] = Counter()
        last_seen: dict[tuple[str, ...], int] = {}
        for i in range(len(words) - window_words + 1):
            gram = tuple(words[i : i + window_words])
            prev = last_seen.get(gram, -window_words)
            if i - prev >= window_words:
                counts[gram] += 1
                last_seen[gram] = i
                if counts[gram] > max_ng:
                    max_ng = counts[gram]
                    ng_sample = " ".join(gram)

    # Also check repeated full sentences (min 4 words) to catch oscillating "Wait, let me check again." loops
    sent_counts: Counter[str] = Counter()
    max_sent = 0
    sent_sample = ""
    for raw_sent in _SENT_SPLIT_RE.split(thinking_text):
        norm = " ".join(_WORD_RE.findall(raw_sent.lower()))
        if len(norm.split()) >= 4:
            sent_counts[norm] += 1
            if sent_counts[norm] > max_sent:
                max_sent = sent_counts[norm]
                sent_sample = norm

    looped = (max_ng >= ngram_threshold) or (max_sent >= sentence_threshold)
    sample = ng_sample if max_ng >= ngram_threshold else (sent_sample if max_sent >= sentence_threshold else "")
    return LoopAnalysis(
        loop_detected=looped,
        max_ngram_repeats=max_ng,
        max_sentence_repeats=max_sent,
        repeated_sample=sample,
    )
