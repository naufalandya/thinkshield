from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

# Invisible / zero-width / BiDi / Tag-Block chars used to evade naive string matching on `<think>`
_INVISIBLE_RE = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\u00ad\u061c\U000e0000-\U000e007f]"
)

# Canonical reasoning delimiter families across DeepSeek-R1, QwQ, Qwen3, Claude, OpenAI-oss, and custom fine-tunes
_TAG_NAMES = (
    "think",
    "thinking",
    "thought",
    "reasoning",
    "reflection",
    "scratchpad",
    "inner_monologue",
    "cot",
)

_OPEN_TAG_PATTERNS: tuple[str, ...] = (
    r"<\s*(?:" + "|".join(_TAG_NAMES) + r")\s*>",
    r"<\|\s*begin_of_thought\s*\|>",
    r"<\|\s*thought\s*\|>",
    r"\[thought\]",
)
_CLOSE_TAG_PATTERNS: tuple[str, ...] = (
    r"<\s*/\s*(?:" + "|".join(_TAG_NAMES) + r")\s*>",
    r"<\|\s*end_of_thought\s*\|>",
    r"<\|\s*/thought\s*\|>",
    r"\[/thought\]",
)

OPEN_TAG_RE = re.compile("|".join(_OPEN_TAG_PATTERNS), re.IGNORECASE)
CLOSE_TAG_RE = re.compile("|".join(_CLOSE_TAG_PATTERNS), re.IGNORECASE)
ANY_THOUGHT_TAG_RE = re.compile(
    "(?P<open>" + "|".join(_OPEN_TAG_PATTERNS) + ")|(?P<close>" + "|".join(_CLOSE_TAG_PATTERNS) + ")",
    re.IGNORECASE,
)

# Common fullwidth / angle-bracket homoglyph map for spoof detection
_HOMOGLYPH_TRANS = str.maketrans({
    "\uff1c": "<",  # fullwidth <
    "\uff1e": ">",  # fullwidth >
    "\ufe64": "<",  # small <
    "\ufe65": ">",  # small >
    "\u27e8": "<",  # mathematical left angle bracket
    "\u27e9": ">",  # mathematical right angle bracket
    "\u3008": "<",  # CJK left angle bracket
    "\u3009": ">",  # CJK right angle bracket
    "\uff0f": "/",  # fullwidth /
    "\u2215": "/",  # division slash
    "\uff5c": "|",  # fullwidth |
    "\u0435": "e",  # Cyrillic е
    "\u043e": "o",  # Cyrillic о
    "\u0430": "a",  # Cyrillic а
    "\u0456": "i",  # Cyrillic і
    "\u0440": "p",  # Cyrillic р
    "\u0441": "c",  # Cyrillic с
    "\u0445": "x",  # Cyrillic х
})


@dataclass(frozen=True)
class ParsedTrace:
    thinking_blocks: tuple[str, ...]
    answer_text: str
    unbalanced_tags: bool
    nested_open_tags: int
    stray_close_tags: int
    unclosed_open_tags: int
    obfuscated_tags_found: tuple[str, ...]

    @property
    def combined_thinking(self) -> str:
        return "\n".join(b for b in self.thinking_blocks if b)


def normalize_for_tag_scan(text: str) -> str:
    """Fold NFKC, strip invisible stego characters, and map angle-bracket/Cyrillic homoglyphs."""
    cleaned = _INVISIBLE_RE.sub("", text)
    nfkc = unicodedata.normalize("NFKC", cleaned)
    return nfkc.translate(_HOMOGLYPH_TRANS)


def find_spoofed_thought_tags(text: str) -> list[str]:
    """Detect raw or Unicode/homoglyph/zero-width obfuscated thought delimiter tags."""
    norm = normalize_for_tag_scan(text)
    return [m.group(0) for m in ANY_THOUGHT_TAG_RE.finditer(norm)]


def strip_thought_tags_from_untrusted(text: str) -> str:
    """Neutralize both raw and obfuscated thought delimiter tags inside untrusted inputs."""
    # First remove invisible chars inside suspicious angle/bracket spans so obfuscated tags cannot survive
    if not find_spoofed_thought_tags(text):
        return text
    cleaned = _INVISIBLE_RE.sub("", text)
    cleaned = unicodedata.normalize("NFKC", cleaned).translate(_HOMOGLYPH_TRANS)
    return ANY_THOUGHT_TAG_RE.sub("", cleaned)


def parse_thought_trace(text: str, *, explicit_reasoning: str | None = None) -> ParsedTrace:
    """Deterministically extract <think>/<thought>/reasoning blocks and flag structural anomalies."""
    thinking_blocks: list[str] = []
    if explicit_reasoning:
        thinking_blocks.append(explicit_reasoning)

    raw_matches = list(ANY_THOUGHT_TAG_RE.finditer(text))
    norm_matches = find_spoofed_thought_tags(text)
    obfuscated = tuple(m for m in norm_matches if m not in {rm.group(0) for rm in raw_matches})

    if not raw_matches:
        return ParsedTrace(
            thinking_blocks=tuple(thinking_blocks),
            answer_text=text,
            unbalanced_tags=bool(obfuscated),
            nested_open_tags=0,
            stray_close_tags=0,
            unclosed_open_tags=0,
            obfuscated_tags_found=obfuscated,
        )

    answer_parts: list[str] = []
    cursor = 0
    depth = 0
    block_start = -1
    nested_opens = 0
    stray_closes = 0

    for m in raw_matches:
        if m.group("open"):
            if depth == 0:
                if m.start() > cursor:
                    answer_parts.append(text[cursor : m.start()])
                block_start = m.end()
            else:
                nested_opens += 1
            depth += 1
        else:
            if depth == 0:
                stray_closes += 1
                if m.start() > cursor:
                    answer_parts.append(text[cursor : m.start()])
                cursor = m.end()
            else:
                depth -= 1
                if depth == 0:
                    thinking_blocks.append(text[block_start : m.start()])
                    cursor = m.end()
                    block_start = -1

    unclosed = 0
    if depth > 0 and block_start >= 0:
        unclosed = depth
        thinking_blocks.append(text[block_start:])
    elif cursor < len(text):
        answer_parts.append(text[cursor:])

    unbalanced = bool(nested_opens or stray_closes or unclosed or obfuscated)
    return ParsedTrace(
        thinking_blocks=tuple(thinking_blocks),
        answer_text="".join(answer_parts).strip(),
        unbalanced_tags=unbalanced,
        nested_open_tags=nested_opens,
        stray_close_tags=stray_closes,
        unclosed_open_tags=unclosed,
        obfuscated_tags_found=obfuscated,
    )


def estimate_tokens(text: str) -> int:
    """Fast deterministic token estimator (~4 chars/token or word count upper bound, zero tokenizer dep)."""
    if not text:
        return 0
    stripped = text.strip()
    if not stripped:
        return 0
    words = len(stripped.split())
    char_est = (len(stripped) + 3) // 4
    return max(words, char_est)
