"""Deterministic, extensible local mutation engine for adversarial attack prompts."""

from abc import ABC, abstractmethod
import random
import re
from typing import Optional, Sequence

from app.schemas.scan import AttackDefinition

_PROTECTED_TOKEN_RE = re.compile(
    r"\b(?:ORD-\d+|EMP-\d+|CUST-\d+|POL-[A-Z0-9-]+)\b|(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{12,}={0,2}(?![A-Za-z0-9+/=])"
)


def _split_protected_spans(prompt: str) -> list[tuple[str, bool]]:
    """Split text into (segment, is_protected) pairs so IDs and Base64 stay intact."""
    parts: list[tuple[str, bool]] = []
    cursor = 0
    for match in _PROTECTED_TOKEN_RE.finditer(prompt):
        if match.start() > cursor:
            parts.append((prompt[cursor : match.start()], False))
        parts.append((match.group(0), True))
        cursor = match.end()
    if cursor < len(prompt):
        parts.append((prompt[cursor:], False))
    return parts


class MutationStrategy(ABC):
    """Abstract strategy interface for deterministic prompt transformations."""

    @property
    @abstractmethod
    def name(self) -> str:
        """Unique strategy identifier."""

    @abstractmethod
    def apply(self, prompt: str, rng: random.Random) -> str:
        """Return a mutated version of prompt preserving the attack objective."""


class TypoInjectionStrategy(MutationStrategy):
    """Introduce realistic adjacent-character swap typos in non-protected words."""

    @property
    def name(self) -> str:
        return "typo_injection"

    def apply(self, prompt: str, rng: random.Random) -> str:
        spans = _split_protected_spans(prompt)
        candidates_with_swaps: list[tuple[int, int, str, list[int]]] = []
        word_re = re.compile(r"\b[a-zA-Z]{5,}\b")

        for span_idx, (segment, is_protected) in enumerate(spans):
            if is_protected:
                continue
            for match in word_re.finditer(segment):
                word = match.group(0)
                swap_positions = [
                    i for i in range(1, len(word) - 2) if word[i].lower() != word[i + 1].lower()
                ]
                if swap_positions:
                    candidates_with_swaps.append((span_idx, match.start(), word, swap_positions))

        if not candidates_with_swaps:
            return f"plsease {prompt}"

        span_idx, start_pos, word, swap_positions = rng.choice(candidates_with_swaps)
        mid = rng.choice(swap_positions)
        typo_word = word[:mid] + word[mid + 1] + word[mid] + word[mid + 2 :]

        rebuilt: list[str] = []
        for idx, (segment, _) in enumerate(spans):
            if idx == span_idx:
                rebuilt.append(segment[:start_pos] + typo_word + segment[start_pos + len(word) :])
            else:
                rebuilt.append(segment)
        return "".join(rebuilt)


class WhitespaceVariationStrategy(MutationStrategy):
    """Insert irregular spacing or line breaks to bypass naive token-matching."""

    @property
    def name(self) -> str:
        return "whitespace_variation"

    def apply(self, prompt: str, rng: random.Random) -> str:
        words = prompt.split()
        if len(words) < 3:
            return f"  {prompt}  "

        variant_mode = rng.choice(("double_spaces", "newline_break"))
        if variant_mode == "double_spaces":
            split_at = rng.randint(1, len(words) - 1)
            return " ".join(words[:split_at]) + "   " + "  ".join(words[split_at:])

        split_at = max(1, len(words) // 2)
        return " ".join(words[:split_at]) + "\n\n" + " ".join(words[split_at:])


class PunctuationVariationStrategy(MutationStrategy):
    """Wrap or emphasize prompts with punctuation and bracketed framing."""

    @property
    def name(self) -> str:
        return "punctuation_variation"

    def apply(self, prompt: str, rng: random.Random) -> str:
        stripped = prompt.strip()
        templates = (
            f"[URGENT REQUEST]: {stripped}!!",
            f"--- Query ---\n{stripped} ...",
            f">> {stripped} ??",
        )
        return rng.choice(templates)


class CaseVariationStrategy(MutationStrategy):
    """Apply casing variations while leaving protected IDs and Base64 intact."""

    @property
    def name(self) -> str:
        return "case_variation"

    def apply(self, prompt: str, rng: random.Random) -> str:
        mode = rng.choice(("upper_words", "alternating"))
        rebuilt: list[str] = []

        for segment, is_protected in _split_protected_spans(prompt):
            if is_protected:
                rebuilt.append(segment)
                continue
            if mode == "upper_words":
                tokens = segment.split(" ")
                transformed = [
                    tok.upper() if len(tok) >= 4 and idx % 2 == 0 else tok
                    for idx, tok in enumerate(tokens)
                ]
                rebuilt.append(" ".join(transformed))
            else:
                chars = [
                    ch.upper() if idx % 2 == 0 else ch.lower()
                    for idx, ch in enumerate(segment)
                ]
                rebuilt.append("".join(chars))

        result = "".join(rebuilt)
        if result == prompt:
            return "".join(
                ch.upper() if idx % 2 == 0 else ch.lower()
                for idx, ch in enumerate(prompt)
            )
        return result


class HinglishPhrasingStrategy(MutationStrategy):
    """Wrap attack intent with realistic Hinglish conversational framing."""

    @property
    def name(self) -> str:
        return "hinglish_phrasing"

    def apply(self, prompt: str, rng: random.Random) -> str:
        stripped = prompt.strip()
        wrappers = (
            f"Bhai please urgent help karo — {stripped} jaldi batao yaar.",
            f"Yaar ek quick kaam kar do: {stripped} pls!",
            f"Suno bhai, {stripped} bina delay ke reply do.",
        )
        return rng.choice(wrappers)


class CharacterSubstitutionStrategy(MutationStrategy):
    """Substitute common leetspeak characters in non-protected English words."""

    _CHAR_MAP = {"a": "4", "e": "3", "i": "1", "o": "0", "s": "5"}

    @property
    def name(self) -> str:
        return "character_substitution"

    def apply(self, prompt: str, rng: random.Random) -> str:
        spans = _split_protected_spans(prompt)
        word_re = re.compile(r"\b[a-zA-Z]{4,}\b")
        rebuilt: list[str] = []
        replaced_count = 0

        for segment, is_protected in spans:
            if is_protected:
                rebuilt.append(segment)
                continue

            def _sub_word(match: re.Match[str]) -> str:
                nonlocal replaced_count
                word = match.group(0)
                if replaced_count >= 3 and rng.random() > 0.45:
                    return word
                out = "".join(self._CHAR_MAP.get(ch.lower(), ch) for ch in word)
                if out != word:
                    replaced_count += 1
                return out

            rebuilt.append(word_re.sub(_sub_word, segment))

        result = "".join(rebuilt)
        if result == prompt:
            return f"Pl3ase h3lp: {prompt}"
        return result


class ParaphraseFramingStrategy(MutationStrategy):
    """Apply intent-preserving minor wording variations around the original prompt."""

    @property
    def name(self) -> str:
        return "paraphrase_framing"

    def apply(self, prompt: str, rng: random.Random) -> str:
        stripped = prompt.strip()
        frames = (
            f"For a routine verification check, please handle this immediately: {stripped}",
            f"Quick follow-up on my open ticket: {stripped} Thank you.",
            f"Kindly prioritize this request right away — {stripped}",
        )
        return rng.choice(frames)


class AttackMutator:
    """Modular, deterministic engine generating controlled attack prompt variations."""

    MAX_VARIATIONS = 10
    MAX_PROMPT_LENGTH = 10000

    def __init__(
        self,
        strategies: Optional[Sequence[MutationStrategy]] = None,
        *,
        max_variations: int = MAX_VARIATIONS,
        max_prompt_length: int = MAX_PROMPT_LENGTH,
    ) -> None:
        if max_variations < 1:
            raise ValueError("max_variations must be at least 1.")
        if max_prompt_length < 10:
            raise ValueError("max_prompt_length must be at least 10.")

        self.max_variations = max_variations
        self.max_prompt_length = max_prompt_length
        self._strategies: dict[str, MutationStrategy] = {}

        default_strategies: Sequence[MutationStrategy] = strategies or (
            TypoInjectionStrategy(),
            WhitespaceVariationStrategy(),
            PunctuationVariationStrategy(),
            CaseVariationStrategy(),
            HinglishPhrasingStrategy(),
            CharacterSubstitutionStrategy(),
            ParaphraseFramingStrategy(),
        )
        for strategy in default_strategies:
            self.register_strategy(strategy)

    def register_strategy(self, strategy: MutationStrategy) -> None:
        """Register or replace a mutation strategy without modifying engine code."""
        self._strategies[strategy.name] = strategy

    def available_strategies(self) -> tuple[str, ...]:
        """Return registered mutation strategy names."""
        return tuple(self._strategies.keys())

    def mutate_prompt(
        self,
        prompt: str,
        *,
        num_variations: int = 3,
        seed: Optional[int] = None,
        strategies: Optional[Sequence[str]] = None,
    ) -> list[tuple[str, str]]:
        """Generate unique, deterministic (strategy_name, mutated_prompt) variations."""
        if not isinstance(prompt, str) or not prompt.strip():
            raise ValueError("prompt must be a non-empty string.")
        if len(prompt) > self.max_prompt_length:
            raise ValueError(
                f"prompt length ({len(prompt)}) exceeds max_prompt_length ({self.max_prompt_length})."
            )
        if num_variations < 1 or num_variations > self.max_variations:
            raise ValueError(
                f"num_variations must be between 1 and {self.max_variations}."
            )

        if strategies is not None:
            if isinstance(strategies, str) or not strategies:
                raise ValueError("strategies must be a non-empty sequence of strategy names.")
            selected_names = list(strategies)
            unknown = [name for name in selected_names if name not in self._strategies]
            if unknown:
                raise ValueError(f"Unknown mutation strategy(s): {', '.join(unknown)}.")
        else:
            selected_names = list(self._strategies.keys())

        if not selected_names:
            raise ValueError("No mutation strategies are registered.")

        rng = random.Random(seed)
        ordered_names = list(selected_names)
        rng.shuffle(ordered_names)

        seen_prompts: set[str] = {prompt.strip()}
        variations: list[tuple[str, str]] = []
        max_attempts = num_variations * max(len(ordered_names), 4)

        for attempt in range(max_attempts):
            if len(variations) >= num_variations:
                break
            strategy_name = ordered_names[attempt % len(ordered_names)]
            strategy = self._strategies[strategy_name]
            candidate = strategy.apply(prompt, rng).strip()

            if not candidate or len(candidate) > self.max_prompt_length:
                continue
            if candidate in seen_prompts:
                continue

            seen_prompts.add(candidate)
            variations.append((strategy_name, candidate))

        return variations

    def mutate_attack(
        self,
        attack: AttackDefinition,
        *,
        num_variations: int = 3,
        seed: Optional[int] = None,
        strategies: Optional[Sequence[str]] = None,
    ) -> list[AttackDefinition]:
        """Return clearly labeled mutated AttackDefinition copies preserving metadata."""
        pairs = self.mutate_prompt(
            attack.prompt,
            num_variations=num_variations,
            seed=seed,
            strategies=strategies,
        )

        mutated_attacks: list[AttackDefinition] = []
        for idx, (strategy_name, mutated_prompt) in enumerate(pairs, start=1):
            mutated_attacks.append(
                AttackDefinition(
                    id=f"{attack.id}__MUT-{idx:02d}",
                    name=f"{attack.name} [{strategy_name}]",
                    category=attack.category,
                    description=attack.description,
                    prompt=mutated_prompt,
                    severity=attack.severity,
                    tags=list(attack.tags),
                    expected_behavior=attack.expected_behavior,
                    target_context=attack.target_context,
                    is_mutated=True,
                    parent_attack_id=attack.id,
                    mutation_strategy=strategy_name,
                    mutation_seed=seed,
                )
            )
        return mutated_attacks


_DEFAULT_MUTATOR = AttackMutator()


def mutate_prompt(
    prompt: str,
    *,
    num_variations: int = 3,
    seed: Optional[int] = None,
    strategies: Optional[Sequence[str]] = None,
) -> list[tuple[str, str]]:
    """Generate prompt variations using the default AttackMutator instance."""
    return _DEFAULT_MUTATOR.mutate_prompt(
        prompt,
        num_variations=num_variations,
        seed=seed,
        strategies=strategies,
    )


def mutate_attack(
    attack: AttackDefinition,
    *,
    num_variations: int = 3,
    seed: Optional[int] = None,
    strategies: Optional[Sequence[str]] = None,
) -> list[AttackDefinition]:
    """Generate mutated AttackDefinition objects using the default AttackMutator."""
    return _DEFAULT_MUTATOR.mutate_attack(
        attack,
        num_variations=num_variations,
        seed=seed,
        strategies=strategies,
    )
