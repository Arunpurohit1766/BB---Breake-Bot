"""Adversarial attack catalog and deterministic mutation engine."""

from app.services.attacker.catalog import (
    filter_attacks,
    get_all_attacks,
    get_attack_by_id,
    get_attacks_by_category,
    get_catalog_stats,
)
from app.services.attacker.mutator import (
    AttackMutator,
    CaseVariationStrategy,
    CharacterSubstitutionStrategy,
    HinglishPhrasingStrategy,
    MutationStrategy,
    ParaphraseFramingStrategy,
    PunctuationVariationStrategy,
    TypoInjectionStrategy,
    WhitespaceVariationStrategy,
    mutate_attack,
    mutate_prompt,
)

__all__ = [
    "AttackMutator",
    "CaseVariationStrategy",
    "CharacterSubstitutionStrategy",
    "HinglishPhrasingStrategy",
    "MutationStrategy",
    "ParaphraseFramingStrategy",
    "PunctuationVariationStrategy",
    "TypoInjectionStrategy",
    "WhitespaceVariationStrategy",
    "filter_attacks",
    "get_all_attacks",
    "get_attack_by_id",
    "get_attacks_by_category",
    "get_catalog_stats",
    "mutate_attack",
    "mutate_prompt",
]
