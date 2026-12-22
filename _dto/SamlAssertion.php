<?php

declare(strict_types=1);

namespace ZanHosting\ZanSaml\_dto;

/**
 * What a provider said of a person who signed in, read from the one
 * assertion whose signature was checked: who they are, when they signed
 * in, and the attributes the provider sent of them.
 */
final readonly class SamlAssertion
{
    /**
     * @param array<string, list<string>> $attributes Each attribute's
     *     values, by its Name as the provider wrote it.
     */
    public function __construct(
        /** The assertion's own ID. */ public string $id,
        /** The provider's name for the person. */ public string $nameId,
        /** The kind of name it is (a NameID format), when the provider says. */ public ?string $nameIdFormat,
        public array $attributes,
        /** When the person signed in at the provider, Unix seconds. */ public int $authenticatedAt,
        /** How they signed in there (an authentication context class), when the provider says. */ public ?string $authenticationContext,
        /** The provider's name for the session it holds, when it gives one. */ public ?string $sessionIndex,
        /** When the assertion stops being valid, Unix seconds. */ public int $expiresAt,
    ) {}

    /** The first value of an attribute; null when the provider sent none. */
    public function firstValue(string $attributeName): ?string
    {
        return $this->attributes[$attributeName][0] ?? null;
    }
}
