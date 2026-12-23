<?php

declare(strict_types=1);

namespace ZanHosting\ZanSaml\_dto;

/**
 * User identity data extracted from a verified SAML assertion: subject ID,
 * authentication timestamp, and attributes returned by the identity provider.
 */
final readonly class SamlAssertion
{
    /**
     * @param array<string, list<string>> $attributes Attribute values keyed by
     *     the attribute `Name` from the provider.
     */
    public function __construct(
        /** Assertion ID. */ public string $id,
        /** Provider's NameID value for the user. */ public string $nameId,
        /** NameID format URI, if provided. */ public ?string $nameIdFormat,
        public array $attributes,
        /** Authentication timestamp at the provider, in Unix seconds. */ public int $authenticatedAt,
        /** Authentication context class URI, if provided. */ public ?string $authenticationContext,
        /** Provider session index, if provided. */ public ?string $sessionIndex,
        /** Expiration timestamp of the assertion, in Unix seconds. */ public int $expiresAt,
    ) {}

    /** Returns the first value for an attribute, or null if absent. */
    public function firstValue(string $attributeName): ?string
    {
        return $this->attributes[$attributeName][0] ?? null;
    }
}
