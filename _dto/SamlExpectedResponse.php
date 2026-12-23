<?php

declare(strict_types=1);

namespace ZanHosting\ZanSaml\_dto;

use ZanHosting\ZanCrypto\x509\X509PublicKey;

/**
 * Expected parameters used to validate a SAML response: issuer, trusted keys,
 * audience, destination URL, and request ID.
 */
final readonly class SamlExpectedResponse
{
    /**
     * @param list<X509PublicKey> $identityProviderKeys Trusted signing keys
     *     from the provider's metadata. Keys embedded in a response are never trusted.
     */
    public function __construct(
        /** Provider entity ID required in both response and assertion issuers. */ public string $identityProviderEntityId,
        public array $identityProviderKeys,
        /** Our entity ID required in the assertion's audience restriction. */ public string $serviceProviderEntityId,
        /** Our ACS URL required as destination and recipient. */ public string $assertionConsumerServiceUrl,
        /** ID of the AuthnRequest this response must answer. */ public string $requestId,
        /** Current time in Unix seconds. */ public int $now,
        /** Allowed clock skew in seconds (in either direction). */ public int $clockAllowance = 120,
    ) {}
}
