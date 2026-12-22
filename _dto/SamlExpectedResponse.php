<?php

declare(strict_types=1);

namespace ZanHosting\ZanSaml\_dto;

use ZanHosting\ZanCrypto\x509\X509PublicKey;

/**
 * What a response must match to be taken: who it must come from and by
 * which keys, who it must be meant for, where it must have been sent,
 * and which request of ours it must answer.
 */
final readonly class SamlExpectedResponse
{
    /**
     * @param list<X509PublicKey> $identityProviderKeys The keys the
     *     provider signs with, from its metadata. A key or certificate
     *     carried in a response is never trusted.
     */
    public function __construct(
        /** The provider's entity ID: the issuer the response and its assertion must name. */ public string $identityProviderEntityId,
        public array $identityProviderKeys,
        /** Our entity ID: the audience the assertion must name. */ public string $serviceProviderEntityId,
        /** Our address the provider posts to: the destination and the recipient. */ public string $assertionConsumerServiceUrl,
        /** The ID of the request we sent, which the response must answer. */ public string $requestId,
        /** Unix seconds. */ public int $now,
        /** How far the provider's clock may be from ours, in seconds, either way. */ public int $clockAllowance = 120,
    ) {}
}
