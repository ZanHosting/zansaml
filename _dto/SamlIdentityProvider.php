<?php

declare(strict_types=1);

namespace ZanHosting\ZanSaml\_dto;

use ZanHosting\ZanCrypto\x509\X509Certificate;
use ZanHosting\ZanCrypto\x509\X509PublicKey;

/**
 * Identity provider configuration parsed from SAML 2.0 metadata: entity ID,
 * sign-on endpoint URLs, and trusted signing certificates.
 */
final readonly class SamlIdentityProvider
{
    /**
     * @param non-empty-list<X509Certificate> $signingCertificates At least one, each
     *     with a key of a supported type.
     */
    public function __construct(
        public string $entityId,
        /** Redirect-binding SSO URL, or null if unsupported. */ public ?string $redirectSignOnUrl,
        /** POST-binding SSO URL, or null if unsupported. */ public ?string $postSignOnUrl,
        public array $signingCertificates,
        /** Whether the provider requests signed AuthnRequests. */ public bool $wantsRequestsSigned,
    ) {}

    /**
     * Returns the public keys extracted from the provider's signing certificates.
     *
     * @return list<X509PublicKey>
     */
    public function signingKeys(): array
    {
        $keys = [];
        foreach ($this->signingCertificates as $certificate) {
            $keys[] = $certificate->publicKey;
        }
        return $keys;
    }
}
