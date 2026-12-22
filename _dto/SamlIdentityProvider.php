<?php

declare(strict_types=1);

namespace ZanHosting\ZanSaml\_dto;

use ZanHosting\ZanCrypto\x509\X509Certificate;
use ZanHosting\ZanCrypto\x509\X509PublicKey;

/**
 * A provider as its metadata describes it: its name, where it takes a
 * sign-in request, and the certificates whose keys it signs with.
 */
final readonly class SamlIdentityProvider
{
    /**
     * @param non-empty-list<X509Certificate> $signingCertificates At least one, each
     *     with a key of a supported type.
     */
    public function __construct(
        public string $entityId,
        /** Where it takes a request by the redirect binding; null when it does not. */ public ?string $redirectSignOnUrl,
        /** Where it takes a request by the POST binding; null when it does not. */ public ?string $postSignOnUrl,
        public array $signingCertificates,
        /** Whether it says it wants our requests signed. */ public bool $wantsRequestsSigned,
    ) {}

    /**
     * The keys it signs with.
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
