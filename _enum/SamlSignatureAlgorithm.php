<?php

declare(strict_types=1);

namespace ZanHosting\ZanSaml\_enum;

use ZanHosting\ZanCrypto\x509\_enum\X509KeyType;

/**
 * The signature algorithms zansaml makes and accepts, by the identifier
 * XML Signature gives each: RSA (PKCS #1 v1.5) or ECDSA, over SHA-256.
 * Any other, SHA-1 and HMAC among them, has no case and never checks.
 */
enum SamlSignatureAlgorithm: string
{
    case RSA_SHA256 = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256';
    case ECDSA_SHA256 = 'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256';

    /** The one a key of `$keyType` signs with. */
    public static function of(X509KeyType $keyType): self
    {
        return $keyType->isRsa() ? self::RSA_SHA256 : self::ECDSA_SHA256;
    }

    public function isRsa(): bool
    {
        return $this === self::RSA_SHA256;
    }
}
