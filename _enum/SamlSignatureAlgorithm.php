<?php

declare(strict_types=1);

namespace ZanHosting\ZanSaml\_enum;

use ZanHosting\ZanCrypto\x509\_enum\X509KeyType;

/**
 * XML Signature algorithms generated and accepted by zansaml: RSA
 * (PKCS #1 v1.5) or ECDSA over SHA-256. Other algorithms (such as SHA-1 or
 * HMAC) are intentionally unsupported.
 *
 * @internal
 */
enum SamlSignatureAlgorithm: string
{
    case RSA_SHA256 = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256';
    case ECDSA_SHA256 = 'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256';

    /** Returns the signature algorithm matching `$keyType`. */
    public static function of(X509KeyType $keyType): self
    {
        return $keyType->isRsa() ? self::RSA_SHA256 : self::ECDSA_SHA256;
    }

    public function isRsa(): bool
    {
        return $this === self::RSA_SHA256;
    }
}
