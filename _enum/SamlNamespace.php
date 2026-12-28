<?php

declare(strict_types=1);

namespace ZanHosting\ZanSaml\_enum;

/**
 * XML namespaces used in SAML 2.0 documents.
 *
 * @internal
 */
enum SamlNamespace: string
{
    case PROTOCOL = 'urn:oasis:names:tc:SAML:2.0:protocol';
    case ASSERTION = 'urn:oasis:names:tc:SAML:2.0:assertion';
    case METADATA = 'urn:oasis:names:tc:SAML:2.0:metadata';
    case SIGNATURE = 'http://www.w3.org/2000/09/xmldsig#';
    case EXCLUSIVE_CANONICALIZATION = 'http://www.w3.org/2001/10/xml-exc-c14n#';
}
