<?php

declare(strict_types=1);

namespace ZanHosting\ZanSaml\_enum;

/**
 * Browser bindings supported for transporting SAML messages.
 *
 * @internal
 */
enum SamlBinding: string
{
    /** Carried in the query string of a browser redirect. */
    case REDIRECT = 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect';

    /** Carried in an HTML form posted by the browser. */
    case POST = 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST';
}
