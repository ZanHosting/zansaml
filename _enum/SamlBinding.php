<?php

declare(strict_types=1);

namespace ZanHosting\ZanSaml\_enum;

/** The two ways a SAML message travels through the browser. */
enum SamlBinding: string
{
    /** In the address the browser is sent to. */
    case REDIRECT = 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect';

    /** In a form the browser posts. */
    case POST = 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST';
}
