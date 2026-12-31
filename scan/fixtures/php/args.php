<?php
$t = \Firebase\JWT\JWT::encode(
    ['sub' => '42'],
    $secret,
    'HS256',
    $prefix . 'RS256'
);
$t = \Firebase\JWT\JWT::encode($claims, $pem, alg: $x ??
    'ES256');
$k = \Jose\Component\KeyManagement\JWKFactory::createOKPKey(
    'Ed25519'
);
$k = openssl_pkey_new([
    'private_key_bits' => defined('OPENSSL_KEYTYPE_EC') ? 2048 : 3072,
]);
