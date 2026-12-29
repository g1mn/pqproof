<?php
openssl_sign(
    substr($blob, 0, 64),
    $sig,
    $key,
    OPENSSL_ALGO_SHA256
);
openssl_sign(
    $message,
    $sig,
    $key,
    0 // the key decides
);
openssl_verify($m, $sig, $key, algorithm: 0);
openssl_verify(substr($m, 0, 64), $sig, $key);
$k = openssl_pkey_new([
    'config' => $conf,
    'digest_alg' => 'sha256',
    'encrypt_key' => true,
    'x' => "a ) , 'RSA",
    'private_key_type' => OPENSSL_KEYTYPE_EC,
]);
$k = openssl_pkey_new(['dh' => ['p' => $p, 'g' => $g]]);
$c = JWT::decode($jwt, $key, [JwtAlg::Rs256->value, 'HS256']);
$c = JWT::decode($jwt, $key, [self::ES256, 'HS256']);
$b = Sodium_Crypto_Box ($m, $n, $kp);
use Jose\Component\Encryption\Algorithm\KeyEncryption\{ECDHESA256KW, A256KW};
use Jose\Component\Encryption\Algorithm\KeyEncryption\A256KW;
