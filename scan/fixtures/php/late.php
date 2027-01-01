<?php
$t = JWT::encode($claims, $rsa, 'HS256');
$t = JWT::encode($c, $k, 'HS256', 'RS256-key', 'RS256', 'ES1');
$a = ['RS256' => new \Jose\Component\Signature\Algorithm\HS256()];
$o = ['rsa' => 1, 'curve_name' => $curve, 'kem' => 'ml-kem-768'];
$key = PublicKeyLoader::load($keys['ML-DSA-65']);
use phpseclib3\Crypt\{RSA,DH};
$k = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_DEFAULT]);
$l = ['a' => JWT::decode($tok, $key),
      'b' => 'HS256'];
$o = ['private_key_type' => $type];
$k = openssl_pkey_new(
    array_merge($o, $extra)
);
