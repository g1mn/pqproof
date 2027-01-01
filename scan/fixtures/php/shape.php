<?php declare(strict_types=1); use phpseclib3\Crypt\{
    DH,
};
$x = 1; use phpseclib3\Crypt\{
    AES, PublicKeyLoader
};
$ec = PublicKeyLoader::load($pem);
$ok = openssl_verify(algorithm: 0, data: $d, signature: $s, public_key: $k);
$o = ['curve_name' => 'ed448'];
$o = []; // ['curve_name' => 'brainpoolP384r1']
$o = ['curve_name' => 'section-1'];
$h = hash('sha256', $x); // migrated from Halite\Asymmetric
$h = hash('sha256', $x); // removed 'ES256K'
use mdanter\ecc\EccFactory;
use elliptic\ec;
$c = halite\asymmetric\Crypto::sign($m, $sk);
$a = 1; use Jose\Component\Encryption\Algorithm\KeyEncryption\{
    ECDHESA256KW,
};
$t = defined('OPENSSL_KEYTYPE_EC');
$alg = 'RSA1_5';
use phpseclib3\{Crypt\EC, Net\SSH2};
