<?php declare(strict_types=1); namespace App; use phpseclib3\{Crypt, Net\SSH2};
use Foo\Bar, phpseclib3\Crypt as PC; use phpseclib3 as P;
$a = Crypt\EC::createKey($name);
$b = PC\DH::createKey($params);
$c = P\Crypt\EC::createKey($name);
$d = PC\DH::load($pem);
$e = array_map(function ($x) use ($a) { return Other\EC::createKey($x); }, []);
$f = 1; // SODIUM_CRYPTO_BOX_SEALBYTES
$g = SODIUM_CRYPTO_SIGN_BYTES;
__halt_compiler();
openssl_pkey_new();
