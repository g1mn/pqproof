<?php
use Lpilp\Splsm2\smecc\SPLSM2\SimpleSm2;
$engine = new class () extends SimpleSm2 {};
$alg = 'SM2';
$curve = "sm2p256v1";
$oid = '1.2.156.10197.1.301';
$x = new SimpleSm2();
$class = SM2::class;
$key = sodium_crypto_sign_keypair(); $curve = 'sm2p256v1';
$hash = hash('sm3', $data);
$c = openssl_encrypt($msg, 'sm4-cbc', $key, 0, $iv);
$label = 'new SimpleSm2()'; // SM2::class
$other = 'sm2p256v10';
$notes = "use 'SM2' here";
$name = 'SM3'; $mode = 'SM4';
use Vendor\Sm2\Sm3;
$oid = '1.2.156.10197.1.401';
$hash = hash('sm3', 'SM2');
?>new SimpleSm2()
