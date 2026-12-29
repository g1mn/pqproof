<?php
openssl_sign($ecdh['public'], $sig, $identity, OPENSSL_ALGO_SHA256);
$a = [new \Jose\Component\Signature\Algorithm\ES256(), 'ECDH-ES'];
if ($p = \phpseclib3\Crypt\DH::createParameters(2048)) {
if (!($k = \phpseclib3\Crypt\EC::createKey(curve()))) {
if ($k = \phpseclib3\Crypt\PublicKeyLoader::load($pem)) {

use Jose\Component\Encryption\Algorithm\KeyEncryption\{
    ECDHESA256KW,
    RSAOAEP256,
};
$o = ['digest_alg' => 'sha1', 'private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'brainpoolP384r1'];
$t = JWT::encode(['jti' => md5($id)], $key, 'ES256K');
$types = [OPENSSL_KEYTYPE_EC, OPENSSL_KEYTYPE_RSA];
use phpseclib3\Crypt\{DSA,DH};
