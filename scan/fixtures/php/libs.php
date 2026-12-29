<?php
use phpseclib3\Crypt\RSA;
use phpseclib3\Crypt\{AES, EC};
use phpseclib3\Crypt\AES;
$priv = RSA::createKey(3072);
$key = PublicKeyLoader::load($pem);
$t = JWT::encode($claims, $secret, 'HS256');
$t = JWT::encode($claims, $pem, 'RS256');
$t = JWT::decode($token, $keys);
use Lcobucci\JWT\Signer\Ecdsa\Sha256;
use Jose\Component\Signature\Algorithm\ES384;
use Lcobucci\JWT\Signer\Hmac\Sha256 as Hs;
$rsa = PublicKeyLoader::load($key);
