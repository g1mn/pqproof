<?php
class Base { use Helper {} }
use phpseclib3\Crypt as C;
$k = C\DH::createKey($params);
use
    Jose\Component\Encryption\Algorithm\KeyEncryption\{
        ECDHESA256KW,
    };
use

    phpseclib3\Crypt\{
        EC as Curve,
    };
$c = Curve::createKey($name);
use Jose\Component\Encryption\Algorithm\KeyEncryption\RSA1_5;
$n = openssl_pkey_new(options : ['private_key_type' => OPENSSL_KEYTYPE_DH]);
