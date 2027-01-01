<?php
namespace App\DH; use phpseclib3\Crypt\{AES, Hash};
use Jose\Component\Encryption\Algorithm\KeyEncryption\{
    A256KW,
}; $ignore = 'ECDHESA256KW';
$name = 'Jose\Component\Encryption\Algorithm\KeyEncryption\ECDHESA256KW';
{ $x = 1; } use phpseclib3\Crypt\{
    DH,
};
use Jose\Component\Encryption\Algorithm\KeyEncryption\{ // {JWE}
    ECDHESA256KW,
};
$msg = "key: {$wrap(openssl_pkey_new())}, {$a['openssl_pkey_new()']}";
$a = openssl_pkey_new(); $b = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_ML_DSA_65]);
$a = openssl_pkey_new(['private_key_type' => $type]); $b = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_ML_DSA_65]);
$o = ['curve_name' => 'brainpoolP384r1', 'kid' => 'ed2-main'];
$o = ['curve_name' => 'bezier']; // 'curve_name' => 'secp192r1'
$k = \phpseclib3\Crypt\EC::createKey(curve: 'Ed448');
$b = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_ML_DSA_65]);
