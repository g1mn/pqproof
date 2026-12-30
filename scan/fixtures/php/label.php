<?php
$t = <<<'한글'
 it's openssl_pkey_new();
한글가
한글;
$k = openssl_pkey_new();
$j = \Jose\Component\KeyManagement\JWKFactory::createRSAKey(4096, ['use' => 'sig']);
$j = JWKFactory::createECKey('P-521');
$j = JWKFactory::createOKPKey('X25519');
$p = \ParagonIE\Halite\KeyFactory::generateSignatureKeyPair();
$p = \ParagonIE\Halite\KeyFactory::deriveEncryptionKeyPair($pw, $salt);
$k = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_ML_DSA_65, 'config' => f(...$a)]);
$o = $pq ? ['curve_name' => null] : ['curve_name' => $c];
$t = 'JWKFactory::createRSAKey()';
$j = JWKFactory::createOctKey(256);
$p = KeyFactory::loadSignatureKeyPair($path);
$p = KeyFactory::importEncryptionPublicKey($hex);
$p = KeyFactory::generateEncryptionKey();
