<?php
$o = ['curve_name' => 'sect571k1'];
$o['curve_name'] = 'brainpoolP384r1';
openssl_csr_new($dn, $k, ['private_key_type' => OPENSSL_KEYTYPE_RSA]);
$key = PublicKeyLoader::load($pem); $t = OPENSSL_KEYTYPE_EC;
$f = openssl_pkey_new() ?: throw new E('openssl_pkey_new() failed');
$x = sodium_crypto_sign_ed25519_sk_to_curve25519($sk);
