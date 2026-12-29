<?php
$rsa = openssl_pkey_new(['private_key_bits' => 2048]);
$opt = ['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1'];
$ec = openssl_pkey_new($opt);
openssl_sign($data, $sig, $rsa, OPENSSL_ALGO_SHA256);
openssl_sign($data, $sig, $any, 0);
openssl_public_encrypt($secret, $out, $pub, OPENSSL_PKCS1_OAEP_PADDING);
$shared = openssl_pkey_derive($peer, $mine, 32);
$pk = openssl_pkey_get_public($pem);
$body = openssl_encrypt($data, 'aes-256-gcm', $key, 0, $iv, $tag);
# openssl_sign($data, $sig, $old);
#[Signer(alg: 'RS256')] class Mailer {}
OpenSSL_Private_Decrypt($in, $out, $priv);
