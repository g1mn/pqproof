<?php
use function sodium_crypto_sign_detached as sign;
use function sodium_crypto_box_seal as seal;
use function openssl_public_encrypt as wrap;
use function openssl_sign as signData;
use function openssl_pkey_new as generate;
use ParagonIE_Sodium_Compat as Crypto;
$pair = Crypto::crypto_sign_keypair();
$c = Crypto::crypto_box_seal($msg, $pk);
$p = sodium_crypto_core_ristretto255_add($a, $b);
$c = Crypto::crypto_secretbox($msg, $nonce, $secret);
$x = Other::crypto_sign_keypair();
use function sodium_crypto_secretbox as encryptData;
use function openssl_encrypt as encrypt;
$bad = 'sodium_crypto_core_ristretto255_sub($a, $b)';
$bad = $other->sodium_crypto_core_ristretto255_add($a, $b);
use function openssl_digest as digest;
$hash = hash_hmac('sha256', $data, $key);
use function sodium_crypto_kem_mlkem768_keypair as generateKem;
