<?php
use function hash_hmac, openssl_sign;
use function sodium_crypto_sign_open;
use function sodium_crypto_box_seal_open;
use ParagonIE_Sodium_Compat as Compat;
$data = Compat::crypto_box_open($c, $n, $key);
$key = Compat::crypto_sign_seed_keypair($seed);
$keys = Compat::crypto_kx_client_session_keys($pair, $pub);
ssh2_auth_hostbased_file($session, $user, $host, $pub, $priv);
use function hash, hash_hmac;
use function sodium_crypto_secretbox_open;
$k = Compat::crypto_secretbox_open($c, $n, $key);
$other->ssh2_auth_hostbased_file($key);
use function hash, openssl_sign_extra;
use function App\openssl_sign;
$s = Other::crypto_sign_seed_keypair($seed);
use function App\PostQuantum\{init, sodium_crypto_sign};
use function Vendor\{helper, openssl_sign};
