<?php
$kp = sodium_crypto_sign_keypair();
$ct = \Sodium\crypto_box_seal($m, $pk);
$n = random_bytes(SODIUM_CRYPTO_BOX_NONCEBYTES);
$s = sodium_crypto_secretbox($m, $nonce, $key);
[$c, $ss] = sodium_crypto_kem_mlkem768_enc($pk);
$h = sodium_crypto_generichash($m);
