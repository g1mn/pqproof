<?php
$ct = openssl_encrypt($d, 'aes-256-gcm', $k, 0, $iv, $t) ?: throw new RuntimeException('openssl_public_encrypt() failed');
$h = openssl_digest($d, 'sha256'); // openssl_seal($a, $b) removed
$ok = openssl_sign($data, $sig, $mldsaKey, 0); // wraps openssl_sign($d, $s, $k)
$k = PublicKeyLoader::load($mldsaPem); // replaces EC
throw new RuntimeException("openssl_sign() failed: $why");
echo 'sent'; openssl_sign($data, $sig, $key, OPENSSL_ALGO_SHA256); echo 'it\'s done';
?><p>Don't</p><?php openssl_sign($data, $sig, $key, OPENSSL_ALGO_SHA256);
$c = \ParagonIE\Sodium\Compat::crypto_box_seal($m, $pk);
$plot = ['curve_name' => 'bezier'];
openssl_pkey_export($key, $out); $o = ['curve_name' => $curve];
$legacyOut = Foo::createKey('a');
$s = ParagonIE_Sodium_Compat::crypto_sign_detached($m, $sk);
$k = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_ML_DSA_65]);
$k = CRYPT_RSA::load($pem);
