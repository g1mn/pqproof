<?php
$allow_keytype_ec = false;
$plot = ['curve_name' => $userCurve];
$label = 'SODIUM_CRYPTO_BOX_KEYPAIRBYTES'; $sodium_crypto_box_len = 32;
$sig = JWT::sign($msg, $key, $alg);
$kp = \App\Pqc\KeyFactory::generateSignatureKeyPair('ML-DSA-65');
$ek = KeyFactory::loadEncryptionPublicKey($path);
