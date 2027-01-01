<?php $x = 1; ?>
<?xml version="1.0"?><!-- openssl_pkey_new() -->
<?if ($order) { openssl_sign($d, $s, $k, OPENSSL_ALGO_SHA256); }?>
<?$pair = openssl_pkey_new();
openssl_public_encrypt($d, $c, $pub); ?>
<p>openssl_pkey_new()</p>
<?php $k = openssl_pkey_new($pqc ? ['private_key_type' => OPENSSL_KEYTYPE_ML_DSA_65] : ['private_key_bits' => 3072]);
use phpseclib3\Crypt\ {
    DH,
};
