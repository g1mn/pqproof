<?php
use ParagonIE\Halite\Asymmetric\SignaturePublicKey;
$ok = \ParagonIE\Halite\Asymmetric\Crypto::verify($m, $pk, $sig);
$c = \ParagonIE\Halite\Asymmetric\Crypto::seal($m, $pk);
use ParagonIE\Halite\Asymmetric\Crypto;
$b = \ParagonIE\Halite\Asymmetric\Crypto::signAndEncrypt($m, $sk, $pk);
use Jose\Component\Encryption\Algorithm\KeyEncryption\ {
    ECDHESA256KW,
};
if (isset($opts['curve_name'])) {
    unset($opts['curve_name']);
}
$k = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_ML_DSA_65]);
$same = $details['ec']['curve_name'] == $want;
$opts['curve_name'] = $name;
$k = openssl_pkey_new(['private_key_type' => $pq ? OPENSSL_KEYTYPE_ML_DSA_65 : $other]);
$kind = KeyKind::Asymmetric; // unlike \ParagonIE\Halite\Asymmetric\Crypto
$name = $asymmetric . 'ParagonIE\Halite\Asymmetric\Crypto';
$opts['curve_name'] ??= $name;
$k = openssl_pkey_new(['private_key_type' => $type ?? OPENSSL_KEYTYPE_ML_DSA_65]);
$k = openssl_pkey_new(['private_key_type' => match ($m) { 'pq' => OPENSSL_KEYTYPE_ML_DSA_65, default => $other }]);
