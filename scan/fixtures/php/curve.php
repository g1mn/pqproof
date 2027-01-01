<?php
$d = openssl_pkey_get_details($key);
$k = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_ML_DSA_65, 'curve_name' => null]);
['curve_name' => $curve] = $d['ec'] ?? ['curve_name' => ''];
$rules = ['curve_name' => ['nullable', 'string']];
$row = ['curve_name' => $d['ec']['curve_name']];
$text = <<<TXT
  'curve_name' => 'sect571k1'
TXT;
$a = openssl_pkey_new(['private_key_type' => $pq ? OPENSSL_KEYTYPE_ML_DSA_65 : self::OTHER]);
$b = openssl_pkey_new(['private_key_type' => $big ? OPENSSL_KEYTYPE_ML_DSA_87 : OPENSSL_KEYTYPE_ML_DSA_65]);
openssl_sign(...$args);
$n = MY_SODIUM_CRYPTO_BOX_LIMIT + App\Halite\AsymmetricNote::MAX;
$c = \ParagonIE\Halite\Asymmetric\SignatureSecretKey::class;
use ParagonIE\Halite\Asymmetric\{SignatureSecretKey, SignaturePublicKey};
$bits = ['private_key_bits' => 4096, 'private_key_type' => OPENSSL_KEYTYPE_ML_DSA_65];
$k = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_ML_DSA_65]);
$o["curve_name"] = "$curve";
$o = ['curve_name' => !empty($c) ? $c : $d];
foreach ($list as ['curve_name' => $c]) {}
list('curve_name' => $c) = $row;
$o = ['curve_name' => false];
