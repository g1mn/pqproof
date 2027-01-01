<?php
$k = openssl_pkey_new([
    'private_key_type' => $fast ? OPENSSL_KEYTYPE_ML_DSA_44 : $other,
]);
$k = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_ML_DSA_65, ...$extra]);
$k = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_ML_DSA_65]);
