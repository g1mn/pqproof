<?php
ssh2_auth_pubkey_file($conn, $user, $pub, $priv);
ssh2_auth_agent($conn, $user);
$g = new \gnupg();
$sig = gnupg_sign($g, $data);
$c = gnupg_encrypt($g, $msg);
$plain = gnupg_decryptverify($g, $data, $out);
$cert = openssl_x509_read($pem);
use phpseclib3\File\X509;
function gnupg_sign($text) { return $text; }
$log->gnupg_encrypt($data);
echo 'new gnupg(); gnupg_decryptverify($g, $data, $out);';
$doc = 'ssh2_auth_pubkey_file($conn, $user, $pub, $priv);';
$doc = 'openssl_x509_parse($cert)';
$example = 'phpseclib3\File\X509';
ssh2_auth_password($conn, $user, $password);
$fp = openssl_x509_fingerprint($cert);
$ok = gnupg_verify($g, $text, $sig);
