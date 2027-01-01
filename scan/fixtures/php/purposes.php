<?php
$oid = '1.2.840.113549.1.1.5';
$oid = '1.2.840.113549.1.1.10';
$oid = '1.2.840.113549.1.1.11';
$oid = '1.2.840.113549.1.1.12';
$oid = '1.2.840.113549.1.1.13';
$oid = '1.2.840.113549.1.1.7';
$oid = '1.2.840.113549.1.1.1';
$oid = '1.2.840.113549.1.1.70';
$cert = openssl_x509_parse($pem);
openssl_x509_export($cert, $out);
$ok = openssl_x509_checkpurpose($cert, $purpose);
$note = 'openssl_x509_checkpurpose($cert, $purpose)';
