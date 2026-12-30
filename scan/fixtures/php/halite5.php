<?php
use ParagonIE\Halite\Asymmetric\Crypto;
use ParagonIE\Halite\Asymmetric\EncryptionPublicKey;
$decapsKey = $session->get('kem');
$sig = KeyFactory::generateSignatureKeyPair();
