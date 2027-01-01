<?php
use Lib\SM2;
$sm2Encrypter = new SM2();
$c = $sm2Encrypter->encryptElement($data);
