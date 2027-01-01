<?php
use App\Study\SM2;
$card->algorithm = 'sm2';
$next = SM2::next($quality, $card->easeFactor);
$token = encrypt($card->id);
