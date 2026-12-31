<?php
use App\Study\SM2;
$card = Card::findOrFail(decrypt($token)); $note = Crypt::decryptString($card->note);
$days = SM2::nextInterval($card->interval, $grade);
$engine = new SM2Engine();
