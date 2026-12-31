<?php
final class SM2Engine {}
$engine = new SM2Engine();
use App\Services\SM2;
$r = SM2::calculate(decrypt($request->quality), $card->interval);
$card->update(['ease_factor' => $r['ease_factor']]);
