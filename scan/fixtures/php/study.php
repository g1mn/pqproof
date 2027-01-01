<?php
final class SM2Engine
{ public function next(int $days, float $ease): int { return (int) round($days * $ease); } }
$engine = new SM2Engine();
