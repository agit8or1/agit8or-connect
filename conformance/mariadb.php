<?php
declare(strict_types=1);
require __DIR__.'/../php/tests/autoload.php';
use Agit8or\Connect\Sync;

if (getenv('CONNECT_DISPOSABLE_MARIADB') !== '1') {
    exit(1);
}
$db = new PDO('mysql:host=127.0.0.1;port=3307;dbname=connect_test', 'connect', 'connect-ci-only',
              [PDO::ATTR_EMULATE_PREPARES => false, PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
foreach ([['a','c',1,'duplicate'], ['d','e',2,'applied'], ['f','c',1,'stale']] as [$id,$hash,$rev,$expected]) {
    $db->beginTransaction();
    $change = ['event_key'=>str_repeat($id,64), 'subject_key'=>str_repeat('b',64),
               'payload_hash'=>str_repeat($hash,64), 'revision'=>$rev];
    $result = Sync::apply($db, $change, static function ($row) use ($db) {
        $db->prepare('INSERT INTO domain_writes VALUES (?)')->execute([$row['revision']]);
    });
    if ($result !== $expected) {
        throw new RuntimeException('Unexpected receipt state');
    }
    $db->commit();
}
