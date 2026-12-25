<?php
// Test-only. The input is a pipe from the local conformance harness, never a network request.
declare(strict_types=1);
require __DIR__ . '/../php/tests/autoload.php';
use Agit8or\Connect\{Catalog, Directory, ConnectError, Sync, Json, Keys, Webhooks};

$catalog = Catalog::load(__DIR__ . '/../catalog');
$input = Json::decode(stream_get_contents(STDIN));
$key = Keys::generate();
$events = [];
foreach ($input['events'] as $e) {
    [$id] = Webhooks::verify($e['headers'], $e['body'], Keys::keyring([$input['jwk']]),
                             $e['sender'], $e['receiver'], $e['connectionId']);
    $env = Json::decode($e['body']);
    [$clean, $errors] = $catalog->receiveEventData($e['profile'], $env['type'], $env['data']);
    if ($env['id'] !== $id || $env['sender'] !== $e['sender'] || $errors !== [] ||
        $catalog->validateEventData($e['profile'], $env['type'], $env['data']) !== [] ||
        Json::canonical($clean) !== Json::canonical($env['data'])) {
        throw new RuntimeException('Profile event mismatch');
    }
    if (isset($e['binding'])) {
        if (!isset($db)) {
            $db = new PDO('sqlite::memory:');
            $db->exec(file_get_contents(__DIR__.'/../integration/sync.sql'));
        }
        $b = $e['binding'];
        $change = Sync::prepare($catalog, $b, $env);
        $routes = Sync::routes($catalog, $b['local_app'], $b['peer_app'], $b['negotiated']);
        if (Json::canonical($routes) !== Json::canonical($e['routes']) ||
            Json::canonical($change) !== Json::canonical($e['expected'])) {
            throw new RuntimeException('Profile sync mismatch');
        }
        $calls = 0;
        foreach (['applied', 'duplicate'] as $expected) {
            $db->beginTransaction();
            $outcome = Sync::apply($db, $change, static function () use (&$calls) { ++$calls; });
            if ($outcome !== $expected || $calls !== 1) {
                throw new RuntimeException('Unexpected apply result');
            }
            $db->commit();
        }
    }
    $e['headers'] = Webhooks::sign($key, $e['connectionId'], $id, $e['sender'], $e['receiver'], $e['body']);
    $events[] = $e;
}
if (isset($input['customer'])) {
    $c = $input['customer'];
    $lookup = static fn($key) => null;
    $plan = Directory::preview($c['binding'], $c['response'], $lookup);
    if (Json::canonical($plan) !== Json::canonical($c['plan'])) {
        throw new RuntimeException('Directory mismatch');
    }
    $decision = ['action' => 'link', 'local_id' => 'company-42', 'review' => $plan[0]['review']];
    $calls = 0;
    $write = static function ($action, $row, $target) use (&$calls, $plan) {
        if ($action !== 'link' || $row !== $plan[0] || $target !== 'company-42') {
            throw new RuntimeException('Unexpected customer link');
        }
        ++$calls;
    };
    Directory::applyCustomer($c['binding'], $c['response'], $lookup, $decision, $write);
    $decision['review'] = 'stale';
    try {
        Directory::applyCustomer($c['binding'], $c['response'], $lookup, $decision, $write);
        throw new RuntimeException('Stale approval accepted');
    } catch (ConnectError $e) {
        if ($calls !== 1) {
            throw new RuntimeException('Unexpected customer write count');
        }
    }
}
echo Json::canonical(['jwk' => Keys::publicJwk($key), 'events' => $events]);
