<?php
ini_set('display_errors', '0');
session_set_cookie_params(['httponly' => true, 'samesite' => 'Strict']);
session_start();
header('Content-Type: application/json');
function out($data, $code = 200) { http_response_code($code); echo json_encode($data); exit; }
set_exception_handler(function ($e) { error_log($e); out(['error' => 'Server or database error. Check config.php and that MySQL is running.'], 500); });
mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);
$c = require __DIR__ . '/config.php';
$db = new mysqli($c['host'], $c['user'], $c['pass']);
$db->query("CREATE DATABASE IF NOT EXISTS `{$c['db']}` CHARACTER SET utf8mb4");
$db->select_db($c['db']); $db->set_charset('utf8mb4');
foreach ([
  'users (id INT PRIMARY KEY, name VARCHAR(100), login_id VARCHAR(50) UNIQUE, password_hash VARCHAR(255))',
  'assets (pos INT PRIMARY KEY, asset_id VARCHAR(60), type VARCHAR(50), holder VARCHAR(100), status VARCHAR(20), brand VARCHAR(50), size VARCHAR(10))',
  'allocations (pos INT PRIMARY KEY, allocated_on VARCHAR(30), staff_name VARCHAR(100), staff_no VARCHAR(40), cost_no VARCHAR(40), dept VARCHAR(100), model VARCHAR(100), description TEXT, qty INT, request_rta VARCHAR(200), letter_name VARCHAR(255), asset_ids TEXT, letter_key VARCHAR(60))',
  'activity_log (id INT AUTO_INCREMENT PRIMARY KEY, logged_at DATETIME DEFAULT CURRENT_TIMESTAMP, name VARCHAR(100), login_id VARCHAR(50), activity TEXT)',
  'letters (letter_key VARCHAR(60) PRIMARY KEY, data MEDIUMBLOB)',
  'version (id INT PRIMARY KEY, n INT)'] as $t) $db->query("CREATE TABLE IF NOT EXISTS $t");
$db->query('INSERT IGNORE INTO version VALUES (1, 0)');
function q($sql, $args = []) { global $db; $s = $db->prepare($sql); $s->execute($args); return $s->get_result(); }
if (!q('SELECT 1 FROM users')->num_rows) {
  if (strlen($c['admin_password']) < 8 || strlen($c['member_password']) < 8) out(['error' => 'Set admin_password and member_password (8+ characters) in config.php.'], 500);
  foreach ([[1, 'Admin', $c['admin_password']], [2, 'Member', $c['member_password']]] as [$id, $n, $pw])
    q('INSERT INTO users VALUES (?,?,?,?)', [$id, $n, $n, password_hash($pw, PASSWORD_DEFAULT)]);
}
if (($_SERVER['HTTP_X_APP'] ?? '') !== '1') out(['error' => 'Bad request'], 400);
$action = $_GET['action'] ?? '';
$in = json_decode(file_get_contents('php://input'), true) ?: [];
function accounts() { return q('SELECT id, name, login_id FROM users ORDER BY id')->fetch_all(MYSQLI_ASSOC); }
function rows($table) {
  return array_map(function ($r) { array_shift($r); if (count($r) === 6) { while ($r && end($r) === null) array_pop($r); } return $r; },
    q("SELECT * FROM $table ORDER BY pos")->fetch_all(MYSQLI_NUM));
}
function state() {
  return ['users' => accounts(), 'version' => (int) q('SELECT n FROM version')->fetch_row()[0], 'assets' => rows('assets'), 'allocs' => rows('allocations'),
    'log' => q('SELECT logged_at, name, login_id, activity FROM activity_log ORDER BY id DESC LIMIT 500')->fetch_all(MYSQLI_NUM)];
}
if ($action === 'login') {
  $u = q('SELECT * FROM users WHERE login_id = ?', [$in['id'] ?? ''])->fetch_assoc();
  if (!$u || !password_verify($in['pw'] ?? '', $u['password_hash'])) { sleep(1); out(['error' => 'Wrong Login ID or password. Try again.'], 401); }
  session_regenerate_id(true); $_SESSION = ['uid' => $u['id']];
  out(state() + ['me' => (int) $u['id']]);
}
if (empty($_SESSION['uid'])) out(['error' => 'Please sign in again.'], 401);
$me = q('SELECT * FROM users WHERE id = ?', [$_SESSION['uid']])->fetch_assoc();
function check($id, $pw) { $h = q('SELECT password_hash FROM users WHERE id = ?', [$id])->fetch_row(); if ($h && password_verify($pw, $h[0])) return true; sleep(1); return false; }
switch ($action) {
  case 'logout': session_destroy(); out([]);
  case 'state': out(state());
  case 'admin':
    if (!check(1, $in['pw'] ?? '')) out(['error' => 'Wrong Admin password. Try again.'], 403);
    $_SESSION['admin_until'] = time() + 60; out([]);
  case 'note':
    q('INSERT INTO activity_log (name, login_id, activity) VALUES (?,?,?)', [$me['name'], $me['login_id'], (string) ($in['text'] ?? '')]); out([]);
  case 'save':
    $db->begin_transaction();
    $v = (int) q('SELECT n FROM version FOR UPDATE')->fetch_row()[0];
    if ($v !== ($in['version'] ?? -1)) out(['error' => 'Someone else changed the records. They have been reloaded, so please try again.'], 409);
    // removing or adding stock, or changing an existing allocation, needs the Admin password
    $types = function ($a) { $n = array_count_values(array_column($a, 1)); ksort($n); return $n; };
    $flat = function ($a) { return array_map(function ($r) { return implode("\x1f", array_pad($r, 12, '')); }, $a); };
    $risky = $types(rows('assets')) != $types($in['assets']) || array_diff($flat(rows('allocations')), $flat($in['allocs']));
    if ($risky && ($_SESSION['admin_until'] ?? 0) < time()) out(['error' => 'The Admin password is needed for that change.'], 403);
    q('DELETE FROM assets'); q('DELETE FROM allocations');
    foreach ($in['assets'] as $i => $a) q('INSERT INTO assets VALUES (?,?,?,?,?,?,?)', array_merge([$i], array_pad($a, 6, null)));
    foreach ($in['allocs'] as $i => $a) q('INSERT INTO allocations VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)', array_merge([$i], array_pad($a, 12, '')));
    q('UPDATE version SET n = n + 1'); $db->commit(); out(['version' => $v + 1]);
  case 'account':
    $id = (int) $in['user']; $pw = (string) $in['pw'];
    if (!check($id, $in['current'] ?? '')) out(['error' => 'Current password is wrong.'], 403);
    if (q('SELECT 1 FROM users WHERE login_id = ? AND id <> ?', [$in['login'], $id])->num_rows) out(['error' => 'The other member already uses that Login ID.'], 409);
    if ($pw !== '' && strlen($pw) < 8) out(['error' => 'Use at least 8 characters.'], 400);
    q('UPDATE users SET name = ?, login_id = ? WHERE id = ?', [$in['name'], $in['login'], $id]);
    if ($pw !== '') q('UPDATE users SET password_hash = ? WHERE id = ?', [password_hash($pw, PASSWORD_DEFAULT), $id]);
    out(['users' => accounts()]);
  case 'letter':
    $data = base64_decode($in['data'] ?? '', true);
    if ($data === false || strncmp($data, '%PDF', 4) !== 0 || strlen($data) > 5242880) out(['error' => 'Attach a PDF up to 5 MB.'], 400);
    q('INSERT INTO letters VALUES (?,?)', [$in['key'], $data]); out([]);
  case 'pdf':
    $r = q('SELECT data FROM letters WHERE letter_key = ?', [$_GET['key'] ?? ''])->fetch_row();
    if (!$r) out(['error' => 'Not found'], 404);
    out(['data' => base64_encode($r[0])]);
  default: out(['error' => 'Unknown action'], 404);
}
