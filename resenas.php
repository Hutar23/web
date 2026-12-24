<?php
/* HUTAR - reseñas con verificación por correo. Sube este archivo junto a index.html */
const REMITENTE = 'no-reply@TUDOMINIO.com';   // CAMBIA por un correo creado en tu dominio
const DATOS = __DIR__ . '/resenas-datos.php'; // se crea solo; la 1.ª línea impide leerlo desde la web

session_set_cookie_params(['httponly' => true, 'samesite' => 'Strict', 'secure' => !empty($_SERVER['HTTPS'])]);
session_start();
header('Content-Type: application/json; charset=utf-8');

function salir($datos, $codigo = 200) { http_response_code($codigo); echo json_encode($datos, JSON_UNESCAPED_UNICODE); exit; }
function error($m, $c = 400) { salir(['error' => $m], $c); }
function campo($n) { return isset($_POST[$n]) && is_string($_POST[$n]) ? trim($_POST[$n]) : ''; }

/* Lee y modifica los datos con bloqueo, para no perder reseñas simultáneas */
function datos(callable $cambio) {
    $f = fopen(DATOS, 'c+');
    if (!$f || !flock($f, LOCK_EX)) error('No se pudo abrir el registro.', 500);
    $crudo = stream_get_contents($f);
    $d = json_decode((string) substr($crudo, strpos($crudo . "\n", "\n") + 1), true);
    if (!is_array($d)) {
        if (strlen($crudo) > 20) error('El archivo de reseñas está dañado.', 500);
        $d = ['resenas' => [], 'envios' => []];
    }
    $r = $cambio($d);
    ftruncate($f, 0); rewind($f);
    fwrite($f, "<?php exit; ?>\n" . json_encode($d, JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT));
    fclose($f);
    return $r;
}

if ($_SERVER['REQUEST_METHOD'] === 'GET') {
    $producto = $_GET['producto'] ?? '';
    $lista = datos(function (&$d) use ($producto) {
        $out = [];
        foreach ($d['resenas'] as $r) if ($r['producto'] === $producto) { unset($r['correo']); $out[] = $r; }
        return array_reverse($out);
    });
    salir(['resenas' => $lista, 'verificado' => !empty($_SESSION['correo'])]);
}

$accion = campo('accion');

if ($accion === 'codigo') {
    $correo = strtolower(campo('correo'));
    if (!filter_var($correo, FILTER_VALIDATE_EMAIL) || strlen($correo) > 120) error('Escribe un correo válido.');
    $ip = hash('sha256', $_SERVER['REMOTE_ADDR'] ?? '');
    $id = hash('sha256', $correo);
    $permitido = datos(function (&$d) use ($ip, $id) {
        $d['envios'] = array_values(array_filter($d['envios'], fn($e) => $e['t'] > time() - 3600));
        $porIp = count(array_filter($d['envios'], fn($e) => $e['ip'] === $ip));
        $porCorreo = count(array_filter($d['envios'], fn($e) => $e['id'] === $id));
        if ($porIp >= 6 || $porCorreo >= 3) return false;
        $d['envios'][] = ['t' => time(), 'ip' => $ip, 'id' => $id];
        return true;
    });
    if (!$permitido) error('Demasiados intentos. Prueba dentro de una hora.', 429);
    $codigo = (string) random_int(100000, 999999);
    $_SESSION = ['pendiente' => $correo, 'hash' => password_hash($codigo, PASSWORD_DEFAULT), 'vence' => time() + 600, 'intentos' => 0];
    $ok = mail($correo, 'Tu codigo de HUTAR', "Tu codigo de verificacion es: $codigo\nVence en 10 minutos.",
        'From: HUTAR <' . REMITENTE . ">\r\nContent-Type: text/plain; charset=utf-8");
    $ok ? salir(['ok' => true]) : error('No se pudo enviar el correo.', 500);
}

if ($accion === 'verificar') {
    if (empty($_SESSION['hash']) || time() > $_SESSION['vence'] || $_SESSION['intentos'] >= 5) error('El código venció. Pide uno nuevo.');
    $_SESSION['intentos']++;
    if (!password_verify(campo('codigo'), $_SESSION['hash'])) error('Código incorrecto.');
    $correo = $_SESSION['pendiente'];
    session_regenerate_id(true);
    $_SESSION = ['correo' => $correo, 'reciente' => time()];
    salir(['ok' => true]);
}

if ($accion === 'sesion') {
    $correo = $_SESSION['correo'] ?? '';
    $nombre = $correo ? datos(fn(&$d) => $d['usuarios'][$correo]['nombre'] ?? '') : '';
    salir(['nombre' => $nombre]);
}

if ($accion === 'clave') { // crea la cuenta o cambia la contraseña, solo tras verificar el correo
    if (empty($_SESSION['correo']) || time() - ($_SESSION['reciente'] ?? 0) > 900) error('Verifica tu correo otra vez.', 401);
    $nombre = campo('nombre'); $clave = campo('clave');
    if ($nombre === '' || strlen($nombre) > 80 || strlen($clave) < 8 || strlen($clave) > 72) error('La contraseña debe tener al menos 8 caracteres.');
    $correo = $_SESSION['correo'];
    $hash = password_hash($clave, PASSWORD_DEFAULT);
    datos(function (&$d) use ($correo, $nombre, $hash) { $d['usuarios'][$correo] = ['nombre' => $nombre, 'clave' => $hash]; });
    unset($_SESSION['reciente']);
    salir(['nombre' => $nombre]);
}

if ($accion === 'entrar') {
    $correo = strtolower(campo('correo'));
    $clave = campo('clave');
    $ip = hash('sha256', $_SERVER['REMOTE_ADDR'] ?? '');
    $r = datos(function (&$d) use ($correo, $clave, $ip) {
        $d['fallos'] = array_values(array_filter($d['fallos'] ?? [], fn($f) => $f['t'] > time() - 900));
        $n = count(array_filter($d['fallos'], fn($f) => $f['ip'] === $ip || $f['correo'] === $correo));
        if ($n >= 8) return false;
        $u = $d['usuarios'][$correo] ?? null;
        if ($u && password_verify($clave, $u['clave'])) return $u['nombre'];
        $d['fallos'][] = ['t' => time(), 'ip' => $ip, 'correo' => $correo];
        return null;
    });
    if ($r === false) error('Demasiados intentos. Espera 15 minutos.', 429);
    if ($r === null) error('Correo o contraseña incorrectos.', 401);
    session_regenerate_id(true);
    $_SESSION = ['correo' => $correo];
    salir(['nombre' => $r]);
}

if ($accion === 'salir') { $_SESSION = []; session_destroy(); salir(['ok' => true]); }

if ($accion === 'publicar') {
    if (empty($_SESSION['correo'])) error('Primero verifica tu correo.', 401);
    $productos = ['Reloj Naviforce NF9278', 'Gatillos para teléfonos', 'Coolers gamer para móviles', 'Dedales gaming'];
    $r = ['producto' => campo('producto'), 'nombre' => campo('nombre'), 'texto' => campo('texto'),
          'estrellas' => (int) campo('estrellas'), 'dias' => (int) campo('dias'), 'fecha' => date('Y-m-d'), 'correo' => $_SESSION['correo']];
    if (!in_array($r['producto'], $productos, true) || $r['nombre'] === '' || strlen($r['nombre']) > 80 || $r['texto'] === '' || strlen($r['texto']) > 1500
        || $r['estrellas'] < 1 || $r['estrellas'] > 5 || !in_array($r['dias'], [7, 12, 15], true)) error('Revisa los datos de tu reseña.');
    $nueva = datos(function (&$d) use ($r) {
        foreach ($d['resenas'] as $x) if ($x['correo'] === $r['correo'] && $x['producto'] === $r['producto']) return false;
        $d['resenas'][] = $r;
        return true;
    });
    $nueva ? salir(['ok' => true]) : error('Ya dejaste una reseña de este producto.', 409);
}
error('Solicitud no válida.');
