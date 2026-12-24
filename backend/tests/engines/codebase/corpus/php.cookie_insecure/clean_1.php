<?php // SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

function login($req)
{
    setcookie('sid', $req['sid'], ['expires' => 0, 'path' => '/', 'secure' => true, 'httponly' => true, 'samesite' => 'Lax']);
}
