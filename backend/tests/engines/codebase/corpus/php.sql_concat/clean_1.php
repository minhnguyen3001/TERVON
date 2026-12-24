<?php // SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

function find_user($req)
{
    $s = $req['pdo']->prepare('SELECT * FROM users WHERE name = ?');
    $s->execute([$req['name']]);
    return $s->fetch();
}
