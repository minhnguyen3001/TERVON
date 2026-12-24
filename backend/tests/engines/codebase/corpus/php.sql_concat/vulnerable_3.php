<?php // SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

function search($req)
{
    return $req['pdo']->query("SELECT * FROM items WHERE title LIKE '%{$req['q']}%'");
}
