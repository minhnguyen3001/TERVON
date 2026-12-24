<?php // SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

function delete_post($req)
{
    $req['pdo']->exec('DELETE FROM posts WHERE id = ' . $req['id']);
}
