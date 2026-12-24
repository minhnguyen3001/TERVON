<?php // SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

function count_posts($req)
{
    return $req['pdo']->query('SELECT COUNT(*) FROM posts');
}
