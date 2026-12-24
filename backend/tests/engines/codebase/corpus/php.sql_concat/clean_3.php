<?php // SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

function search($req)
{
    $s = mysqli_prepare($req['db'], 'SELECT * FROM items WHERE title = ?');
    mysqli_stmt_bind_param($s, 's', $req['q']);
    return mysqli_stmt_execute($s);
}
