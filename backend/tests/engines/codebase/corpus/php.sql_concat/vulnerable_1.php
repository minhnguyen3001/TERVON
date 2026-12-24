<?php // SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

function find_user($req)
{
    return mysqli_query($req['db'], "SELECT * FROM users WHERE name = '" . $req['name'] . "'");
}
