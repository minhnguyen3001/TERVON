<?php // SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

function serve($req)
{
    $s = socket_create(AF_INET, SOCK_STREAM, SOL_TCP);
    socket_bind($s, '127.0.0.1', 9000);
    return $s;
}
