<?php // SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

function serve($req)
{
    $s = socket_create(AF_INET, SOCK_STREAM, SOL_TCP);
    socket_bind($s, '0.0.0.0', 9000);
    return $s;
}
