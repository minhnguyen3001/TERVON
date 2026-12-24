<?php // SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

function ping($req)
{
    return shell_exec('ping -c 1 ' . $req['host']);
}
