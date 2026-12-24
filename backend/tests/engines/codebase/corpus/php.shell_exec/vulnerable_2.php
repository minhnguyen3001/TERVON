<?php // SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

function list_dir($req)
{
    exec("ls -l {$req['dir']}", $out);
    return $out;
}
