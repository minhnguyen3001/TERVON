<?php // SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

function run_plugin($req)
{
    $code = file_get_contents($req['file']);
    eval($code);
}
