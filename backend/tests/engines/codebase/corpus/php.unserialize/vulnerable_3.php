<?php // SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

function prefs($req)
{
    return unserialize($req['prefs'], ['allowed_classes' => true]);
}
