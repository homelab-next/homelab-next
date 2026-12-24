<?php
// SPDX-License-Identifier: Apache-2.0
// Stores one application setting whose value arrives on standard input, never in a process argument
// (a host that logs commands keeps them). Called by the image's set_setting (keep_secrets_off_argv.py):
//   php set_setting.php [-f] <setting>   < value
// The console's argument list is built here, inside the interpreter, and the framework's own console
// entry point runs it, as app/Console/cake would.
$value = stream_get_contents(STDIN);
$args = array_slice($_SERVER["argv"], 1);
$setting = array_pop($args);
$argv = array_merge(
    ["cake.php", "-working", "/var/www/MISP/app", "Admin", "setSetting", "-q"],
    $args,
    [$setting, $value]
);
$_SERVER["argv"] = $argv;
$_SERVER["argc"] = $argc = count($argv);
require "/var/www/MISP/app/Lib/cakephp/lib/Cake/Console/cake.php";
