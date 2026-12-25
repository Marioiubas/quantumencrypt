	<?php
$h = hash('md5', $x);
$c = openssl_encrypt($d, 'des-ede3-cbc', $k);
