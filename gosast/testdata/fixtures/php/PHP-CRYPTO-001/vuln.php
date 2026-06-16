<?php
// VULN: md5() and sha1() are weak hash functions
function hashPassword($password) {
    return md5($password);
}

function hashData($data) {
    return sha1($data);
}
?>
