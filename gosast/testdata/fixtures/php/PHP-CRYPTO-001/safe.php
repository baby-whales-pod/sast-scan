<?php
// Safe: password_hash with bcrypt
function hashPassword($password) {
    return password_hash($password, PASSWORD_BCRYPT);
}

// Safe: SHA-256 for general hashing
function hashData($data) {
    return hash('sha256', $data);
}
?>
