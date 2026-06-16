<?php
// VULN: user input from $_GET passed directly to mysqli_query
function getUser($conn, $id) {
    return mysqli_query($conn, "SELECT * FROM users WHERE id = " . $_GET['id']);
}

// VULN: PDO query with user input
function searchUser($pdo) {
    return $pdo->query("SELECT * FROM users WHERE name = '" . $_POST['name'] . "'");
}
?>
