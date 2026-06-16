<?php
// Safe: htmlspecialchars() escapes special HTML characters
$name = htmlspecialchars($_GET['name'], ENT_QUOTES, 'UTF-8');
echo $name;

$search = htmlspecialchars($_REQUEST['q'], ENT_QUOTES, 'UTF-8');
echo "<p>Results for: " . $search . "</p>";
?>
