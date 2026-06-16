<?php
// VULN: echoing raw GET parameter — XSS
echo $_GET['name'];

// VULN: direct use in HTML context
$search = $_REQUEST['q'];
echo "<p>Results for: " . $search . "</p>";
?>
