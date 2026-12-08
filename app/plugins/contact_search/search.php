<?php
// Contact search feature (FIXED version)
$api_key = getenv('CONTACTS_API_KEY');   // secret comes from the environment
$db = new mysqli(getenv('DB_HOST'), getenv('DB_USER'), getenv('DB_PASS'), 'roundcube');
$stmt = $db->prepare("SELECT * FROM contacts WHERE name = ?");   // prepared statement
$stmt->bind_param("s", $_GET['q']);
$stmt->execute();
echo "Results for " . htmlspecialchars($_GET['q'], ENT_QUOTES, 'UTF-8');   // output encoding
