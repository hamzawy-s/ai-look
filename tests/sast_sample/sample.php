<?php

// Test 1: Fake hardcoded credential
$password = "DemoPassword_12345";

// Test 2: Insecure PHP configuration
ini_set('display_errors', '1');

// Test 3: Unsafe function usage
eval('$result = 1 + 1;');

?>
