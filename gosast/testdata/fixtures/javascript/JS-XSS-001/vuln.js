// VULN: innerHTML with user data — XSS
function showMessage(userInput) {
    document.getElementById('msg').innerHTML = userInput;
}

// VULN: document.write with user data
document.write(location.hash);
