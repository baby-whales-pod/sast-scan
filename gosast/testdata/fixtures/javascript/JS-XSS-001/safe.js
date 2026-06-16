// Safe: textContent doesn't parse HTML
function showMessage(userInput) {
    document.getElementById('msg').textContent = userInput;
}
