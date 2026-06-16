// Safe: textContent does not parse HTML
function showMessage(userInput: string): void {
    document.getElementById('msg')!.textContent = userInput;
}
