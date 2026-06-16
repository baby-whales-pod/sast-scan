// VULN: innerHTML with user data — XSS
function showMessage(userInput: string): void {
    document.getElementById('msg')!.innerHTML = userInput;
}

// VULN: insertAdjacentHTML
function appendHtml(el: HTMLElement, html: string): void {
    el.insertAdjacentHTML('beforeend', html);
}
