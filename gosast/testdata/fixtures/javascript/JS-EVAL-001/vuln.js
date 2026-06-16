// VULN: eval with a user-controlled variable
function runCode(userInput) {
    eval(userInput);
}

// VULN: eval with dynamic expression
function compute(expr) {
    return eval(expr);
}
