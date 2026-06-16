// Safe: parse JSON without eval
function parseData(data) {
    return JSON.parse(data);
}

// Safe: eval of a fixed literal is fine (but unusual)
const x = eval("1 + 2");
