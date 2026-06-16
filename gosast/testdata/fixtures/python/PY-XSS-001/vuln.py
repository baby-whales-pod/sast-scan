from flask import Flask, request, Markup

app = Flask(__name__)

@app.route('/greet')
def greet():
    # VULN: Markup() renders HTML without escaping — XSS
    name = request.args.get('name', '')
    return Markup('<h1>Hello, ' + name + '!</h1>')
