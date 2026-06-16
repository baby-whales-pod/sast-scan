from flask import Flask, request, escape

app = Flask(__name__)

@app.route('/greet')
def greet():
    # Safe: user input is escaped before rendering
    name = escape(request.args.get('name', ''))
    return f'<h1>Hello, {name}!</h1>'
