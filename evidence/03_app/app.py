from flask import Flask, request, jsonify
import os

app = Flask(__name__)
app.config['SECRET_KEY'] = os.getenv('SECRET_KEY', 'default')

notes = []

@app.route('/')
def index():
    return "Welcome to SecureNotes v1.0! API available at /notes"

@app.route('/notes', methods=['GET', 'POST'])
def handle_notes():
    if request.method == 'POST':
        note = request.json.get('content')
        notes.append(note)
        return jsonify({"status": "saved", "id": len(notes)})
    return jsonify(notes)

if __name__ == '__main__':
    app.run(debug=True)