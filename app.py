from flask import Flask, jsonify, send_from_directory

app = Flask(__name__)

@app.route("/")
def home():
    return send_from_directory(".", "index.html")

@app.route("/api/status")
def status():
    return jsonify({
        "name": "AIMAX AI",
        "status": "online",
        "message": "Backend is running!"
    })

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)