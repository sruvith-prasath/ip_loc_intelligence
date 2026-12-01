SETUP (macOS)
1. Open Terminal in this folder.
2. python3 -m venv venv
3. source venv/bin/activate
4. python -m pip install -r requirements.txt
5. python app.py
6. Open http://127.0.0.1:5000

Remote friends cannot use your localhost URL. To share remotely, deploy the app on a server with HTTPS and use its public HTTPS address. Browser geolocation normally requires HTTPS. Do not expose the dashboard publicly without authentication/access controls. WhatsApp calls do not reveal the friend's IP to this app. IP location is approximate; GPS coordinates are stored only after the friend explicitly grants permission and presses the share button.
