from flask import Flask, request, abort, make_response, redirect, url_for
import sys
import os

# Add the current directory to the Python path
sys.path.insert(0, '/app')

# Importer le logger partagé (using absolute import instead of relative)
import shared_logger

app = Flask(__name__)

# Define valid user accounts for successful login attempts
VALID_USERS = {
    "admin": "admin123",
    "user": "user123",
    "guest": "guest123",
    "root": "toor"
}

FAKE_SERVER_NAME = "Apache/2.4.29 (Ubuntu)"

# Login page HTML template
LOGIN_PAGE = """
<!DOCTYPE html>
<html>
<head>
    <title>Login</title>
    <style>
        body {
            font-family: Arial, sans-serif;
            background-color: #f0f0f0;
            margin: 0;
            padding: 0;
        }
        .login-container {
            width: 300px;
            margin: 100px auto;
            background-color: white;
            padding: 20px;
            border-radius: 5px;
            box-shadow: 0 0 10px rgba(0,0,0,0.1);
        }
        h2 {
            text-align: center;
            color: #333;
        }
        .form-group {
            margin-bottom: 15px;
        }
        label {
            display: block;
            margin-bottom: 5px;
            color: #555;
        }
        input[type="text"], input[type="password"] {
            width: 100%;
            padding: 8px;
            border: 1px solid #ddd;
            border-radius: 3px;
            box-sizing: border-box;
        }
        .btn {
            width: 100%;
            padding: 10px;
            background-color: #007bff;
            color: white;
            border: none;
            border-radius: 3px;
            cursor: pointer;
        }
        .btn:hover {
            background-color: #0056b3;
        }
        .error {
            color: red;
            text-align: center;
            margin-top: 10px;
        }
    </style>
</head>
<body>
    <div class="login-container">
        <h2>Admin Login</h2>
        <form method="POST" action="/login">
            <div class="form-group">
                <label for="username">Username:</label>
                <input type="text" id="username" name="username" required>
            </div>
            <div class="form-group">
                <label for="password">Password:</label>
                <input type="password" id="password" name="password" required>
            </div>
            <button type="submit" class="btn">Login</button>
        </form>
        {% if error %}
        <div class="error">{{ error }}</div>
        {% endif %}
    </div>
</body>
</html>
"""

# Admin dashboard HTML template (after "successful" login)
ADMIN_DASHBOARD = """
<!DOCTYPE html>
<html>
<head>
    <title>Admin Dashboard</title>
    <style>
        body {
            font-family: Arial, sans-serif;
            background-color: #f0f0f0;
            margin: 0;
            padding: 0;
        }
        .dashboard-container {
            width: 80%;
            margin: 50px auto;
            background-color: white;
            padding: 20px;
            border-radius: 5px;
            box-shadow: 0 0 10px rgba(0,0,0,0.1);
        }
        h1 {
            color: #333;
            text-align: center;
        }
        .welcome {
            text-align: center;
            margin-bottom: 30px;
            color: #555;
        }
        .info-box {
            background-color: #e9ecef;
            padding: 15px;
            border-radius: 5px;
            margin-bottom: 20px;
        }
        .logout-link {
            text-align: center;
            margin-top: 30px;
        }
        .logout-link a {
            color: #007bff;
            text-decoration: none;
        }
        .logout-link a:hover {
            text-decoration: underline;
        }
    </style>
</head>
<body>
    <div class="dashboard-container">
        <h1>System Administration</h1>
        <div class="welcome">
            <p>Welcome, {{ username }}!</p>
        </div>
        <div class="info-box">
            <h3>System Information</h3>
            <p>Server: {{ server_name }}</p>
            <p>OS: Ubuntu 18.04 LTS</p>
            <p>Kernel: 4.15.0-42-generic</p>
        </div>
        <div class="info-box">
            <h3>User Management</h3>
            <p>Total users: 124</p>
            <p>Active sessions: 3</p>
        </div>
        <div class="info-box">
            <h3>Security Alerts</h3>
            <p>No critical alerts at this time.</p>
        </div>
        <div class="logout-link">
            <a href="/">Logout</a>
        </div>
    </div>
</body>
</html>
"""

@app.route('/')
def index():
    """Serve the login page as the main page"""
    response_html = LOGIN_PAGE.replace('{% if error %}', '').replace('{% endif %}', '')
    response = make_response(response_html)
    response.headers['Server'] = FAKE_SERVER_NAME
    response.headers['Content-Type'] = 'text/html; charset=utf-8'
    return response

@app.route('/login', methods=['GET', 'POST'])
def login():
    """Handle login attempts"""
    if request.method == 'POST':
        username = request.form.get('username', '')
        password = request.form.get('password', '')
        
        # Log the login attempt
        log_data = {
            "source_ip": request.remote_addr,
            "source_port": request.environ.get('REMOTE_PORT'),
            "method": request.method,
            "path": request.full_path,
            "headers": dict(request.headers),
            "data": {
                "username": username,
                "password": password
            },
            "status": "login_attempt"
        }
        shared_logger.log_event('http', log_data)
        
        # Check if this is a valid user account
        if username in VALID_USERS and password == VALID_USERS[username]:
            # Successful login - show admin dashboard
            dashboard_html = ADMIN_DASHBOARD.replace('{{ username }}', username).replace('{{ server_name }}', FAKE_SERVER_NAME)
            response = make_response(dashboard_html)
            response.headers['Server'] = FAKE_SERVER_NAME
            response.headers['Content-Type'] = 'text/html; charset=utf-8'
            return response
        else:
            # Failed login - show login page with error
            error_page = LOGIN_PAGE.replace('{% if error %}', '<div class="error">Invalid username or password</div>').replace('{% endif %}', '')
            response = make_response(error_page)
            response.headers['Server'] = FAKE_SERVER_NAME
            response.headers['Content-Type'] = 'text/html; charset=utf-8'
            return response, 401
    else:
        # GET request - show login page
        return index()

@app.route('/', defaults={'path': ''}, methods=['GET', 'POST', 'PUT', 'DELETE', 'HEAD', 'OPTIONS', 'PATCH'])
@app.route('/<path:path>', methods=['GET', 'POST', 'PUT', 'DELETE', 'HEAD', 'OPTIONS', 'PATCH'])
def catch_all(path):
    """
    Capture toutes les requêtes, les logue, et renvoie une fausse page.
    """
    try:
        # Tenter de récupérer les données (brutes ou formulaire)
        if request.form:
            data = request.form.to_dict()
        elif request.data:
            data = request.data.decode('utf-8', 'ignore')
        else:
            data = None

        log_data = {
            "source_ip": request.remote_addr,
            "source_port": request.environ.get('REMOTE_PORT'),
            "method": request.method,
            "path": request.full_path,
            "headers": dict(request.headers),
            "data": data
        }
        
        shared_logger.log_event('http', log_data)

    except Exception as e:
        print(f"Erreur lors du logging HTTP: {e}")

    # Simuler une page "Not Found" Apache
    html_response = """
    <!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">
    <html><head>
    <title>404 Not Found</title>
    </head><body>
    <h1>Not Found</h1>
    <p>The requested URL was not found on this server.</p>
    <hr>
    <address>Apache/2.4.29 (Ubuntu) Server at 127.0.0.1 Port 80</address>
    </body></html>
    """
    
    response = make_response(html_response, 404)
    response.headers['Server'] = FAKE_SERVER_NAME
    response.headers['Content-Type'] = 'text/html; charset=iso-8859-1'
    return response

def start_server(host="0.0.0.0", port=80):
    """Fonction de démarrage pour le thread HTTP."""
    print(f"Démarrage du honeypot HTTP sur {host}:{port}...")
    try:
        # Utiliser 'waitress' ou 'gunicorn' serait mieux en prod,
        # mais le serveur de dev de Flask est suffisant pour un honeypot.
        app.run(host=host, port=port)
    except Exception as e:
        print(f"Erreur fatale du serveur HTTP: {e}")
        import sys
        sys.exit(1)

if __name__ == '__main__':
    # Pour des tests directs
    start_server()