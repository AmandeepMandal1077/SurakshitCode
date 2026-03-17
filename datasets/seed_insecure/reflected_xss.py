# Vulnerable: Reflected XSS in simple web handler
def render_page(user_input):
    """Render an HTML page - VULNERABLE to reflected XSS."""
    html = f"""
    <html>
    <body>
        <h1>Search Results</h1>
        <p>You searched for: {user_input}</p>
    </body>
    </html>
    """
    return html

def build_error_page(error_message):
    """Build error page - VULNERABLE to XSS via error message."""
    return "<html><body><div class='error'>" + error_message + "</div></body></html>"

def echo_handler(request_data):
    """Echo handler - VULNERABLE to XSS."""
    return "<pre>" + request_data + "</pre>"

if __name__ == "__main__":
    print(render_page("<script>alert('xss')</script>"))
