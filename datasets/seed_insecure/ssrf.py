# Vulnerable: Server-Side Request Forgery (SSRF)
import requests

def fetch_url(user_url):
    """Fetch content from a user-supplied URL - VULNERABLE to SSRF."""
    response = requests.get(user_url)
    return response.text

def proxy_request(target):
    """Proxy a request - VULNERABLE to SSRF, no URL validation."""
    resp = requests.get(target, timeout=10)
    return resp.content

def fetch_image(image_url):
    """Download an image from URL - VULNERABLE to SSRF."""
    r = requests.get(image_url, stream=True)
    with open("downloaded_image.png", "wb") as f:
        for chunk in r.iter_content(1024):
            f.write(chunk)

if __name__ == "__main__":
    print(fetch_url("http://example.com"))
