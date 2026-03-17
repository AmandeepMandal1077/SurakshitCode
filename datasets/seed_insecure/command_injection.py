# Vulnerable: Command Injection via os.system
import os

def run_user_command(user_input):
    """Execute a system command with user input - VULNERABLE to command injection."""
    cmd = "echo " + user_input
    os.system(cmd)

def ping_host(host):
    """Ping a host - VULNERABLE to command injection."""
    os.system("ping -c 4 " + host)

if __name__ == "__main__":
    run_user_command("hello")
