# Vulnerable: Insecure subprocess usage
import subprocess

def compile_code(filename):
    """Compile a file - VULNERABLE to command injection via shell=True."""
    subprocess.call("gcc " + filename, shell=True)

def list_directory(path):
    """List directory contents - VULNERABLE to command injection."""
    result = subprocess.Popen(
        "ls -la " + path, shell=True,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )
    return result.stdout.read()

def run_script(script_name):
    """Run a script - VULNERABLE to injection."""
    subprocess.run("python " + script_name, shell=True)

if __name__ == "__main__":
    list_directory(".")
