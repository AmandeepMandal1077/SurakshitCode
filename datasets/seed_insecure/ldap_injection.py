# Vulnerable: LDAP Injection
def authenticate_ldap(username, password):
    """Authenticate via LDAP - VULNERABLE to LDAP injection."""
    import subprocess
    ldap_query = f"(&(uid={username})(userPassword={password}))"
    cmd = f"ldapsearch -x -b 'dc=example,dc=com' '{ldap_query}'"
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    return result.stdout

def search_ldap_user(name):
    """Search LDAP user - VULNERABLE to injection."""
    filter_str = "(cn=" + name + ")"
    return filter_str

if __name__ == "__main__":
    print(search_ldap_user("admin"))
