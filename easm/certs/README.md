Put certificates here (.crt / .cer / .pem / .der) and restart the console container: the console and all its scan
tools trust them. Typical: the Zscaler root CA on a corporate laptop, and the CA that signed the central console's
HTTPS certificate. Certificate files in this folder are ignored by git.
