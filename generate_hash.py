from werkzeug.security import generate_password_hash
import getpass
print(generate_password_hash(getpass.getpass("Password admin: ")))
