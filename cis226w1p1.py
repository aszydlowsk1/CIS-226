# Python for Cybersecurity - Lab 1: Hello, Cybersecurity!
# Beginner system information and password security checker
#
# Libraries used (Python standard library only, no installs needed):
#   socket   - gets the computer name
#   platform - gets the operating system name and version
#   datetime - gets the current date and time
#   getpass  - reads a password without showing it on screen

import socket
import platform
from datetime import datetime
from getpass import getpass

# ---------------------------------------------------------------
# Lab settings (change a rule here and the whole program updates)
# ---------------------------------------------------------------
COMPANY_NAME = "CyberShield Solutions"
COURSE_NAME = "Python for Cybersecurity"
MIN_PASSWORD_LENGTH = 14
COMMON_PASSWORDS = {
    "password", "password123", "123456789", "1234567890",
    "qwerty123", "letmein", "welcome123", "iloveyou",
}


# Function 1: Welcome the student
def welcome():
    print("=" * 45)
    print("       HELLO, CYBERSECURITY!")
    print("=" * 45)

    name = input("What is your name? ").strip()

    # Input validation: use a default if the name is blank
    if name == "":
        name = "Cybersecurity Student"

    print(f"\nWelcome to {COMPANY_NAME}, {name}!")
    print(f"Course: {COURSE_NAME}")


# Function 2: Display system information
def system_information():
    print("\n--- SYSTEM INFORMATION ---")

    hostname = socket.gethostname()
    operating_system = platform.system()
    os_version = platform.release()
    current_time = datetime.now()

    print("Computer Name:", hostname)
    print("Operating System:", operating_system)
    print("OS Version:", os_version)
    print("Current Date/Time:", current_time)


# Function 3: Check a password against the lab rules.
# Returns a list of problems. An empty list means the password passed.
def check_password(password):
    problems = []

    if len(password) < MIN_PASSWORD_LENGTH:
        problems.append(f"shorter than {MIN_PASSWORD_LENGTH} characters")
    if not any(c.islower() for c in password):
        problems.append("no lowercase letter")
    if not any(c.isupper() for c in password):
        problems.append("no uppercase letter")
    if not any(c.isdigit() for c in password):
        problems.append("no number")
    if not any(not c.isalnum() for c in password):
        problems.append("no symbol")
    if password.lower() in COMMON_PASSWORDS:
        problems.append("is a commonly used password")

    return problems


# Function 4: Run the password security check
def password_checker():
    print("\n--- PASSWORD SECURITY CHECK ---")
    print("Use a fictional test password only.")
    print("Your password will not be displayed.")

    password = getpass("Enter a test password: ")

    problems = check_password(password)

    if len(password) >= MIN_PASSWORD_LENGTH:
        print(f"PASS: Password meets the {MIN_PASSWORD_LENGTH}-character lab rule.")
    else:
        print(f"WARNING: Password is shorter than {MIN_PASSWORD_LENGTH} characters.")

    if problems:
        print("STRENGTH WARNING: " + ", ".join(problems) + ".")
    else:
        print("STRENGTH PASS: Password meets all lab strength rules.")

    print("This is a basic teaching check, not a full")
    print("password-strength or security assessment.")


# Main program
def main():
    welcome()
    system_information()
    password_checker()

    print("\nCybersecurity check completed!")
    print("Thank you for using Python.")


# Start the program only when this file is run directly
if __name__ == "__main__":
    main()
