import bcrypt
import os

USER_DATA_FILE = "users.txt"


def hash_password(plain_text_password):
    """
    Takes a plain-text password and returns a hashed version as a UTF-8 string.
    """
    pass_bytes = plain_text_password.encode("utf-8")
    salt = bcrypt.gensalt()
    hashed_bytes = bcrypt.hashpw(pass_bytes, salt)

    # Return as string to store in the text file
    return hashed_bytes.decode("utf-8")


def verify_password(plain_text_password, hashed_password):
    """
    Verifies a plain-text password against a stored hashed password string.
    """
    pass_bytes = plain_text_password.encode("utf-8")
    hash_bytes = hashed_password.encode("utf-8")

    return bcrypt.checkpw(pass_bytes, hash_bytes)


def user_exists(username):
    """
    Checks if a username already exists in USER_DATA_FILE.
    """
    # Handle the case where the file doesn't exist yet
    if not os.path.exists(USER_DATA_FILE):
        return False

    # Read the file and check each line for the username
    with open(USER_DATA_FILE, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()  # remove \n and extra spaces
            if not line:
                continue

            parts = line.split(",", 1)  # split into [username, hashed_pass]
            saved_username = parts[0].strip()  # get the username part

            if saved_username == username:
                return True

    return False


def register_user(username, password):
    """
    Registers a new user if the username does not already exist.
    Returns True if registration was successful, False if username taken.
    """
    # Check if username already exists
    if user_exists(username):
        return False  # username taken

    # Hash password as string
    hashed_password = hash_password(password)

    # Note: no space after the comma
    with open(USER_DATA_FILE, "a", encoding="utf-8") as f:
        f.write(f"{username},{hashed_password}\n")

    return True


def login_user(username, password):
    """
    Attempts to log in a user.
    Returns True if successful, False otherwise.
    Prints helpful error messages if login fails.
    """
    # Handle the case where no users are registered yet
    if not os.path.exists(USER_DATA_FILE):
        print("Error: Username not found.")
        return False

    # Search for the username in the file
    with open(USER_DATA_FILE, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue

            parts = line.split(",", 1)  # [saved_username, hashed_password]
            saved_username = parts[0].strip()
            saved_hashed_password = parts[1].strip()

            # If the username matches, verify the password
            if saved_username == username:
                if verify_password(password, saved_hashed_password):
                    return True
                else:
                    print("Error: Invalid password.")
                    return False

    # If we reach here, the username was not found
    print("Error: Username not found.")
    return False


def validate_username(username):
    """
    Validates the username based on simple rules.
    """
    # Username must be at least 3 characters
    if len(username) < 3:
        return False, "Username must be at least 3 characters long."

    # Username cannot contain spaces
    if " " in username:
        return False, "Username cannot contain spaces."

    # Username must be letters or numbers only
    if not username.isalnum():
        return False, "Username can only contain letters and numbers."

    return True, ""


def validate_password(password):
    """
    Validates the password based on simple rules.
    """
    # Password must be at least 6 characters
    if len(password) < 6:
        return False, "Password must be at least 6 characters long."

    # Must contain at least one digit
    if not any(ch.isdigit() for ch in password):
        return False, "Password must contain at least one number."

    # Must contain at least one letter
    if not any(ch.isalpha() for ch in password):
        return False, "Password must contain at least one letter."

    return True, ""


def display_menu():
    """Displays the main menu options."""
    print("\n" + "=" * 50)
    print(" MULTI-DOMAIN INTELLIGENCE PLATFORM")
    print(" Secure Authentication System")
    print("=" * 50)
    print("\n[1] Register a new user")
    print("[2] Login")
    print("[3] Exit")
    print("-" * 50)


def main():
    """Main program loop."""
    print("\nWelcome to the Week 7 Authentication System!")

    while True:
        display_menu()
        choice = input("\nPlease select an option (1–3): ").strip()

        if choice == '1':
            # Registration flow
            print("\n--- USER REGISTRATION ---")
            username = input("Enter a username: ").strip()

            # Validate username
            is_valid, error_msg = validate_username(username)
            if not is_valid:
                print(f"Error: {error_msg}")
                continue

            password = input("Enter a password: ").strip()

            # Validate password
            is_valid, error_msg = validate_password(password)
            if not is_valid:
                print(f"Error: {error_msg}")
                continue

            # Confirm password
            password_confirm = input("Confirm password: ").strip()
            if password != password_confirm:
                print("Error: Passwords do not match.")
                continue

            # Register the user
            success = register_user(username, password)

            if success:
                print(f"Success: User '{username}' registered successfully!")
            else:
                print(f"Error: Username '{username}' already exists.")

        elif choice == '2':
            # Login flow
            print("\n--- USER LOGIN ---")
            username = input("Enter your username: ").strip()
            password = input("Enter your password: ").strip()

            # Attempt login
            if login_user(username, password):
                print(f"\nSuccess: Welcome, {username}!")
                print("(In a real application, you would now access the dashboard.)")

                # Optional: Ask if they want to logout or exit
                input("\nPress Enter to return to main menu...")

        elif choice == '3':
            # Exit
            print("\nThank you for using the authentication system.")
            print("Exiting...")
            break

        else:
            print("\nError: Invalid option. Please select 1, 2, or 3.")


if __name__ == "__main__":
    main()
