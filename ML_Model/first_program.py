
email_message = input("Enter your email message: ")

if "password" in email_message.lower():
    print("Warning: Email requests password information!")

elif "blocked" in email_message.lower():
    print("Warning: Email uses threatening language!")

else:
    print("No suspicious keyword detected.")
