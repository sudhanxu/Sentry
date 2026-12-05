
import os
import joblib

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH = os.path.join(
    BASE_DIR, "model", "email_classifier.joblib"
)

model = joblib.load(MODEL_PATH)

print("================================")
print("       SCAMSHIELD AI TEST")
print("================================")

while True:
    subject = input("\nEnter email subject (or exit): ")

    if subject.lower() == "exit":
        break

    body = input("Enter email body: ")

    email_text = subject + " " + body

    prediction = model.predict([email_text])[0]

    print("\nPrediction:")

    if prediction == 1:
        print("SPAM / SUSPICIOUS EMAIL")
    else:
        print("LEGITIMATE EMAIL")

    print("--------------------------------")
