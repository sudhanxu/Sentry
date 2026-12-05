
import os
import joblib

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

MODEL_PATH = os.path.join(
    BASE_DIR,
    "model",
    "email_classifier.joblib"
)

model = joblib.load(MODEL_PATH)

app = FastAPI(title="ScamShield ML API")


class EmailRequest(BaseModel):
    subject: str
    message: str


@app.get("/health")
def health():
    return {
        "status": "ok",
        "service": "ScamShield ML Model"
    }


@app.post("/predict")
def predict_email(email: EmailRequest):
    text = (email.subject + " " + email.message).strip()

    if not text:
        raise HTTPException(
            status_code=400,
            detail="Email text cannot be empty."
        )

    prediction = int(model.predict([text])[0])

    if prediction == 1:
        classification = "Spam"
    else:
        classification = "Legitimate"

    return {
        "prediction": prediction,
        "classification": classification,
        "notice": (
            "ML classification based on spam and legitimate "
            "email training data. This is not a guarantee "
            "that an email is safe or fraudulent."
        )
    }
