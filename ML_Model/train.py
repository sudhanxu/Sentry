
import os
import pandas as pd
import joblib

from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.svm import LinearSVC
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix
)

# 1. Define project paths
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATASET_DIR = os.path.join(BASE_DIR, "dataset")
MODEL_DIR = os.path.join(BASE_DIR, "model")

os.makedirs(MODEL_DIR, exist_ok=True)

# 2. Load the datasets
files = ["CEAS_08.csv", "Enron.csv"]
dataframes = []

for file in files:
    path = os.path.join(DATASET_DIR, file)

    df = pd.read_csv(
        path,
        encoding="utf-8",
        encoding_errors="replace"
    )

    # Keep only the columns needed for text classification
    df = df[["subject", "body", "label"]].copy()
    dataframes.append(df)

# 3. Combine both datasets
data = pd.concat(dataframes, ignore_index=True)

# 4. Clean missing values and labels
data["subject"] = data["subject"].fillna("").astype(str)
data["body"] = data["body"].fillna("").astype(str)

data["label"] = pd.to_numeric(data["label"], errors="coerce")
data = data.dropna(subset=["label"])

data = data[data["label"].isin([0, 1])].copy()
data["label"] = data["label"].astype(int)

# 5. Combine subject and body into one text field
data["email_text"] = (
    data["subject"] + " " + data["body"]
).str.strip()

data = data[data["email_text"].str.len() > 0]

# Remove exact duplicate email texts
data = data.drop_duplicates(subset=["email_text"])

X = data["email_text"]
y = data["label"]

print("Total usable emails:", len(data))
print("\nClass distribution:")
print(y.value_counts().sort_index())

# 6. Split data into training and testing sets
X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

print("\nTraining samples:", len(X_train))
print("Testing samples:", len(X_test))

# 7. Build TF-IDF + Linear SVM pipeline
model = Pipeline([
    (
        "tfidf",
        TfidfVectorizer(
            lowercase=True,
            strip_accents="unicode",
            ngram_range=(1, 2),
            max_features=100000,
            min_df=2,
            sublinear_tf=True
        )
    ),
    (
        "classifier",
        LinearSVC(class_weight="balanced", random_state=42)
    )
])

# 8. Train the model
print("\nTraining model...")
model.fit(X_train, y_train)

# 9. Evaluate on unseen test data
predictions = model.predict(X_test)

accuracy = accuracy_score(y_test, predictions)

print("\n========== MODEL RESULTS ==========")
print(f"Accuracy: {accuracy:.4f} ({accuracy * 100:.2f}%)")

print("\nClassification Report:")
print(
    classification_report(
        y_test,
        predictions,
        target_names=["Legitimate", "Spam"],
        zero_division=0
    )
)

print("\nConfusion Matrix:")
print(confusion_matrix(y_test, predictions))

# 10. Save the trained model
model_path = os.path.join(MODEL_DIR, "email_classifier.joblib")

joblib.dump(model, model_path)

print("\nModel saved successfully at:")
print(model_path)
