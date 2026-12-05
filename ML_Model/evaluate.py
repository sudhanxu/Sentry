
import os
import joblib
import pandas as pd
import matplotlib.pyplot as plt

from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    ConfusionMatrixDisplay
)

# 1. Define project paths

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATASET_DIR = os.path.join(BASE_DIR, "dataset")
MODEL_DIR = os.path.join(BASE_DIR, "model")

RESULT_DIR = os.path.join(BASE_DIR, "evaluation_results")
os.makedirs(RESULT_DIR, exist_ok=True)


# 2. Load datasets

files = ["CEAS_08.csv", "Enron.csv"]
dataframes = []

for file in files:
    path = os.path.join(DATASET_DIR, file)

    df = pd.read_csv(
        path,
        encoding="utf-8",
        encoding_errors="replace"
    )

    df = df[["subject", "body", "label"]].copy()
    dataframes.append(df)


# 3. Prepare dataset

data = pd.concat(dataframes, ignore_index=True)

data["subject"] = data["subject"].fillna("").astype(str)
data["body"] = data["body"].fillna("").astype(str)

data["label"] = pd.to_numeric(
    data["label"], errors="coerce"
)

data = data.dropna(subset=["label"])
data = data[data["label"].isin([0, 1])].copy()
data["label"] = data["label"].astype(int)

data["email_text"] = (
    data["subject"] + " " + data["body"]
).str.strip()

data = data[data["email_text"].str.len() > 0]
data = data.drop_duplicates(subset=["email_text"])


# 4. Recreate the original test split

X = data["email_text"]
y = data["label"]

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)


# 5. Load trained model

model_path = os.path.join(
    MODEL_DIR, "email_classifier.joblib"
)

model = joblib.load(model_path)

print("Trained model loaded successfully!")


# 6. Generate predictions

predictions = model.predict(X_test)

accuracy = accuracy_score(y_test, predictions)

print("\n========== MODEL EVALUATION ==========")

print(f"Accuracy: {accuracy * 100:.2f}%")

report = classification_report(
    y_test,
    predictions,
    target_names=["Legitimate", "Spam"],
    output_dict=True,
    zero_division=0
)

print("\nClassification Report:")

print(
    classification_report(
        y_test,
        predictions,
        target_names=["Legitimate", "Spam"],
        zero_division=0
    )
)


# 7. Generate Confusion Matrix

cm = confusion_matrix(y_test, predictions)

display = ConfusionMatrixDisplay(
    confusion_matrix=cm,
    display_labels=["Legitimate", "Spam"]
)

fig, ax = plt.subplots(figsize=(8, 6))

display.plot(
    ax=ax,
    cmap="Blues",
    values_format="d"
)

plt.title("ScamShield - Confusion Matrix")
plt.tight_layout()

plt.savefig(
    os.path.join(RESULT_DIR, "confusion_matrix.png"),
    dpi=300
)

plt.close()


# 8. Generate Dataset Distribution Chart

label_counts = data["label"].value_counts().sort_index()

plt.figure(figsize=(8, 6))

plt.bar(
    ["Legitimate", "Spam"],
    label_counts.values
)

plt.title("ScamShield - Dataset Distribution")
plt.xlabel("Email Category")
plt.ylabel("Number of Emails")

plt.tight_layout()

plt.savefig(
    os.path.join(RESULT_DIR, "dataset_distribution.png"),
    dpi=300
)

plt.close()


# 9. Generate Performance Metrics Chart

metrics = ["precision", "recall", "f1-score"]

legitimate_scores = [
    report["Legitimate"][metric] for metric in metrics
]

spam_scores = [
    report["Spam"][metric] for metric in metrics
]

x = range(len(metrics))
width = 0.35

plt.figure(figsize=(9, 6))

plt.bar(
    [i - width / 2 for i in x],
    legitimate_scores,
    width,
    label="Legitimate"
)

plt.bar(
    [i + width / 2 for i in x],
    spam_scores,
    width,
    label="Spam"
)

plt.xticks(list(x), ["Precision", "Recall", "F1-score"])
plt.ylim(0, 1.05)

plt.ylabel("Score")
plt.title("ScamShield - Model Performance")

plt.legend()
plt.tight_layout()

plt.savefig(
    os.path.join(RESULT_DIR, "model_performance.png"),
    dpi=300
)

plt.close()


# 10. Save evaluation report

report_path = os.path.join(
    RESULT_DIR, "evaluation_report.txt"
)

with open(report_path, "w", encoding="utf-8") as file:
    file.write("SCAMSHIELD MODEL EVALUATION REPORT\n")
    file.write("=" * 40 + "\n\n")

    file.write(f"Total emails: {len(data)}\n")
    file.write(f"Training samples: {len(X_train)}\n")
    file.write(f"Testing samples: {len(X_test)}\n")
    file.write(f"Accuracy: {accuracy * 100:.2f}%\n\n")

    file.write("Classification Report:\n")

    file.write(
        classification_report(
            y_test,
            predictions,
            target_names=["Legitimate", "Spam"],
            zero_division=0
        )
    )

    file.write("\nConfusion Matrix:\n")
    file.write(str(cm))


print("\nEvaluation completed successfully!")

print("\nGenerated files:")

for filename in os.listdir(RESULT_DIR):
    print(filename)

print("\nResults saved at:")
print(RESULT_DIR)
