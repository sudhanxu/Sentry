
import pandas as pd
import os

folder = os.path.join("ML_Model", "dataset")

files = ["CEAS_08.csv", "Enron.csv"]

for file in files:
    df = pd.read_csv(
        os.path.join(folder, file),
        encoding="utf-8",
        encoding_errors="replace"
    )

    print("\n" + "=" * 50)
    print("DATASET:", file)

    for label in sorted(df["label"].dropna().unique()):
        sample = df[df["label"] == label].sample(
            n=1, random_state=42
        ).iloc[0]

        print(f"\nLABEL: {label}")
        print("SUBJECT:", str(sample["subject"])[:200])
        print("BODY:", str(sample["body"])[:300])
