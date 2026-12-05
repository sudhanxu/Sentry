
import pandas as pd
import os

dataset_folder = os.path.join("ML_Model", "dataset")

files = ["CEAS_08.csv", "Enron.csv", "Nazario.csv"]

for file in files:
    file_path = os.path.join(dataset_folder, file)

    print("\n" + "=" * 60)
    print("DATASET:", file)
    print("=" * 60)

    try:
        df = pd.read_csv(
            file_path,
            encoding="utf-8",
            encoding_errors="replace"
        )

        print("\nTotal rows:", len(df))
        print("\nColumns:")
        print(df.columns.tolist())

        if "label" in df.columns:
            print("\nLabel distribution:")
            print(df["label"].value_counts(dropna=False).to_string())

        print("\nEmail samples:")

        for index, row in df.head(2).iterrows():
            print(f"\nSample {index + 1}")

            for column in ["subject", "body"]:
                if column in df.columns:
                    value = str(row[column])
                    print(f"{column}: {value[:250]}")

            if "label" in df.columns:
                print("Label:", row["label"])

    except Exception as error:
        print("Error:", error)
