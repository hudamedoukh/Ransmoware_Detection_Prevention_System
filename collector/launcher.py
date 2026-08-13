from automation.notepad import run
from config import SAMPLE_DELAY

import time

NUMBER_OF_SAMPLES = 20

def main():

    print("=" * 60)
    print("Benign Dataset Builder")
    print("=" * 60)

    for sample in range(1, NUMBER_OF_SAMPLES + 1):

        print(f"\n[+] Sample {sample}/{NUMBER_OF_SAMPLES}")

        try:

            run()

            print("[+] Sample Finished")

        except Exception as e:

            print(f"[ERROR] {e}")

        time.sleep(SAMPLE_DELAY)

    print("\nDataset collection completed.")


if __name__ == "__main__":
    main()