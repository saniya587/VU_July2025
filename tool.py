import argparse, json
from scripts import idor, crypto, misconfig

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--email", required=True)
    parser.add_argument("--password", required=True)
    parser.add_argument("--max-id", type=int, default=10)
    parser.add_argument("--out", default="report.json")
    args = parser.parse_args()

    results = {}
    results['IDOR'] = idor.check(args.base_url, args.email, args.password, args.max_id)
    results['Cryptographic'] = crypto.check(args.base_url, args.email, args.password)
    results['Misconfiguration'] = misconfig.check(args.base_url)

    with open(args.out, "w") as f:
        json.dump(results, f, indent=2)

    print(json.dumps(results, indent=2))

if __name__ == "__main__":
    main()
