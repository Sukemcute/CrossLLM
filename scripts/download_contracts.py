import os
import sys
import json
import requests
from pathlib import Path
import time
from dotenv import load_dotenv

# Load env to get ETHERSCAN_API_KEY
load_dotenv()
API_KEY = os.getenv("ETHERSCAN_API_KEY", "YourApiKeyToken")

BRIDGES = {
    "stargate_v2": "0x933597a323Eb81cAe705C5bC29985172fd5A3973",
    "across_v3": "0x5c7BCd6E7De5423a257D81B442095A1a6ced35C5",
    "celer_cbridge": "0x5427FEFA711Eff984124bFBB1AB6fbf5E3DA1820"
}

def fetch_source(bridge_name, address):
    print(f"\nFetching source for {bridge_name} ({address})...")
    url = f"https://api.etherscan.io/api?module=contract&action=getsourcecode&address={address}&apikey={API_KEY}"
    
    try:
        resp = requests.get(url)
        data = resp.json()
        
        if data["status"] != "1":
            print(f"Error fetching {bridge_name}: {data.get('message')}")
            return
            
        source_code = data["result"][0]["SourceCode"]
        contract_name = data["result"][0]["ContractName"]
        
        out_dir = Path(f"benchmarks/{bridge_name}/contracts")
        out_dir.mkdir(parents=True, exist_ok=True)
        
        # Handle flattened vs multiple files
        if source_code.startswith("{{"):
            # It's a standard JSON input object (starts with {{ and ends with }})
            source_code = source_code[1:-1]
            json_data = json.loads(source_code)
            sources = json_data.get("sources", {})
            
            print(f"Found {len(sources)} files. Saving...")
            for filepath, content in sources.items():
                # Get the base filename
                filename = os.path.basename(filepath)
                out_path = out_dir / filename
                with open(out_path, "w", encoding="utf-8") as f:
                    f.write(content["content"])
        
        elif source_code.startswith("{"):
            # Simple JSON format
            json_data = json.loads(source_code)
            print(f"Found {len(json_data)} files. Saving...")
            for filepath, content in json_data.items():
                filename = os.path.basename(filepath)
                out_path = out_dir / filename
                with open(out_path, "w", encoding="utf-8") as f:
                    f.write(content["content"])
        else:
            # Flattened single file
            print(f"Found flattened file. Saving as {contract_name}.sol")
            out_path = out_dir / f"{contract_name}.sol"
            with open(out_path, "w", encoding="utf-8") as f:
                f.write(source_code)
                
        print(f"Successfully downloaded contracts for {bridge_name}")
        
    except Exception as e:
        print(f"Failed to fetch {bridge_name}: {e}")
        
if __name__ == "__main__":
    for name, addr in BRIDGES.items():
        fetch_source(name, addr)
        time.sleep(1) # Rate limit protection
    print("\nAll done! You can now run orchestrator.py")
