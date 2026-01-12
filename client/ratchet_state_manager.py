"""
Client-side ratchet state management for log encryption.
Stores and exports ratchet state metadata for secure log extraction.
"""
import json
from typing import Dict, Any
from pathlib import Path

class RatchetStateManager:
    """
    Manages the ratchet state (root key, chain keys) for the client.
    """
    def __init__(self, state_file: str = "client/ratchet_state.json"):
        self.state_file = Path(state_file)
        self.state: Dict[str, Any] = {}
        self.load()     # update the state from the file

    def save(self):
        with open(self.state_file, "w") as f:
            json.dump(self.state, f, indent=2)

    def load(self):
        with open(self.state_file, "r") as f:
            self.state = json.load(f)
    
    def clear_state(self) -> None:
        """
        Clears the ratchet state and empties the state file.
        """
        self.state = {}
        with open(self.state_file, "w") as f:
            json.dump(self.state, f)
    
    def update_chain_key(self, day_index: str, chain_key: str):
        self.state.setdefault("chain_keys", {})[day_index] = chain_key
        self.save()

    def set_root_key(self, root_key: str):
        self.state["root_key"] = root_key
        self.save()

    def export_metadata(self, from_day: str) -> Dict[str, Any]:
        """
        Export the chain key for the given day (from_day).
        """
        chain_keys = self.state.get("chain_keys", {})
        chain_key = chain_keys.get(from_day)
        return {
            "chain_key": chain_key,
            "from_day": from_day
        }
