import base64
import sqlite3
from datetime import datetime, timezone
from typing import Optional, List, Tuple

from cryptography import x509

from client.dice_cert.dice_cert import DiceCert
from client.keygen.keygen import KeyGen


class PasskeyManager:
    """
    Class to manage a database of root keys and their associated metadata.
    This class handles the storage, retrieval, and deletion of keys along with their creation and last used dates.
    """
    
    def __init__(self, db_path: str = 'client/passkeys.db'):
        """
        Initialize the PasskeyManager with a database path.
        
        Args:
            db_path: Path to the SQLite database file (default: 'client/passkeys.db')
        """
        self.db_path = db_path
        self._init_db()
    
    def _init_db(self):
        """Initialize the database with required table if it doesn't exist."""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS passkeys
                (root_key TEXT PRIMARY KEY, 
                 creation_date TEXT,
                 last_used_date TEXT)
            ''')
            conn.commit()
    
    def add_key(self, root_key: str, certificate: x509.Certificate) -> bool:
        """
        Add a new root key to the database with its creation date from the certificate.
        If the key exists, updates its last used date.
        
        Args:
            root_key: The key derived from the certificate's CDI
            certificate: The X.509 certificate containing validity dates
            
        Returns:
            bool: True if operation was successful, False otherwise
        """
        try:
            creation_date = certificate.not_valid_before_utc.strftime('%Y-%m-%d %H:%M:%S')
            current_date = datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')
            
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    INSERT OR REPLACE INTO passkeys (root_key, creation_date, last_used_date)
                    VALUES (?, ?, ?)
                ''', (root_key, creation_date, current_date))
                conn.commit()
            return True
        except Exception as e:
            print(f"Error adding key to database: {e}")
            return False

    def get_key(self, root_key: str) -> Optional[Tuple[str, str, str]]:
        """
        Retrieve a key and its metadata from the database.
        
        Args:
            root_key: The root key to look up
            
        Returns:
            Optional[Tuple[str, str, str]]: Tuple of (root_key, creation_date, last_used_date) if found, None otherwise
        """
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                cursor.execute('SELECT * FROM passkeys WHERE root_key = ?', (root_key,))
                result = cursor.fetchone()
                return result if result else None
        except Exception as e:
            print(f"Error retrieving key from database: {e}")
            return None

    def update_last_used(self, root_key: str) -> bool:
        """
        Update the last used date for a key.
        
        Args:
            root_key: The root key to update
            
        Returns:
            bool: True if update was successful, False otherwise
        """
        try:
            current_date = datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    UPDATE passkeys 
                    SET last_used_date = ? 
                    WHERE root_key = ?
                ''', (current_date, root_key))
                conn.commit()
                return cursor.rowcount > 0
        except Exception as e:
            print(f"Error updating last used date: {e}")
            return False

    def delete_key(self, root_key: str) -> bool:
        """
        Delete a key from the database.
        
        Args:
            root_key: The root key to delete
            
        Returns:
            bool: True if deletion was successful, False otherwise
        """
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                cursor.execute('DELETE FROM passkeys WHERE root_key = ?', (root_key,))
                conn.commit()
                return cursor.rowcount > 0
        except Exception as e:
            print(f"Error deleting key from database: {e}")
            return False

    def list_all_keys(self) -> List[Tuple[str, str, str]]:
        """
        List all keys in the database.
        
        Returns:
            List[Tuple[str, str, str]]: List of tuples containing (root_key, creation_date, last_used_date)
        """
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                cursor.execute('SELECT * FROM passkeys')
                return cursor.fetchall()
        except Exception as e:
            print(f"Error listing keys: {e}")
            return []


if __name__ == "__main__":
    # Initialize PasskeyManager
    manager = PasskeyManager()
    
    # Get a test certificate and root key
    cert_path = "certs/dummy-cert.pem"
    certificate = DiceCert.read_cert(cert_path)
    root_key = KeyGen.get_root_key()
    
    # Convert root_key (bytes) to base64 string for storage
    root_key_str = base64.b64encode(root_key).decode('utf-8')
    
    # Test key management operations
    print("\nTesting PasskeyManager functionality:")
    print("-" * 50)
    
    # Add key
    success = manager.add_key(root_key_str, certificate)
    print(f"Adding key: {'Success' if success else 'Failed'}")
    
    # Retrieve key
    key_info = manager.get_key(root_key_str)
    if key_info:
        print(f"\nRetrieved key info:")
        print(f"Root Key: {key_info[0]}")
        print(f"Creation Date: {key_info[1]}")
        print(f"Last Used: {key_info[2]}")
    
    # List all keys
    print("\nAll keys in database:")
    print("Root Key | Creation Date | Last Used Date")
    print("-" * 50)
    for row in manager.list_all_keys():
        print(f"{row[0]} | {row[1]} | {row[2]}")
